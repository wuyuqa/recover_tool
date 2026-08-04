from __future__ import annotations

import ast
from pathlib import Path

import pytest

from recover_tool.formats.eml.extract import extract_eml_artifacts
from recover_tool.formats.eml.parse import parse_eml
from recover_tool.formats.pdf.extract import extract_pdf_artifacts
from recover_tool.formats.pdf.parse import parse_pdf
from recover_tool.formats.pdf.repair import generate_pdf_plans
from recover_tool.core.model import FileType
from recover_tool.pipeline import _diagnose_and_plan
from tests.builders.eml import multipart_eml
from tests.builders.jpeg import baseline_jpeg
from tests.builders.pdf import minimal_pdf


def _with_exif_dimensions(
    source: bytes,
    *,
    width: int,
    height: int,
    thumbnail: bytes | None = None,
) -> bytes:
    entries = (
        (0x0100).to_bytes(2, "little")
        + (4).to_bytes(2, "little")
        + (1).to_bytes(4, "little")
        + width.to_bytes(4, "little")
        + (0x0101).to_bytes(2, "little")
        + (4).to_bytes(2, "little")
        + (1).to_bytes(4, "little")
        + height.to_bytes(4, "little")
    )
    ifd1_offset = 8 + 2 + len(entries) + 4
    ifd1 = b""
    tail = b""
    if thumbnail is not None:
        thumbnail_offset = ifd1_offset + 2 + 2 * 12 + 4
        ifd1 = (
            (2).to_bytes(2, "little")
            + (0x0201).to_bytes(2, "little")
            + (4).to_bytes(2, "little")
            + (1).to_bytes(4, "little")
            + thumbnail_offset.to_bytes(4, "little")
            + (0x0202).to_bytes(2, "little")
            + (4).to_bytes(2, "little")
            + (1).to_bytes(4, "little")
            + len(thumbnail).to_bytes(4, "little")
            + b"\x00\x00\x00\x00"
        )
        tail = thumbnail
    payload = (
        b"Exif\x00\x00II*\x00\x08\x00\x00\x00\x02\x00"
        + entries
        + (ifd1_offset if thumbnail is not None else 0).to_bytes(4, "little")
        + ifd1
        + tail
    )
    return (
        source[:2]
        + b"\xff\xe1"
        + (len(payload) + 2).to_bytes(2, "big")
        + payload
        + source[2:]
    )


def _delete_segments(source: bytes, *, markers: tuple[int, ...]) -> bytes:
    from recover_tool.formats.jpeg.parse import parse_jpeg

    damaged = source
    for segment in reversed(parse_jpeg(source).segments):
        if segment.marker in markers:
            damaged = damaged[: segment.offset] + damaged[segment.end_offset :]
    return damaged


def find_evaluation_imports(path: Path, source_root: Path) -> bool:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    return any(_imports_evaluation(node, path, source_root) for node in ast.walk(tree))


def _imports_evaluation(node: ast.AST, path: Path, source_root: Path) -> bool:
    if isinstance(node, ast.Import):
        return any(_is_evaluation_module(alias.name) for alias in node.names)
    if not isinstance(node, ast.ImportFrom):
        return False

    if node.level == 0:
        if node.module and _is_evaluation_module(node.module):
            return True
        return node.module == "recover_tool" and any(
            alias.name == "evaluation" or alias.name.startswith("evaluation.")
            for alias in node.names
        )

    package_parts = _package_parts(path, source_root)
    if node.level > len(package_parts):
        return False
    base_parts = package_parts[: len(package_parts) - node.level + 1]
    if node.module:
        return _is_evaluation_module(".".join((*base_parts, node.module)))
    return any(
        _is_evaluation_module(".".join((*base_parts, alias.name)))
        for alias in node.names
    )


def _package_parts(path: Path, source_root: Path) -> tuple[str, ...]:
    relative_path = path.relative_to(source_root)
    parent_parts = relative_path.parent.parts
    return (source_root.name, *parent_parts)


def _is_evaluation_module(module: str) -> bool:
    return module == "recover_tool.evaluation" or module.startswith("recover_tool.evaluation.")


def test_runtime_modules_do_not_import_evaluation_package() -> None:
    source_root = Path(__file__).resolve().parents[2] / "src" / "recover_tool"
    violations: list[Path] = []

    for path in source_root.rglob("*.py"):
        if path.is_relative_to(source_root / "evaluation"):
            continue
        if find_evaluation_imports(path, source_root):
            violations.append(path)

    assert not violations, f"runtime imports evaluation package: {violations}"


@pytest.mark.parametrize(
    ("relative_path", "source"),
    [
        ("core/module.py", "from recover_tool.evaluation.metrics import normalized_lcs\n"),
        ("core/module.py", "from recover_tool import evaluation\n"),
        ("__init__.py", "from . import evaluation\n"),
        ("core/module.py", "from .. import evaluation\n"),
    ],
)
def test_isolation_guard_rejects_all_evaluation_import_routes(
    tmp_path: Path, relative_path: str, source: str
) -> None:
    source_root = tmp_path / "recover_tool"
    path = source_root / relative_path
    path.parent.mkdir(parents=True)
    path.write_text(source, encoding="utf-8")

    assert find_evaluation_imports(path, source_root)


def test_runtime_artifact_generation_cannot_read_reference(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reference = tmp_path / "reference"
    reference.mkdir()
    original_read_bytes = Path.read_bytes

    def deny_reference_reads(path: Path) -> bytes:
        if path.is_relative_to(reference):
            raise AssertionError("runtime artifact generation read reference data")
        return original_read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", deny_reference_reads)
    source = multipart_eml()

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text


def test_pdf_runtime_cannot_read_reference(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reference = tmp_path / "reference"
    reference.mkdir()
    original_read_bytes = Path.read_bytes

    def deny_reference_reads(path: Path) -> bytes:
        if path.is_relative_to(reference):
            raise AssertionError("PDF runtime read reference data")
        return original_read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", deny_reference_reads)
    source = minimal_pdf(stream_payload=b"0 0 10 10 re f")
    graph = parse_pdf(source)

    assert graph.objects
    assert generate_pdf_plans(source, graph)
    assert extract_pdf_artifacts(source, graph).text == ""


def test_jpeg_runtime_plan_is_unchanged_after_rename_and_reference_read_denial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source_bytes = _delete_segments(
        _with_exif_dimensions(
            baseline_jpeg(size=(64, 32)),
            width=64,
            height=32,
            thumbnail=baseline_jpeg(size=(16, 8)),
        ),
        markers=(0xC0, 0xDA),
    )
    reference = tmp_path / "reference"
    reference.mkdir()
    first = tmp_path / "first-name.bin"
    second = tmp_path / "second-name.bin"
    first.write_bytes(source_bytes)
    second.write_bytes(source_bytes)
    original_read_bytes = Path.read_bytes

    def deny_reference_reads(path: Path) -> bytes:
        if path.is_relative_to(reference):
            raise AssertionError("JPEG runtime read reference data")
        return original_read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", deny_reference_reads)
    first_issues, first_plans = _diagnose_and_plan(FileType.JPEG, first.read_bytes(), 3)
    second_issues, second_plans = _diagnose_and_plan(FileType.JPEG, second.read_bytes(), 3)

    assert first_issues == second_issues
    assert first_plans == second_plans
    assert 1 <= len(first_plans) <= 3
