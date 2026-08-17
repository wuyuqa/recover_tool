from __future__ import annotations

import json
from pathlib import Path

import pytest
from openpyxl import load_workbook

from recover_tool.cli import main
from recover_tool.submission import compile_submission_preview
from tests.builders.jpeg import baseline_jpeg
from tests.builders.pdf import minimal_pdf


HEADERS = ("文件编号", "类型判定", "文件名", "恢复内容名")


def _write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _write_audit(
    audit_dir: Path,
    source_name: str,
    output_name: str | None,
    artifacts: list[dict[str, object]] | None = None,
) -> None:
    _write(
        audit_dir / f"{source_name}.audit.json",
        json.dumps(
            {
                "source_path": source_name,
                "output_path": output_name,
                "artifacts": artifacts or [],
            }
        ).encode("utf-8"),
    )


def _write_manifest(audit_dir: Path, *entries: dict[str, object]) -> Path:
    path = audit_dir / "content-ceiling.json"
    _write(path, json.dumps({"schema_version": 1, "entries": list(entries)}).encode("utf-8"))
    return path


def _formal_dataset_snapshot(root: Path) -> dict[Path, tuple[int, int]]:
    return {
        path.relative_to(root): (path.stat().st_size, path.stat().st_mtime_ns)
        for path in root.rglob("*")
        if path.is_file()
    }


def test_compiler_uses_direct_jpeg_as_only_content_artifact(tmp_path: Path) -> None:
    audit = tmp_path / "audit"
    outputs = tmp_path / "outputs"
    preview = tmp_path / "preview"
    workbook = preview / "results.xlsx"
    _write(outputs / "09_6.jpg", baseline_jpeg())
    _write_audit(audit, "09_6", "09_6.jpg", [{"kind": "image", "path": "09_6.jpg"}])
    _write_manifest(audit, {"source_name": "09_6", "classification": "target", "file_type": "jpeg"})

    result = compile_submission_preview(audit, outputs, preview, workbook)

    assert (preview / "recover" / "09.jpg").is_file()
    assert not (preview / "recover" / "09-1.jpg").exists()
    assert result["rows"] == [
        {
            "文件编号": "09",
            "类型判定": "JPG",
            "文件名": "09.jpg",
            "恢复内容名": "09.jpg",
        }
    ]
    saved = load_workbook(workbook, read_only=False).active
    assert saved.title == "Sheet1"
    assert saved.column_dimensions["A"].width == 12.0
    assert saved.column_dimensions["B"].width == 12.0
    assert saved.column_dimensions["C"].width == 18.0
    assert saved.column_dimensions["D"].width == 65.0
    assert tuple(next(saved.iter_rows(values_only=True))) == HEADERS
    assert tuple(next(saved.iter_rows(min_row=2, values_only=True))) == ("09", "JPG", "09.jpg", "09.jpg")


def test_compiler_formats_multiline_content_like_the_competition_template(tmp_path: Path) -> None:
    audit = tmp_path / "audit"
    outputs = tmp_path / "outputs"
    preview = tmp_path / "preview"
    _write(outputs / "02_20.pdf", minimal_pdf())
    _write(outputs / "02_20.txt", b"PDF text\n")
    _write(outputs / "02_20-1.jpg", baseline_jpeg())
    _write_audit(
        audit,
        "02_20",
        "02_20.pdf",
        [
            {"kind": "text", "path": "02_20.txt"},
            {"kind": "image", "path": "02_20-1.jpg"},
        ],
    )
    _write_manifest(audit, {"source_name": "02_20", "classification": "target", "file_type": "pdf"})

    compile_submission_preview(audit, outputs, preview, preview / "results.xlsx")

    saved = load_workbook(preview / "results.xlsx", read_only=False).active
    assert saved["D2"].alignment.wrap_text is True
    assert saved["A2"].fill.fill_type == "solid"
    assert saved["A2"].fill.fgColor.rgb == "00FFFF00"
    assert saved.row_dimensions[2].height == 27.0


def test_compiler_publishes_multiple_verified_jpeg_artifacts_without_a_main_file(tmp_path: Path) -> None:
    audit = tmp_path / "audit"
    outputs = tmp_path / "outputs"
    preview = tmp_path / "preview"
    first = baseline_jpeg(color=(10, 20, 30))
    second = baseline_jpeg(color=(40, 50, 60))
    _write(outputs / "50_20-1.jpg", first)
    _write(outputs / "50_20-2.jpg", second)
    _write_audit(
        audit,
        "50_20",
        None,
        [
            {"kind": "image", "path": "50_20-1.jpg"},
            {"kind": "image", "path": "50_20-2.jpg"},
        ],
    )
    _write_manifest(audit, {"source_name": "50_20", "classification": "target", "file_type": "jpeg"})

    result = compile_submission_preview(audit, outputs, preview, preview / "results.xlsx")

    assert (preview / "recover" / "50-1.jpg").read_bytes() == first
    assert (preview / "recover" / "50-2.jpg").read_bytes() == second
    assert result["rows"] == [
        {
            "文件编号": "50",
            "类型判定": "JPG",
            "文件名": "",
            "恢复内容名": "50-1.jpg\n50-2.jpg",
        }
    ]


def test_compiler_accepts_canonical_uppercase_jpeg_manifest_type(tmp_path: Path) -> None:
    audit = tmp_path / "audit"
    outputs = tmp_path / "outputs"
    preview = tmp_path / "preview"
    image = baseline_jpeg()
    _write(outputs / "50_20-1.jpg", image)
    _write_audit(audit, "50_20", None, [{"kind": "image", "path": "50_20-1.jpg"}])
    _write_manifest(audit, {"source_name": "50_20", "classification": "target", "file_type": "JPEG"})

    result = compile_submission_preview(audit, outputs, preview, preview / "results.xlsx")

    assert result["rows"][0]["恢复内容名"] == "50-1.jpg"


def test_compiler_keeps_classified_target_without_a_main_file_or_content(tmp_path: Path) -> None:
    audit = tmp_path / "audit"
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    _write_audit(audit, "08_20", None)
    _write_manifest(audit, {"source_name": "08_20", "classification": "target", "file_type": "pdf"})

    result = compile_submission_preview(audit, outputs, tmp_path / "preview", tmp_path / "preview" / "results.xlsx")

    assert result["rows"] == [
        {
            "文件编号": "08",
            "类型判定": "PDF",
            "文件名": "",
            "恢复内容名": "",
        }
    ]
    assert not (tmp_path / "preview" / "recover" / "08-1.jpg").exists()


def test_compiler_keeps_classified_jpeg_without_a_main_file_or_content(tmp_path: Path) -> None:
    audit = tmp_path / "audit"
    outputs = tmp_path / "outputs"
    outputs.mkdir()
    _write_audit(audit, "09_20", None)
    _write_manifest(audit, {"source_name": "09_20", "classification": "target", "file_type": "jpeg"})

    result = compile_submission_preview(audit, outputs, tmp_path / "preview", tmp_path / "preview" / "results.xlsx")

    assert result["rows"] == [
        {
            "文件编号": "09",
            "类型判定": "JPG",
            "文件名": "",
            "恢复内容名": "",
        }
    ]


def test_compiler_publishes_verified_eml_content_without_a_main_file(tmp_path: Path) -> None:
    audit = tmp_path / "audit"
    outputs = tmp_path / "outputs"
    image = baseline_jpeg()
    _write(outputs / "80_6-1.jpg", image)
    _write_audit(audit, "80_6", None, [{"kind": "image", "path": "80_6-1.jpg"}])
    _write_manifest(audit, {"source_name": "80_6", "classification": "target", "file_type": "eml"})

    result = compile_submission_preview(audit, outputs, tmp_path / "preview", tmp_path / "preview" / "results.xlsx")

    assert result["rows"][0]["文件名"] == ""
    assert result["rows"][0]["恢复内容名"] == "80-1.jpg"


@pytest.mark.parametrize(
    "message",
    (
        b"From: sender@example.test\nTo: recipient@example.test\n\nHello\n",
        b"From: sender@example.test\r\nBrokenHeader\r\n\r\nHello\r\n",
        b"From: sender@example.test\r\nContent-Type: text/plain; charset=no-such-charset\r\n\r\nHello\r\n",
    ),
)
def test_compiler_rejects_noncanonical_or_undecodable_eml(
    tmp_path: Path, message: bytes
) -> None:
    audit = tmp_path / "audit"
    outputs = tmp_path / "outputs"
    _write(outputs / "04_20.eml", message)
    _write_audit(audit, "04_20", "04_20.eml")
    _write_manifest(audit, {"source_name": "04_20", "classification": "target", "file_type": "eml"})

    with pytest.raises(ValueError, match="invalid EML"):
        compile_submission_preview(
            audit,
            outputs,
            tmp_path / "preview",
            tmp_path / "preview" / "results.xlsx",
        )


def test_compiler_rejects_eml_whose_visible_body_differs_from_text_artifact(tmp_path: Path) -> None:
    audit = tmp_path / "audit"
    outputs = tmp_path / "outputs"
    _write(
        outputs / "04_20.eml",
        b"From: sender@example.test\r\nTo: recipient@example.test\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\nVisible body\r\n",
    )
    _write(outputs / "04_20.txt", b"Different body\n")
    _write_audit(
        audit,
        "04_20",
        "04_20.eml",
        [{"kind": "text", "path": "04_20.txt"}],
    )
    _write_manifest(audit, {"source_name": "04_20", "classification": "target", "file_type": "eml"})

    with pytest.raises(ValueError, match="EML body does not match text artifact"):
        compile_submission_preview(
            audit,
            outputs,
            tmp_path / "preview",
            tmp_path / "preview" / "results.xlsx",
        )


@pytest.mark.parametrize("classification", ("target", "confusion"))
def test_compiler_rejects_missing_artifact_and_confusion_entry(
    tmp_path: Path, classification: str
) -> None:
    audit = tmp_path / "audit"
    outputs = tmp_path / "outputs"
    preview = tmp_path / "preview"
    _write(
        outputs / "10_6.eml",
        b"From: sender@example.test\r\nTo: recipient@example.test\r\n\r\nHello\r\n",
    )
    _write_audit(
        audit,
        "10_6",
        "10_6.eml",
        [{"kind": "text", "path": "10_6.txt"}],
    )
    _write_manifest(
        audit,
        {"source_name": "10_6", "classification": classification, "file_type": "eml"},
    )

    with pytest.raises(ValueError, match="missing artifact|confusion"):
        compile_submission_preview(audit, outputs, preview, preview / "results.xlsx")


def test_compiler_copies_validated_pdf_eml_and_content_artifacts(tmp_path: Path) -> None:
    audit = tmp_path / "audit"
    outputs = tmp_path / "outputs"
    preview = tmp_path / "preview"
    _write(outputs / "01_6.pdf", minimal_pdf())
    _write(outputs / "01_6.txt", b"PDF text\n")
    _write(outputs / "02_6.eml", b"From: sender@example.test\r\nTo: recipient@example.test\r\n\r\nHello\r\n")
    _write(outputs / "02_6-1.jpg", baseline_jpeg(color=(10, 20, 30)))
    _write_audit(audit, "01_6", "01_6.pdf", [{"kind": "text", "path": "01_6.txt"}])
    _write_audit(audit, "02_6", "02_6.eml", [{"kind": "image", "path": "02_6-1.jpg"}])
    _write_manifest(
        audit,
        {"source_name": "01_6", "classification": "target", "file_type": "pdf"},
        {"source_name": "02_6", "classification": "target", "file_type": "eml"},
    )

    result = compile_submission_preview(audit, outputs, preview, preview / "results.xlsx")

    assert (preview / "recover" / "01.pdf").is_file()
    assert (preview / "recover" / "01.txt").read_text(encoding="utf-8") == "PDF text\n"
    assert (preview / "recover" / "02.eml").is_file()
    assert (preview / "recover" / "02-1.jpg").is_file()
    assert [row["恢复内容名"] for row in result["rows"]] == ["01.txt", "02-1.jpg"]


def test_compiler_requires_an_empty_destination(tmp_path: Path) -> None:
    destination = tmp_path / "preview"
    _write(destination / "old.txt", b"do not overwrite")

    with pytest.raises(ValueError, match="destination.*non-empty"):
        compile_submission_preview(tmp_path / "audit", tmp_path / "outputs", destination, destination / "results.xlsx")


def test_compiler_rejects_formal_dataset_paths_from_external_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    formal_dataset = Path(__file__).resolve().parents[1] / "初赛数据集"
    before = _formal_dataset_snapshot(formal_dataset)
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ValueError, match="preliminary competition dataset"):
        compile_submission_preview(
            tmp_path / "audit",
            tmp_path / "outputs",
            formal_dataset,
            formal_dataset / "results.xlsx",
        )

    assert _formal_dataset_snapshot(formal_dataset) == before


def test_cli_rejects_formal_dataset_paths_from_external_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    formal_dataset = Path(__file__).resolve().parents[1] / "初赛数据集"
    before = _formal_dataset_snapshot(formal_dataset)
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ValueError, match="preliminary competition dataset"):
        main(
            [
                "compile-submission-preview",
                "--audit",
                str(tmp_path / "audit"),
                "--output",
                str(tmp_path / "outputs"),
                "--destination",
                str(formal_dataset),
                "--workbook",
                str(formal_dataset / "results.xlsx"),
                "--manifest",
                str(tmp_path / "content-ceiling.json"),
            ]
        )

    assert _formal_dataset_snapshot(formal_dataset) == before


def test_compiler_rejects_a_published_pdf_that_cannot_be_parsed(tmp_path: Path) -> None:
    audit = tmp_path / "audit"
    outputs = tmp_path / "outputs"
    _write(outputs / "03_20.pdf", b"%PDF-not-a-document")
    _write_audit(audit, "03_20", "03_20.pdf")
    _write_manifest(audit, {"source_name": "03_20", "classification": "target", "file_type": "pdf"})

    with pytest.raises(ValueError, match="invalid PDF"):
        compile_submission_preview(audit, outputs, tmp_path / "preview", tmp_path / "preview" / "results.xlsx")


def test_cli_compiles_with_an_explicit_manifest(tmp_path: Path) -> None:
    audit = tmp_path / "audit"
    outputs = tmp_path / "outputs"
    preview = tmp_path / "preview"
    _write(outputs / "09_6.jpg", baseline_jpeg())
    _write_audit(audit, "09_6", "09_6.jpg")
    manifest = _write_manifest(
        audit, {"source_name": "09_6", "classification": "target", "file_type": "jpeg"}
    )

    status = main(
        [
            "compile-submission-preview",
            "--audit",
            str(audit),
            "--output",
            str(outputs),
            "--destination",
            str(preview),
            "--workbook",
            str(preview / "results.xlsx"),
            "--manifest",
            str(manifest),
        ]
    )

    assert status == 0
    assert (preview / "recover" / "09.jpg").is_file()
