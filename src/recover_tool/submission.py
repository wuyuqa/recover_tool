"""Compile audited target recoveries into a separately validated submission preview."""

from __future__ import annotations

import json
import shutil
from email import policy
from email.parser import BytesParser
from io import BytesIO
from pathlib import Path
from typing import Mapping

from openpyxl import Workbook
from openpyxl.styles import Alignment, PatternFill
from PIL import Image, UnidentifiedImageError
from pypdf import PdfReader
from pypdf.errors import PyPdfError


_HEADERS = ("文件编号", "类型判定", "文件名", "恢复内容名")
_TEMPLATE_INPUT_FILL = PatternFill(fill_type="solid", fgColor="FFFF00")
_TEMPLATE_MULTILINE_ALIGNMENT = Alignment(wrap_text=True)
_TYPE_DETAILS = {
    "jpeg": ("jpg", "JPG"),
    "jpg": ("jpg", "JPG"),
    "pdf": ("pdf", "PDF"),
    "eml": ("eml", "EML"),
}
_FORMAL_DATASET_ROOT = Path(__file__).resolve().parents[2] / "初赛数据集"


def _competition_name(identifier: int, kind: str, ordinal: int | None = None) -> str:
    base = f"{identifier:02d}"
    return f"{base}-{ordinal}.jpg" if ordinal is not None else f"{base}.{kind}"


def _load_json(path: Path) -> Mapping[str, object]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"invalid JSON: {path}") from error
    if not isinstance(payload, Mapping):
        raise ValueError(f"JSON root must be an object: {path}")
    return payload


def _manifest_targets(
    manifest_path: Path,
) -> tuple[dict[str, Mapping[str, object]], set[str]]:
    entries = _load_json(manifest_path).get("entries")
    if not isinstance(entries, list):
        raise ValueError("manifest entries must be a list")
    targets: dict[str, Mapping[str, object]] = {}
    confusion: set[str] = set()
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise ValueError("manifest entry must be an object")
        source_name = entry.get("source_name")
        classification = entry.get("classification")
        if not isinstance(source_name, str) or Path(source_name).name != source_name:
            raise ValueError("manifest entry has an invalid source_name")
        if classification == "confusion":
            confusion.add(source_name)
            continue
        if classification != "target":
            raise ValueError(f"manifest entry has unknown classification: {classification!r}")
        if source_name in targets:
            raise ValueError(f"duplicate target manifest entry: {source_name}")
        targets[source_name] = entry
    return targets, confusion


def _audits_by_source(audit_dir: Path) -> dict[str, Mapping[str, object]]:
    records: dict[str, Mapping[str, object]] = {}
    if not audit_dir.is_dir():
        raise ValueError(f"audit directory does not exist: {audit_dir}")
    for path in sorted(audit_dir.glob("*.json"), key=lambda item: item.name):
        payload = _load_json(path)
        source_path = payload.get("source_path")
        if not isinstance(source_path, str):
            continue
        source_name = Path(source_path).name
        if source_name in records:
            raise ValueError(f"duplicate audit record for source: {source_name}")
        records[source_name] = payload
    return records


def _source_identifier(source_name: str) -> int:
    stem = Path(source_name).stem
    raw_identifier = stem.split("_", maxsplit=1)[0]
    try:
        identifier = int(raw_identifier)
    except ValueError as error:
        raise ValueError(f"invalid source identifier: {source_name}") from error
    if not 0 <= identifier <= 99:
        raise ValueError(f"source identifier must be between 00 and 99: {source_name}")
    return identifier


def _output_file(output_root: Path, value: object, description: str) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError(f"missing {description}")
    candidate = (output_root / Path(value).name).resolve()
    if candidate.parent != output_root or not candidate.is_file():
        raise ValueError(f"missing {description}: {value}")
    return candidate


def _validate_jpeg(path: Path) -> None:
    try:
        with Image.open(path) as image:
            if image.format != "JPEG":
                raise ValueError(f"invalid JPEG: {path.name}")
            image.verify()
    except (OSError, UnidentifiedImageError, ValueError) as error:
        raise ValueError(f"invalid JPEG: {path.name}") from error


def _validate_pdf(path: Path) -> None:
    try:
        reader = PdfReader(BytesIO(path.read_bytes()), strict=True)
        len(reader.pages)
    except (OSError, PyPdfError, ValueError, TypeError) as error:
        raise ValueError(f"invalid PDF: {path.name}") from error


def _validate_eml(path: Path):
    try:
        raw = path.read_bytes()
        non_crlf = raw.replace(b"\r\n", b"")
        if b"\r" in non_crlf or b"\n" in non_crlf:
            raise ValueError("bare CR or LF")
        message = BytesParser(policy=policy.default).parsebytes(raw)
        if message.defects or any(part.defects for part in message.walk()):
            raise ValueError("parser defect")
        for part in message.walk():
            if part.get_content_maintype() == "text":
                content = part.get_content()
                if not isinstance(content, str) or "\ufffd" in content or "\x00" in content:
                    raise ValueError("invalid decoded text")
    except (OSError, LookupError, UnicodeError, ValueError, TypeError) as error:
        raise ValueError(f"invalid EML: {path.name}") from error
    if not list(message.keys()):
        raise ValueError(f"invalid EML: {path.name}")
    return message


def _normalized_text(value: str) -> str:
    return value.replace("\r\n", "\n").replace("\r", "\n").strip()


def _validate_eml_text_artifact(eml_path: Path, text_path: Path) -> None:
    message = _validate_eml(eml_path)
    body = message.get_body(preferencelist=("plain",))
    if body is None:
        raise ValueError(f"EML body does not match text artifact: {eml_path.name}")
    try:
        visible = body.get_content()
        extracted = text_path.read_text(encoding="utf-8")
    except (OSError, LookupError, UnicodeError, ValueError, TypeError) as error:
        raise ValueError(f"EML body does not match text artifact: {eml_path.name}") from error
    if not isinstance(visible, str) or _normalized_text(visible) != _normalized_text(extracted):
        raise ValueError(f"EML body does not match text artifact: {eml_path.name}")


def _validate_main(path: Path, file_type: str) -> None:
    if file_type in {"jpeg", "jpg"}:
        _validate_jpeg(path)
    elif file_type == "pdf":
        _validate_pdf(path)
    elif file_type == "eml":
        _validate_eml(path)
    else:
        raise ValueError(f"unsupported manifest file type: {file_type!r}")


def _validate_artifact(path: Path, kind: object) -> None:
    if kind == "image":
        _validate_jpeg(path)
        return
    if kind == "text":
        try:
            path.read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise ValueError(f"invalid text artifact: {path.name}") from error
        return
    raise ValueError(f"unsupported artifact kind: {kind!r}")


def _artifact_paths(audit: Mapping[str, object], output_root: Path) -> list[tuple[Path, str]]:
    artifacts = audit.get("artifacts", [])
    if not isinstance(artifacts, list):
        raise ValueError("audit artifacts must be a list")
    paths: list[tuple[Path, str]] = []
    seen: set[Path] = set()
    for artifact in artifacts:
        if not isinstance(artifact, Mapping):
            raise ValueError("audit artifact must be an object")
        kind = artifact.get("kind")
        path = _output_file(output_root, artifact.get("path"), "artifact")
        if path in seen:
            raise ValueError(f"duplicate artifact: {path.name}")
        _validate_artifact(path, kind)
        seen.add(path)
        paths.append((path, str(kind)))
    return paths


def _planned_entry(
    source_name: str,
    manifest_entry: Mapping[str, object],
    audit: Mapping[str, object],
    output_root: Path,
) -> tuple[dict[str, object], list[tuple[Path, str]]]:
    raw_file_type = manifest_entry.get("file_type")
    file_type = raw_file_type.lower() if isinstance(raw_file_type, str) else raw_file_type
    if not isinstance(file_type, str) or file_type not in _TYPE_DETAILS:
        raise ValueError(f"unsupported manifest file type: {file_type!r}")
    identifier = _source_identifier(source_name)
    extension, workbook_type = _TYPE_DETAILS[file_type]
    output_path = audit.get("output_path")
    main = (
        _output_file(output_root, output_path, "published output")
        if isinstance(output_path, str) and output_path
        else None
    )
    if main is not None:
        _validate_main(main, file_type)
    destination_main = _competition_name(identifier, extension)
    artifacts = _artifact_paths(audit, output_root)

    copies: list[tuple[Path, str]] = []
    if main is not None:
        copies.append((main, destination_main))
    if extension == "jpg" and main is not None:
        content_names = [destination_main]
    elif extension == "jpg":
        image_paths = [path for path, kind in artifacts if kind == "image"]
        content_names = []
        for ordinal, image_path in enumerate(image_paths, start=1):
            image_name = _competition_name(identifier, "jpg", ordinal)
            copies.append((image_path, image_name))
            content_names.append(image_name)
    else:
        text_paths = [path for path, kind in artifacts if kind == "text"]
        image_paths = [path for path, kind in artifacts if kind == "image"]
        if len(text_paths) > 1:
            raise ValueError(f"multiple text artifacts for source: {source_name}")
        if text_paths:
            if extension == "eml" and main is not None:
                _validate_eml_text_artifact(main, text_paths[0])
            text_name = _competition_name(identifier, "txt")
            copies.append((text_paths[0], text_name))
            content_names = [text_name]
        else:
            content_names = []
        for ordinal, image_path in enumerate(image_paths, start=1):
            image_name = _competition_name(identifier, "jpg", ordinal)
            copies.append((image_path, image_name))
            content_names.append(image_name)
    return (
        {
            "identifier": identifier,
            "source_name": source_name,
            "row": {
                "文件编号": f"{identifier:02d}",
                "类型判定": workbook_type,
                "文件名": destination_main if main is not None else "",
                "恢复内容名": "\n".join(content_names),
            },
        },
        copies,
    )


def _validate_destination(destination: Path, workbook: Path) -> None:
    destination_root = destination.resolve()
    workbook_path = workbook.resolve()
    protected_root = _FORMAL_DATASET_ROOT.resolve()
    if destination_root in {protected_root, protected_root / "recover"}:
        raise ValueError("destination must not be the preliminary competition dataset")
    if workbook_path == protected_root / "results.xlsx":
        raise ValueError("workbook must not be the preliminary competition results.xlsx")

    if destination.exists() and any(destination.iterdir()):
        raise ValueError(f"destination is non-empty: {destination}")
    if workbook_path.parent != destination_root:
        raise ValueError("workbook must be directly inside the destination")


def compile_submission_preview(
    audit_dir: Path,
    output_dir: Path,
    destination: Path,
    workbook: Path,
    manifest: Path | None = None,
) -> dict[str, object]:
    """Create a fresh, independently validated competition submission preview.

    ``manifest`` is optional for direct callers only when the manifest is stored
    as ``audit_dir/content-ceiling.json``. The CLI always requires it explicitly.
    """
    audit_root = Path(audit_dir)
    output_root = Path(output_dir).resolve()
    destination_root = Path(destination)
    workbook_path = Path(workbook)
    _validate_destination(destination_root, workbook_path)
    if not output_root.is_dir():
        raise ValueError(f"output directory does not exist: {output_root}")
    manifest_path = Path(manifest) if manifest is not None else audit_root / "content-ceiling.json"
    targets, confusion = _manifest_targets(manifest_path)
    audits = _audits_by_source(audit_root)
    for source_name in confusion:
        audit = audits.get(source_name)
        if audit is not None and audit.get("output_path"):
            raise ValueError(f"confusion entry has a published output: {source_name}")

    plans: list[tuple[dict[str, object], list[tuple[Path, str]]]] = []
    identifiers: set[int] = set()
    for source_name, entry in targets.items():
        audit = audits.get(source_name, {})
        plan, copies = _planned_entry(source_name, entry, audit, output_root)
        identifier = int(plan["identifier"])
        if identifier in identifiers:
            raise ValueError(f"duplicate competition identifier: {identifier:02d}")
        identifiers.add(identifier)
        plans.append((plan, copies))
    plans.sort(key=lambda item: (int(item[0]["identifier"]), str(item[0]["source_name"])))

    destination_root.mkdir(parents=True, exist_ok=True)
    recover = destination_root / "recover"
    recover.mkdir()
    rows: list[dict[str, str]] = []
    for plan, copies in plans:
        for source, name in copies:
            copied = recover / name
            shutil.copyfile(source, copied)
            if name.endswith(".jpg"):
                _validate_jpeg(copied)
            elif name.endswith(".txt"):
                _validate_artifact(copied, "text")
            else:
                _validate_main(copied, str(plan["row"]["类型判定"]).lower())
        rows.append(dict(plan["row"]))

    sheet = Workbook().active
    sheet.title = "Sheet1"
    sheet.column_dimensions["A"].width = 12.0
    sheet.column_dimensions["B"].width = 12.0
    sheet.column_dimensions["C"].width = 18.0
    sheet.column_dimensions["D"].width = 65.0
    sheet.append(_HEADERS)
    for row in rows:
        sheet.append(tuple(row[header] for header in _HEADERS))
        row_number = sheet.max_row
        for cell in sheet[row_number][:4]:
            cell.fill = _TEMPLATE_INPUT_FILL
        sheet.cell(row=row_number, column=4).alignment = _TEMPLATE_MULTILINE_ALIGNMENT
        content_lines = max(1, str(row["恢复内容名"]).count("\n") + 1)
        if content_lines > 1:
            sheet.row_dimensions[row_number].height = 13.5 * content_lines
    sheet.parent.save(workbook_path)
    return {"rows": rows, "recover_dir": str(recover), "workbook": str(workbook_path)}
