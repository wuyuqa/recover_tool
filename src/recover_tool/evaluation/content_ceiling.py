"""Read-only evidence reporting for preliminary recovery content ceilings."""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path
from typing import Any, Iterable, Mapping

from recover_tool.core.model import FileType, RecoveredArtifacts
from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.eml.extract import extract_eml_artifacts
from recover_tool.formats.eml.parse import parse_eml
from recover_tool.formats.eml.repair import generate_eml_plans
from recover_tool.formats.jpeg.extract import extract_jpeg_artifacts
from recover_tool.formats.jpeg.validate import validate_jpeg_bytes
from recover_tool.formats.pdf.extract import extract_pdf_artifacts
from recover_tool.formats.pdf.parse import parse_pdf
from recover_tool.pipeline import _detect


def _regular_files(root: Path) -> tuple[Path, ...]:
    directory = Path(root)
    if not directory.is_dir():
        return ()
    return tuple(
        path
        for path in sorted(directory.rglob("*"), key=lambda item: item.as_posix())
        if path.is_file() and not path.is_symlink()
    )


def _is_subsequence(source: bytes, candidate: bytes) -> bool:
    """Return whether ``source`` is strictly obtainable by deleting candidate bytes."""
    if len(source) >= len(candidate):
        return False
    cursor = 0
    for byte in candidate:
        if cursor < len(source) and source[cursor] == byte:
            cursor += 1
    return cursor == len(source)


def _fingerprint(data: bytes) -> str:
    return sha256(data).hexdigest()


def _artifact_record(
    *,
    name: str,
    kind: str,
    data: bytes,
    source_ranges: object = (),
    decodable: bool = True,
) -> dict[str, object]:
    return {
        "name": name,
        "kind": kind,
        "fingerprint": _fingerprint(data),
        "source_ranges": source_ranges,
        "decodable": decodable,
    }


def _artifact_records(
    artifacts: RecoveredArtifacts, *, text_bom: bool = False
) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    if artifacts.text and artifacts.text_source_ranges:
        records.append(
            _artifact_record(
                name="source.txt",
                kind="text",
                data=artifacts.text.encode("utf-8-sig" if text_bom else "utf-8"),
                source_ranges=artifacts.text_source_ranges,
            )
        )
    for index, artifact in enumerate(artifacts.images, start=1):
        if artifact.data and artifact.source_ranges and validate_jpeg_bytes(artifact.data).loadable:
            records.append(
                _artifact_record(
                    name=f"source-{index}.jpg",
                    kind="image",
                    data=artifact.data,
                    source_ranges=artifact.source_ranges,
                )
            )
    return records


def _source_artifact_records(data: bytes, file_type: FileType) -> list[dict[str, object]]:
    if file_type is FileType.JPEG:
        return [
            _artifact_record(
                name=f"source-{index}.jpg",
                kind="image",
                data=artifact.data,
                source_ranges=artifact.source_ranges,
            )
            for index, artifact in enumerate(extract_jpeg_artifacts(data).images, start=1)
        ]

    try:
        artifacts: RecoveredArtifacts
        if file_type is FileType.PDF:
            artifacts = extract_pdf_artifacts(data, parse_pdf(data))
        elif file_type is FileType.EML:
            artifacts = extract_eml_artifacts(data, parse_eml(data))
        else:
            return []
    except (OSError, ValueError):
        return []

    return _artifact_records(artifacts, text_bom=file_type is FileType.PDF)


def _matches_audited_plan(plan: object, audited_plan: object) -> bool:
    if not isinstance(audited_plan, Mapping):
        return False
    if getattr(plan, "name", None) != audited_plan.get("name"):
        return False
    audited_operations = audited_plan.get("operations")
    operations = getattr(plan, "operations", ())
    if not isinstance(audited_operations, list) or len(audited_operations) != len(operations):
        return False
    for operation, audited_operation in zip(operations, audited_operations):
        if not isinstance(audited_operation, Mapping):
            return False
        if (
            getattr(getattr(operation, "kind", None), "value", None) != audited_operation.get("kind")
            or getattr(operation, "offset", None) != audited_operation.get("offset")
            or getattr(operation, "delete_length", None) != audited_operation.get("delete_length")
            or len(getattr(operation, "data", b"")) != audited_operation.get("data_length")
            or _fingerprint(getattr(operation, "data", b"")) != audited_operation.get("data_sha256")
        ):
            return False
    return True


def _repaired_eml_source_artifact_records(
    data: bytes,
    audit: Mapping[str, object] | None,
) -> list[dict[str, object]] | None:
    """Re-extract source evidence after a fully audited virtual-header repair."""
    if audit is None:
        return None
    selected = audit.get("selected")
    if not isinstance(selected, Mapping):
        return None
    audited_plan = selected.get("plan")
    if not isinstance(audited_plan, Mapping):
        return None
    name = audited_plan.get("name")
    if not isinstance(name, str) or not name.startswith("eml.merge_premature_separator"):
        return None
    try:
        structure = parse_eml(data)
        plan = next(
            candidate
            for candidate in generate_eml_plans(data, structure)
            if _matches_audited_plan(candidate, audited_plan)
        )
        repaired = apply_patch_plan(data, plan)
        return _artifact_records(extract_eml_artifacts(repaired, parse_eml(repaired)))
    except (OSError, StopIteration, ValueError):
        return None


def _read_audits(audit_dir: Path) -> dict[str, tuple[Mapping[str, object], ...]]:
    audits: dict[str, list[Mapping[str, object]]] = {}
    for path in _regular_files(audit_dir):
        if path.suffix.lower() != ".json":
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(payload, Mapping):
            continue
        source_path = payload.get("source_path")
        if isinstance(source_path, str):
            audits.setdefault(Path(source_path).name, []).append(payload)
    return {source_name: tuple(records) for source_name, records in audits.items()}


def _matching_audit(
    candidates: tuple[Mapping[str, object], ...], source_sha256: str
) -> Mapping[str, object] | None:
    matches = [
        audit
        for audit in candidates
        if audit.get("source_sha256") == source_sha256
    ]
    return matches[0] if len(matches) == 1 else None


def _published_file_record(path: Path, kind: str, source_ranges: object) -> dict[str, object] | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if kind == "text":
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            return _artifact_record(
                name=path.name,
                kind=kind,
                data=data,
                source_ranges=source_ranges,
                decodable=False,
            )
    elif kind == "image" and not validate_jpeg_bytes(data).loadable:
        return _artifact_record(
            name=path.name,
            kind=kind,
            data=data,
            source_ranges=source_ranges,
            decodable=False,
        )
    return _artifact_record(name=path.name, kind=kind, data=data, source_ranges=source_ranges)


def _published_artifact_records(
    audit: Mapping[str, object] | None,
    output_dir: Path,
    file_type: FileType,
) -> list[dict[str, object]]:
    if audit is None:
        return []
    output_root = Path(output_dir).resolve()
    records: list[dict[str, object]] = []
    seen_names: set[str] = set()

    def add(name: object, kind: object, source_ranges: object = ()) -> None:
        if not isinstance(name, str) or kind not in {"text", "image"}:
            return
        candidate = (output_root / Path(name).name).resolve()
        if not candidate.is_relative_to(output_root) or not candidate.is_file():
            return
        if candidate.name in seen_names:
            return
        record = _published_file_record(candidate, str(kind), source_ranges)
        if record is not None:
            seen_names.add(candidate.name)
            records.append(record)

    raw_artifacts = audit.get("artifacts")
    if isinstance(raw_artifacts, list):
        for artifact in raw_artifacts:
            if isinstance(artifact, Mapping):
                add(artifact.get("path"), artifact.get("kind"), artifact.get("source_ranges", ()))
    if file_type is FileType.JPEG:
        add(audit.get("output_path"), "image")
    return records


def _reference_proof(source: bytes, reference_dir: Path | None) -> dict[str, object]:
    if reference_dir is None:
        return {"status": "not_provided"}
    matches: list[tuple[Path, bytes]] = []
    for path in _regular_files(reference_dir):
        try:
            candidate = path.read_bytes()
        except OSError:
            continue
        if _is_subsequence(source, candidate):
            matches.append((path, candidate))
    if not matches:
        return {"status": "no_delete_only_match"}
    if len(matches) != 1:
        return {
            "status": "ambiguous_delete_only",
            "reference_names": [path.name for path, _ in matches],
        }
    path, candidate = matches[0]
    return {
        "status": "unique_delete_only",
        "reference_name": path.name,
        "reference_sha256": _fingerprint(candidate),
        "source_sha256": _fingerprint(source),
    }


def _audit_issue_categories(audit: Mapping[str, object] | None) -> set[str]:
    if audit is None:
        return set()
    issues = audit.get("issues")
    if not isinstance(issues, list):
        return set()
    return {
        category
        for issue in issues
        if isinstance(issue, Mapping)
        and isinstance((category := issue.get("category")), str)
    }


def _blocked_reasons(
    file_type: FileType, audit: Mapping[str, object] | None
) -> list[str]:
    categories = _audit_issue_categories(audit)
    warnings = audit.get("warnings") if audit is not None else None
    warning_codes = {
        warning for warning in warnings if isinstance(warning, str)
    } if isinstance(warnings, list) else set()

    reasons: set[str] = set()
    if file_type is FileType.JPEG:
        if "jpeg.headerless_missing_topology" in categories:
            reasons.add("missing_header_evidence")
        elif "jpeg.missing_entropy" in categories:
            reasons.add("missing_entropy_evidence")
    elif file_type is FileType.PDF and any(
        warning.startswith("invalid_image_stream") for warning in warning_codes
    ):
        reasons.add("absent_image_payload")
    elif file_type is FileType.EML and categories.intersection(
        {"eml.missing_multipart_content_type", "eml.missing_header_body_separator", "eml.unclosed_boundary", "eml.impossible_boundary_nesting"}
    ):
        reasons.add("malformed_mime_boundary")

    if not reasons:
        reasons.add("no_source_decodable_artifact")
    if file_type is FileType.UNKNOWN:
        reasons.add("unrecognized_source_type")
    return sorted(reasons)


def _outcome(
    source_artifacts: Iterable[Mapping[str, object]],
    published_artifacts: Iterable[Mapping[str, object]],
    file_type: FileType,
    audit: Mapping[str, object] | None,
) -> tuple[str, list[str]]:
    evidence_reasons = _blocked_reasons(file_type, audit)
    if evidence_reasons == ["malformed_mime_boundary"]:
        return "blocked", evidence_reasons
    source_fingerprints = {
        record["fingerprint"]
        for record in source_artifacts
        if isinstance(record.get("fingerprint"), str)
    }
    published_fingerprints = {
        record["fingerprint"]
        for record in published_artifacts
        if record.get("decodable") is True and isinstance(record.get("fingerprint"), str)
    }
    if not source_fingerprints:
        return "blocked", evidence_reasons
    if source_fingerprints <= published_fingerprints:
        return "at_ceiling", []
    return "below_ceiling", ["unpublished_source_artifact"]


def analyze_content_ceiling(
    input_dir: Path,
    audit_dir: Path,
    output_dir: Path,
    reference_dir: Path | None = None,
) -> dict[str, object]:
    """Analyze existing recovery evidence without mutating any scanned directory."""
    input_root = Path(input_dir)
    audits = _read_audits(audit_dir)
    entries: list[dict[str, object]] = []
    for source_path in _regular_files(input_root):
        source_name = source_path.relative_to(input_root).as_posix()
        try:
            source = source_path.read_bytes()
        except OSError:
            entries.append(
                {
                    "source_name": source_name,
                    "classification": "confusion",
                    "file_type": FileType.UNKNOWN.value,
                    "source_artifacts": [],
                    "published_artifacts": [],
                    "reference_proof": {"status": "source_read_error"},
                    "outcome": "blocked",
                    "reasons": ["source_read_error"],
                }
            )
            continue
        detection, _ = _detect(source)
        file_type = detection.selected or FileType.UNKNOWN
        audit = _matching_audit(audits.get(source_path.name, ()), _fingerprint(source))
        source_artifacts = _source_artifact_records(source, file_type)
        if file_type is FileType.EML:
            repaired_source_artifacts = _repaired_eml_source_artifact_records(source, audit)
            if repaired_source_artifacts is not None:
                source_artifacts = repaired_source_artifacts
        published_artifacts = _published_artifact_records(audit, output_dir, file_type)
        outcome, reasons = _outcome(source_artifacts, published_artifacts, file_type, audit)
        entries.append(
            {
                "source_name": source_name,
                "classification": "target" if file_type is not FileType.UNKNOWN else "confusion",
                "file_type": file_type.value,
                "source_artifacts": source_artifacts,
                "published_artifacts": published_artifacts,
                "reference_proof": _reference_proof(source, reference_dir),
                "outcome": outcome,
                "reasons": reasons,
            }
        )
    return {"schema_version": 1, "entries": entries}
