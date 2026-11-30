from __future__ import annotations

import importlib
import json
import multiprocessing
import os
import re
import shutil
from dataclasses import dataclass, replace
from hashlib import sha256
from importlib.resources import as_file, files
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from typing import Any, Callable, TypeVar
from uuid import uuid4

from recover_tool.core.audit import serialize_audit, write_audit_new
from recover_tool.core.artifacts import (
    PublishedArtifact,
    StagedArtifact,
    StagedArtifacts,
    publish_staged_artifacts_new,
    stage_artifacts_new,
)
from recover_tool.core.candidates import rank_candidates
from recover_tool.core.io import atomic_move_new, atomic_publish_new, read_source
from recover_tool.core.model import (
    CandidateResult,
    DamageIssue,
    DecisionState,
    DetectionResult,
    Evidence,
    FileType,
    FormatEvidence,
    PatchPlan,
    RecoveredArtifact,
    RecoveredArtifacts,
    RecoveredText,
    ValidationResult,
)
from recover_tool.core.patches import apply_patch_plan
from recover_tool.detection.fusion import (
    DiagnosticAdapter,
    ThresholdConfig,
    escalate_detection,
    fuse_evidence,
)
from recover_tool.formats.eml.detect import detect_eml
from recover_tool.formats.eml.extract import extract_eml_artifacts
from recover_tool.formats.eml.parse import parse_eml
from recover_tool.formats.eml.repair import diagnose_eml, generate_eml_plans
from recover_tool.formats.jpeg.detect import detect_jpeg
from recover_tool.formats.jpeg.extract import extract_jpeg_artifacts
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.repair import diagnose_jpeg, generate_hard_jpeg_plans
from recover_tool.formats.jpeg.priors import JpegPrior, build_jpeg_prior_index, load_jpeg_prior_pack
from recover_tool.formats.jpeg.validate import validate_jpeg_bytes
from recover_tool.formats.pdf.detect import detect_pdf
from recover_tool.formats.pdf.extract import extract_pdf_artifacts
from recover_tool.formats.pdf.parse import parse_pdf
from recover_tool.formats.pdf.repair import diagnose_pdf, generate_pdf_plans
from recover_tool.formats.pdf.page_layout import recover_page_layout
from recover_tool.generic_priors import (
    generic_prior_catalog,
    generic_prior_ids_for_plan,
    generic_prior_policy,
)


_TYPE_ORDER = (FileType.JPEG, FileType.PDF, FileType.EML)
_TEXT_ARTIFACT_BYTE_LIMIT = 4 * 1024 * 1024
_EXTENSIONS = {FileType.JPEG: ".jpg", FileType.PDF: ".pdf", FileType.EML: ".eml"}
_VALIDATORS = {
    "jpeg": "recover_tool.formats.jpeg.validate:validate_jpeg",
    "pdf": "recover_tool.formats.pdf.validate:validate_pdf",
    "eml": "recover_tool.formats.eml.validate:validate_eml",
}
_WINDOWS_RESERVED = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{number}" for number in range(1, 10)),
    *(f"LPT{number}" for number in range(1, 10)),
}
_STEM_LIMIT = 80
_PROCESS_CLEANUP_SECONDS = 0.25
_BUNDLED_JPEG_PRIOR_PACK = "default-jpeg-structural-priors.json"
_UNBOUNDED_CANDIDATE_LIMIT = (1 << 31) - 1
_CandidateT = TypeVar("_CandidateT")


def _candidate_generation_limit(configured: int) -> int:
    """Map the public zero sentinel to an effectively unbounded generator limit."""

    return _UNBOUNDED_CANDIDATE_LIMIT if configured <= 0 else configured


def _limit_candidates(
    items: tuple[_CandidateT, ...], configured: int
) -> tuple[_CandidateT, ...]:
    """Apply a positive candidate cap; zero preserves the complete finite tuple."""

    return items if configured <= 0 else items[:configured]


@dataclass(frozen=True, slots=True)
class RecoveryConfig:
    # Competition recovery has no wall-clock budget: zero maps to an infinite
    # deadline, while callers may still set a finite operational limit.
    # Competition-safe default: enough time for deep structural recovery;
    # explicitly passing 0 keeps the documented unlimited-search mode.
    per_file_seconds: float = 300.0
    max_bytes: int = 256 * 1024 * 1024
    # Zero is the public convention for an unbounded candidate search.
    # Keep candidate exploration useful by default while allowing explicit 0
    # for an unbounded search.
    max_candidates: int = 1024
    workers: int = min(os.cpu_count() or 1, 4)
    batch_seconds: float = 0.0
    threshold_config: ThresholdConfig | None = None
    jpeg_prior_libraries: tuple[Path, ...] = ()
    jpeg_prior_packs: tuple[Path, ...] = ()
    jpeg_priors: tuple[JpegPrior, ...] = ()


@dataclass(frozen=True, slots=True)
class RecoveryOutcome:
    source_path: Path
    file_type: FileType
    detection_state: DecisionState
    output_path: Path | None
    audit_path: Path
    selected_sha256: str | None
    warnings: tuple[str, ...]
    artifact_paths: tuple[Path, ...] = ()


def _deadline_from_seconds(started_at: float, seconds: float) -> float:
    """Convert the public timeout convention into an absolute deadline."""
    return float("inf") if seconds <= 0.0 else started_at + seconds


def _load_configured_jpeg_priors(config: RecoveryConfig) -> tuple[JpegPrior, ...]:
    """Load bundled and explicitly configured offline sources once before workers start."""
    resource = files("recover_tool.resources").joinpath(_BUNDLED_JPEG_PRIOR_PACK)
    with as_file(resource) as bundled_pack:
        priors = list(load_jpeg_prior_pack(bundled_pack))
    priors.extend(build_jpeg_prior_index(config.jpeg_prior_libraries))
    for pack in config.jpeg_prior_packs:
        priors.extend(load_jpeg_prior_pack(pack))
    unique: dict[tuple[str, bytes], JpegPrior] = {}
    for prior in priors:
        key = (prior.record_id, prior.header)
        unique.setdefault(key, prior)
    return tuple(unique.values())


def _batch_local_jpeg_priors(source_root: Path) -> tuple[JpegPrior, ...]:
    """Index complete peer JPEG headers without carrying peer image payloads."""
    indexed = build_jpeg_prior_index((Path(source_root),), recursive=False)
    return tuple(
        replace(
            prior,
            data=None,
            source_name="batch-local complete JPEG headers",
        )
        for prior in indexed
    )


def _merge_jpeg_priors(*groups: tuple[JpegPrior, ...]) -> tuple[JpegPrior, ...]:
    """Keep one deterministic structural record for every normalized header."""
    unique: dict[bytes, JpegPrior] = {}
    for group in groups:
        for prior in group:
            unique.setdefault(prior.header, prior)
    return tuple(unique.values())


@dataclass(frozen=True, slots=True)
class _Destinations:
    audit_path: Path
    jpeg_path: Path
    pdf_path: Path
    eml_path: Path
    staging_path: Path
    artifact_staging_dir: Path

    def output_path(self, file_type: FileType) -> Path:
        if file_type is FileType.JPEG:
            return self.jpeg_path
        if file_type is FileType.PDF:
            return self.pdf_path
        if file_type is FileType.EML:
            return self.eml_path
        raise ValueError("UNKNOWN has no output path")

    @property
    def output_paths(self) -> tuple[Path, Path, Path]:
        return self.jpeg_path, self.pdf_path, self.eml_path


@dataclass(frozen=True, slots=True)
class _WorkerResult:
    outcome: RecoveryOutcome
    audit_json: str
    staging_path: Path | None
    staged_artifacts: StagedArtifacts | None = None


@dataclass(slots=True)
class _BatchJob:
    path: Path
    destinations: _Destinations
    process: Any
    connection: Any
    deadline: float
    latest_audit_json: str | None = None


def _empty_detection() -> DetectionResult:
    return DetectionResult(
        FileType.UNKNOWN,
        DecisionState.FINAL_UNKNOWN,
        {file_type: 0.0 for file_type in _TYPE_ORDER},
        (),
        (),
        0.0,
    )


def _deduplicate(items: list[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(items))


def _safe_stem(path: Path) -> str:
    stem = path.stem.strip()
    if re.fullmatch(r"[0-9]+", stem):
        stem = f"{int(stem):02d}"
    else:
        stem = re.sub(r"[\x00-\x1f<>:\"/\\|?*\s]+", "_", stem).strip(" ._")
        stem = re.sub(r"_+", "_", stem)
        if not stem:
            stem = "recovered"
        if stem.upper() in _WINDOWS_RESERVED:
            stem = f"_{stem}"
    return stem[:_STEM_LIMIT]


def _canonical(path: Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _suffixed_stem(stem: str, ordinal: int) -> str:
    suffix = "" if ordinal == 1 else f"-{ordinal}"
    return f"{stem[: max(1, _STEM_LIMIT - len(suffix))]}{suffix}"


def _candidate_destinations(
    source: Path,
    output_dir: Path,
    audit_dir: Path,
    stem: str,
) -> tuple[Path, Path, Path, Path]:
    output_root = Path(output_dir)
    audit_root = Path(audit_dir)
    return (
        output_root / f"{stem}.jpg",
        output_root / f"{stem}.pdf",
        output_root / f"{stem}.eml",
        audit_root / f"{stem}.audit.json",
    )


def _reserve_destinations(
    sources: tuple[Path, ...],
    output_dir: Path,
    audit_dir: Path,
) -> dict[Path, _Destinations]:
    reserved = {_canonical(path) for path in sources}
    result: dict[Path, _Destinations] = {}
    for source in sources:
        base = _safe_stem(source)
        ordinal = 1
        while True:
            stem = _suffixed_stem(base, ordinal)
            jpeg, pdf, eml, audit = _candidate_destinations(source, output_dir, audit_dir, stem)
            candidates = (jpeg, pdf, eml, audit)
            if all(_canonical(path) not in reserved and not path.exists() for path in candidates):
                break
            ordinal += 1
        reserved.update(_canonical(path) for path in candidates)
        output_root = Path(output_dir)
        while True:
            staging = output_root / f".{stem}.{uuid4().hex}.stage"
            if _canonical(staging) not in reserved and not staging.exists():
                break
        reserved.add(_canonical(staging))
        artifact_staging_dir = output_root / f".{stem}.{uuid4().hex}.artifacts"
        result[source] = _Destinations(audit, jpeg, pdf, eml, staging, artifact_staging_dir)
    return result


def _detect(
    data: bytes,
    on_progress: Callable[[DetectionResult, tuple[str, ...]], None] | None = None,
    threshold_config: ThresholdConfig | None = None,
) -> tuple[DetectionResult, tuple[str, ...]]:
    detectors: tuple[tuple[FileType, Callable[[bytes], FormatEvidence]], ...] = (
        (FileType.JPEG, detect_jpeg),
        (FileType.PDF, detect_pdf),
        (FileType.EML, detect_eml),
    )
    results: list[FormatEvidence] = []
    warnings: list[str] = []
    for file_type, detector in detectors:
        try:
            results.append(detector(data))
        except Exception as error:
            detail = f"detector_crash:{file_type.value.lower()}:{type(error).__name__}"
            warnings.append(detail)
            results.append(
                FormatEvidence(
                    file_type,
                    0.0,
                    (),
                    (Evidence(detail, -1.0, None, detail),),
                    0.0,
                )
            )
        if on_progress is not None:
            on_progress(
                fuse_evidence(tuple(results), threshold_config=threshold_config),
                tuple(warnings),
            )
    return fuse_evidence(tuple(results), threshold_config=threshold_config), tuple(warnings)


def _load_validator(name: str) -> Callable[[Path], ValidationResult]:
    target = _VALIDATORS.get(name, name)
    module_name, separator, attribute = target.partition(":")
    if not separator or not module_name or not attribute:
        raise ValueError("invalid validator name")
    validator = getattr(importlib.import_module(module_name), attribute)
    if not callable(validator):
        raise TypeError("validator is not callable")
    return validator


def _validator_process(path: str, name: str, connection: Any) -> None:
    try:
        result = _load_validator(name)(Path(path))
        if not isinstance(result, ValidationResult):
            raise TypeError("validator returned an invalid result")
        connection.send(("ok", result))
    except BaseException as error:
        try:
            connection.send(("error", type(error).__name__))
        except (BrokenPipeError, EOFError, OSError):
            pass
    finally:
        connection.close()


def _stop_process(process: Any) -> None:
    if process.is_alive():
        process.terminate()
        process.join(_PROCESS_CLEANUP_SECONDS)
    if process.is_alive() and hasattr(process, "kill"):
        process.kill()
        process.join(_PROCESS_CLEANUP_SECONDS)


def _run_validator(
    path: Path,
    name: str,
    budget_seconds: float,
) -> tuple[ValidationResult | None, tuple[str, ...]]:
    if budget_seconds <= 0:
        return None, (f"validator_timeout:{name}",)
    context = multiprocessing.get_context("spawn")
    receiving, sending = context.Pipe(duplex=False)
    process = context.Process(
        target=_validator_process,
        args=(str(Path(path)), name, sending),
        daemon=False,
    )
    started = False
    try:
        process.start()
        started = True
        sending.close()
        process.join(budget_seconds)
        if process.is_alive():
            _stop_process(process)
            return None, (f"validator_timeout:{name}",)
        try:
            status, payload = receiving.recv() if receiving.poll() else ("error", None)
        except (EOFError, OSError):
            status, payload = "error", None
        if status == "ok" and isinstance(payload, ValidationResult):
            return payload, ()
        return None, (f"validator_crash:{name}",)
    except (OSError, RuntimeError, ValueError):
        if started:
            _stop_process(process)
        return None, (f"validator_crash:{name}",)
    finally:
        sending.close()
        receiving.close()
        if started:
            _stop_process(process)
        process.close()


def _diagnose_and_plan(
    file_type: FileType,
    data: bytes,
    max_candidates: int,
    jpeg_priors: tuple[JpegPrior, ...] = (),
) -> tuple[tuple[DamageIssue, ...], tuple[PatchPlan, ...]]:
    if file_type is FileType.JPEG:
        structure = parse_jpeg(data)
        return (
            diagnose_jpeg(data, structure),
            generate_hard_jpeg_plans(data, structure, max_candidates=max_candidates, jpeg_priors=jpeg_priors),
        )
    if file_type is FileType.PDF:
        graph = parse_pdf(data)
        return diagnose_pdf(data, graph), generate_pdf_plans(data, graph)[:max_candidates]
    if file_type is FileType.EML:
        structure = parse_eml(data)
        return diagnose_eml(data, structure), generate_eml_plans(data, structure)[:max_candidates]
    return (), ()


def _parse_structure(data: bytes, file_type: FileType) -> Any:
    if file_type is FileType.JPEG:
        return parse_jpeg(data)
    if file_type is FileType.PDF:
        return parse_pdf(data)
    if file_type is FileType.EML:
        return parse_eml(data)
    return None


def _extract_artifacts(
    data: bytes,
    file_type: FileType,
    structure: Any,
) -> RecoveredArtifacts:
    if file_type is FileType.EML:
        return extract_eml_artifacts(data, structure)
    if file_type is FileType.PDF:
        return extract_pdf_artifacts(data, structure)
    if file_type is FileType.JPEG:
        return extract_jpeg_artifacts(data)
    return RecoveredArtifacts("", ())


def _merge_ranges(ranges: list[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if start >= end:
            continue
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return tuple(merged)


def _candidate_source_ranges(
    source: bytes,
    candidate: bytes,
    plan: PatchPlan,
    candidate_ranges: tuple[tuple[int, int], ...],
) -> tuple[tuple[int, int], ...]:
    segments: list[tuple[int, int, int]] = []
    source_cursor = 0
    candidate_cursor = 0
    for operation in sorted(plan.operations, key=lambda item: (item.offset, item.delete_length)):
        unchanged = operation.offset - source_cursor
        if unchanged > 0:
            segments.append((candidate_cursor, candidate_cursor + unchanged, source_cursor))
            candidate_cursor += unchanged
        candidate_cursor += len(operation.data)
        source_cursor = operation.offset + operation.delete_length
    if source_cursor < len(source):
        segments.append((candidate_cursor, candidate_cursor + len(source) - source_cursor, source_cursor))

    source_ranges: list[tuple[int, int]] = []
    for start, end in candidate_ranges:
        raw = candidate[start:end]
        direct = source.find(raw) if raw else -1
        if direct >= 0 and source.find(raw, direct + 1) < 0:
            source_ranges.append((direct, direct + len(raw)))
            continue
        for candidate_start, candidate_end, original_start in segments:
            overlap_start = max(start, candidate_start)
            overlap_end = min(end, candidate_end)
            if overlap_start < overlap_end:
                mapped_start = original_start + overlap_start - candidate_start
                source_ranges.append((mapped_start, mapped_start + overlap_end - overlap_start))
    return _merge_ranges(source_ranges)


def _selected_artifacts_with_source_provenance(
    source: bytes,
    candidate: bytes,
    file_type: FileType,
    plan: PatchPlan,
) -> RecoveredArtifacts:
    extracted = _extract_artifacts(candidate, file_type, _parse_structure(candidate, file_type))
    extracted_chunks = extracted.text_chunks
    if not extracted_chunks and extracted.text and extracted.text_source_ranges:
        extracted_chunks = (RecoveredText(extracted.text, extracted.text_source_ranges),)
    text_chunks = tuple(
        RecoveredText(
            chunk.text,
            _candidate_source_ranges(source, candidate, plan, chunk.source_ranges),
            chunk.warnings,
        )
        for chunk in extracted_chunks
    )
    text_chunks = tuple(chunk for chunk in text_chunks if chunk.source_ranges)
    text_ranges = _merge_ranges(
        [source_range for chunk in text_chunks for source_range in chunk.source_ranges]
    )
    images = tuple(
        replace(
            image,
            source_ranges=_candidate_source_ranges(
                source, candidate, plan, image.source_ranges
            ),
        )
        for image in extracted.images
    )
    images = tuple(image for image in images if image.source_ranges)
    text = "".join(chunk.text for chunk in text_chunks)
    return RecoveredArtifacts(text, images, extracted.warnings, text_ranges, text_chunks)


def _text_chunks(artifacts: RecoveredArtifacts) -> tuple[RecoveredText, ...]:
    if artifacts.text_chunks:
        return artifacts.text_chunks
    if artifacts.text and artifacts.text_source_ranges:
        return (RecoveredText(artifacts.text, artifacts.text_source_ranges),)
    return ()


def _ranges_overlap(
    first: tuple[tuple[int, int], ...],
    second: tuple[tuple[int, int], ...],
) -> bool:
    return any(
        first_start < second_end and second_start < first_end
        for first_start, first_end in first
        for second_start, second_end in second
    )


def _bounded_text_chunks(
    chunks: list[RecoveredText],
) -> tuple[tuple[RecoveredText, ...], bool]:
    retained: list[RecoveredText] = []
    remaining = _TEXT_ARTIFACT_BYTE_LIMIT
    for index, chunk in enumerate(chunks):
        encoded = chunk.text.encode("utf-8")
        if len(encoded) <= remaining:
            retained.append(chunk)
            remaining -= len(encoded)
            if remaining == 0 and index + 1 < len(chunks):
                return tuple(retained), True
            continue
        truncated_text = encoded[:remaining].decode("utf-8", errors="ignore")
        if truncated_text:
            retained.append(
                replace(
                    chunk,
                    text=truncated_text,
                    warnings=_deduplicate([*chunk.warnings, "text_union_truncated"]),
                )
            )
        return tuple(retained), True
    return tuple(retained), False


def _merge_artifacts(
    source: RecoveredArtifacts,
    selected: RecoveredArtifacts,
    *,
    prefer_selected_text: bool = False,
) -> RecoveredArtifacts:
    selected_text_chunks = _text_chunks(selected)
    if prefer_selected_text and selected.text:
        text_ranges = source.text_source_ranges or selected.text_source_ranges
        chunk_warnings = _deduplicate([
            warning for chunk in selected_text_chunks for warning in chunk.warnings
        ])
        text_chunks = [RecoveredText(selected.text, text_ranges, chunk_warnings)]
        selected_text_chunks = ()
    else:
        text_chunks = list(_text_chunks(source))
    matched_identical: set[int] = set()
    for selected_chunk in selected_text_chunks:
        overlapping = [
            index
            for index, source_chunk in enumerate(text_chunks)
            if _ranges_overlap(source_chunk.source_ranges, selected_chunk.source_ranges)
        ]
        identical = [
            index
            for index, source_chunk in enumerate(text_chunks)
            if source_chunk.text == selected_chunk.text and id(source_chunk) not in matched_identical
        ]
        if identical:
            overlapping_identical = next((index for index in identical if index in overlapping), None)
            matched = overlapping_identical if overlapping_identical is not None else identical[0]
            matched_identical.add(id(text_chunks[matched]))
            continue
        for index in reversed(overlapping):
            del text_chunks[index]
        text_chunks.append(selected_chunk)
    text_chunks.sort(
        key=lambda chunk: (
            min((start for start, _ in chunk.source_ranges), default=len(source.text)),
            chunk.source_ranges,
            chunk.text,
        )
    )
    bounded_text_chunks, text_was_truncated = _bounded_text_chunks(text_chunks)
    text_chunks = list(bounded_text_chunks)
    text = "".join(chunk.text for chunk in text_chunks)
    text_ranges = _merge_ranges(
        [source_range for chunk in text_chunks for source_range in chunk.source_ranges]
    )
    images: list[RecoveredArtifact] = []
    seen: set[tuple[bytes, str | None]] = set()
    source_images = {(image.data, image.media_type): image for image in source.images}
    for image in (*selected.images, *source.images):
        key = (image.data, image.media_type)
        if key not in seen:
            seen.add(key)
            source_image = source_images.get(key)
            if source_image is not None:
                image = replace(
                    image,
                    source_ranges=source_image.source_ranges,
                    warnings=_deduplicate([*source_image.warnings, *image.warnings]),
                )
            images.append(image)
    warnings = _deduplicate([*source.warnings, *selected.warnings])
    if text_was_truncated:
        warnings = _deduplicate([*warnings, "text_union_truncated"])
    return RecoveredArtifacts(text, tuple(images), warnings, text_ranges, tuple(text_chunks))


def _restage_selected_artifacts(
    staged: StagedArtifacts,
    output_dir: Path,
    stem: str,
    artifacts: RecoveredArtifacts,
    *,
    text_bom: bool = False,
) -> StagedArtifacts:
    selected_dir = staged.staging_dir / ".selected"
    selected = stage_artifacts_new(selected_dir, output_dir, stem, artifacts, text_bom=text_bom)
    return StagedArtifacts(staged.staging_dir, selected.entries, selected.warnings)


def _artifact_audit_records(
    entries: tuple[StagedArtifact, ...] | tuple[PublishedArtifact, ...],
) -> tuple[dict[str, Any], ...]:
    records: list[dict[str, Any]] = []
    for entry in entries:
        records.append(
            {
                "kind": entry.kind,
                "media_type": entry.media_type,
                "path": entry.filename if isinstance(entry, StagedArtifact) else entry.path.name,
                "source_ranges": entry.source_ranges,
                "warnings": entry.warnings,
            }
        )
    return tuple(records)


class _PipelineAdapter(DiagnosticAdapter):
    def __init__(
        self,
        file_type: FileType,
        source_path: Path,
        deadline: float,
        max_candidates: int,
        jpeg_priors: tuple[JpegPrior, ...] = (),
    ) -> None:
        self.file_type = file_type
        self.source_path = source_path
        self.deadline = deadline
        self.max_candidates = max(0, max_candidates)
        self.jpeg_priors = jpeg_priors
        self.source_validation: ValidationResult | None = None
        self.source_data: bytes | None = None
        self.issues: tuple[DamageIssue, ...] = ()
        self.built: tuple[tuple[PatchPlan, bytes], ...] | None = None
        self.validations: dict[str, ValidationResult] = {}
        self.warnings: list[str] = []
        self.on_change: Callable[[], None] | None = None

    @property
    def validator_name(self) -> str:
        return self.file_type.value.lower()

    def _budget(self) -> float:
        return min(20.0, max(0.0, self.deadline - monotonic()))

    def validate_source(self, data: bytes) -> ValidationResult:
        self.source_data = data
        if self.source_validation is None:
            result, warnings = _run_validator(self.source_path, self.validator_name, self._budget())
            self.warnings.extend(warnings)
            self.source_validation = result or ValidationResult(False, 0.0, 0.0, warnings, {})
            if self.on_change is not None:
                self.on_change()
        return self.source_validation

    def build_candidates(self, data: bytes) -> tuple[tuple[PatchPlan, bytes], ...]:
        self.source_data = data
        if self.built is not None:
            return self.built
        self.issues, plans = _diagnose_and_plan(
            self.file_type,
            data,
            _candidate_generation_limit(self.max_candidates),
            self.jpeg_priors,
        )
        candidates: list[tuple[PatchPlan, bytes]] = []
        for plan in _limit_candidates(plans, self.max_candidates):
            try:
                candidate_data = apply_patch_plan(data, plan)
                if self.file_type is FileType.JPEG and not any(
                    assumption.startswith("output_sha256=")
                    for assumption in plan.assumptions
                ):
                    plan = replace(
                        plan,
                        assumptions=plan.assumptions
                        + (f"output_sha256={sha256(candidate_data).hexdigest()}",),
                    )
                candidates.append((plan, candidate_data))
            except Exception as error:
                self.warnings.append(f"candidate_build_error:{plan.name}:{type(error).__name__}")
        self.built = tuple(candidates)
        if self.on_change is not None:
            self.on_change()
        return self.built

    @staticmethod
    def _candidate_validation_key(data: bytes, plan: PatchPlan) -> str:
        output_digest = sha256(data).hexdigest()
        plan_identity = json.dumps(
            {
                "name": plan.name,
                "operations": [
                    {
                        "kind": operation.kind.value,
                        "offset": operation.offset,
                        "delete_length": operation.delete_length,
                        "data": operation.data.hex(),
                        "reason": operation.reason,
                    }
                    for operation in plan.operations
                ],
                "assumptions": list(plan.assumptions),
                "estimated_cost": plan.estimated_cost,
                "source_preservation": plan.source_preservation,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        plan_digest = sha256(plan_identity.encode("utf-8")).hexdigest()
        return f"{output_digest}:{plan_digest}"

    def validate_candidate(self, path: Path, plan: PatchPlan) -> ValidationResult:
        try:
            candidate_data = path.read_bytes()
        except OSError as error:
            warning = f"candidate_read_error:{type(error).__name__}"
            self.warnings.append(warning)
            return ValidationResult(False, 0.0, 0.0, (warning,), {})
        key = self._candidate_validation_key(candidate_data, plan)
        cached = self.validations.get(key)
        if cached is not None:
            return cached
        if self.file_type is FileType.JPEG:
            validation = validate_jpeg_bytes(
                candidate_data,
                recovery_plan=plan,
                damaged_source=self.source_data,
            )
        else:
            result, warnings = _run_validator(path, self.validator_name, self._budget())
            self.warnings.extend(warnings)
            validation = result or ValidationResult(False, 0.0, 0.0, warnings, {})
        self.validations[key] = validation
        if self.on_change is not None:
            self.on_change()
        return validation


def _audit_payload(
    source_path: Path,
    source_size: int | None,
    source_sha256: str | None,
    detection: DetectionResult,
    source_validations: dict[FileType, ValidationResult],
    issues: tuple[DamageIssue, ...],
    candidates: tuple[CandidateResult, ...],
    selected: CandidateResult | None,
    output_path: Path | None,
    selected_sha256: str | None,
    warnings: tuple[str, ...],
    stage1_detection: DetectionResult | None = None,
    artifacts: tuple[dict[str, Any], ...] = (),
) -> dict[str, Any]:
    if stage1_detection is None:
        stage1_detection = detection
    candidates = tuple(_audit_candidate(candidate) for candidate in candidates)
    selected = _audit_candidate(selected) if selected is not None else None
    return {
        "schema_version": 1,
        "source_path": source_path,
        "source_size": source_size,
        "source_sha256": source_sha256,
        "generic_priors": generic_prior_catalog(),
        "prior_policy": generic_prior_policy(),
        "detection": detection,
        "detection_stage1": stage1_detection,
        "source_validations": source_validations,
        "issues": issues,
        "candidates": candidates,
        "selected": selected,
        "output_path": output_path,
        "selected_sha256": selected_sha256,
        "artifacts": artifacts,
        "warnings": warnings,
    }


def _audit_plan_assumptions(assumptions: tuple[str, ...]) -> tuple[str, ...]:
    """Add stable audit labels for source-derived JPEG topology evidence."""
    summaries: list[str] = []
    for assumption in assumptions:
        if assumption.startswith("dimension source: "):
            summaries.append(f"dimension_source={assumption.removeprefix('dimension source: ')}")
        elif assumption.startswith("entropy region: "):
            summaries.append(f"entropy_region={assumption.removeprefix('entropy region: ')}")
    return tuple(dict.fromkeys((*assumptions, *summaries)))


def _audit_candidate(candidate: CandidateResult) -> CandidateResult:
    assumptions = _audit_plan_assumptions(candidate.plan.assumptions)
    prior_ids = generic_prior_ids_for_plan(candidate.plan.name, assumptions)
    return replace(
        candidate,
        plan=replace(
            candidate.plan,
            assumptions=assumptions + tuple(f"generic_prior={prior_id}" for prior_id in prior_ids),
        ),
    )


def _base_failure_payload(source: Path, warning: str) -> dict[str, Any]:
    return _audit_payload(
        source,
        None,
        None,
        _empty_detection(),
        {},
        (),
        (),
        None,
        None,
        None,
        (warning,),
    )


def _failure_payload_from_progress(
    source: Path,
    warning: str,
    audit_json: str | None,
) -> dict[str, Any]:
    payload = json.loads(audit_json) if audit_json is not None else json.loads(serialize_audit(_base_failure_payload(source, warning)))
    detection = payload.get("detection") or json.loads(serialize_audit(_empty_detection()))
    conflicts = list(detection.get("conflicts") or ())
    conflicts.append(
        {
            "code": f"pipeline.{warning}",
            "weight": -1.0,
            "offset": None,
            "detail": warning,
        }
    )
    detection["selected"] = FileType.UNKNOWN.value
    detection["state"] = DecisionState.FINAL_UNKNOWN.value
    detection["conflicts"] = conflicts
    payload["detection"] = detection
    payload["selected"] = None
    payload["output_path"] = None
    payload["selected_sha256"] = None
    payload["warnings"] = list(dict.fromkeys([*(payload.get("warnings") or ()), warning]))
    return payload


def _emit_progress(progress: Callable[[str], None] | None, payload: dict[str, Any]) -> str:
    audit_json = serialize_audit(payload)
    if progress is not None:
        progress(audit_json)
    return audit_json


def _diagnostic_records(
    adapters: dict[FileType, _PipelineAdapter],
) -> tuple[tuple[DamageIssue, ...], tuple[CandidateResult, ...]]:
    issues: list[DamageIssue] = []
    candidates: list[CandidateResult] = []
    for file_type in _TYPE_ORDER:
        adapter = adapters[file_type]
        issues.extend(adapter.issues)
        for index, (plan, data) in enumerate(adapter.built or ()):
            validation = adapter.validations.get(adapter._candidate_validation_key(data, plan))
            if validation is None:
                validation = ValidationResult(False, 0.0, 0.0, ("candidate_not_validated",), {})
            path = Path(f"{file_type.value.lower()}-candidate-{index}{_EXTENSIONS[file_type]}")
            candidates.append(CandidateResult(plan, path, validation, 0.0))
    return tuple(issues), tuple(candidates)


def _worker_failure(
    source: Path,
    destinations: _Destinations,
    warning: str,
    audit_json: str | None = None,
    staged_artifacts: StagedArtifacts | None = None,
) -> _WorkerResult:
    payload = _failure_payload_from_progress(source, warning, audit_json)
    if staged_artifacts is not None:
        payload["artifacts"] = _artifact_audit_records(staged_artifacts.entries)
    warnings = tuple(payload["warnings"])
    outcome = RecoveryOutcome(
        source,
        FileType.UNKNOWN,
        DecisionState.FINAL_UNKNOWN,
        None,
        destinations.audit_path,
        None,
        warnings,
    )
    return _WorkerResult(
        outcome,
        json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
        None,
        staged_artifacts,
    )


def _recover_one_impl(
    path: Path,
    destinations: _Destinations,
    config: RecoveryConfig,
    deadline: float,
    progress: Callable[[str], None] | None = None,
) -> _WorkerResult:
    source_path = Path(path)
    latest_audit_json: str | None = None
    try:
        artifact = read_source(source_path, max_bytes=max(0, config.max_bytes))
    except Exception as error:
        return _worker_failure(source_path, destinations, f"source_error:{type(error).__name__}")

    warnings: list[str] = []
    latest_audit_json = _emit_progress(
        progress,
        _audit_payload(
            source_path,
            artifact.size,
            artifact.sha256,
            _empty_detection(),
            {},
            (),
            (),
            None,
            None,
            None,
            (),
        ),
    )

    def detector_progress(partial_detection: DetectionResult, partial_warnings: tuple[str, ...]) -> None:
        nonlocal latest_audit_json
        latest_audit_json = _emit_progress(
            progress,
            _audit_payload(
                source_path,
                artifact.size,
                artifact.sha256,
                partial_detection,
                {},
                (),
                (),
                None,
                None,
                None,
                partial_warnings,
            ),
        )

    stage1_detection, detector_warnings = _detect(
        artifact.data,
        detector_progress,
        config.threshold_config,
    )
    detection = stage1_detection
    warnings.extend(detector_warnings)
    latest_audit_json = _emit_progress(
        progress,
        _audit_payload(
            source_path,
            artifact.size,
            artifact.sha256,
            detection,
            {},
            (),
            (),
            None,
            None,
            None,
            _deduplicate(warnings),
        ),
    )
    if monotonic() >= deadline:
        return _worker_failure(source_path, destinations, "per_file_deadline_exceeded", latest_audit_json)

    try:
        temporary = TemporaryDirectory(prefix="recover-tool-")
    except OSError as error:
        return _worker_failure(
            source_path,
            destinations,
            f"temporary_error:{type(error).__name__}",
            latest_audit_json,
        )

    cleanup_attempted = False
    staging_path: Path | None = None
    staged_artifacts: StagedArtifacts | None = None
    try:
        root = Path(temporary.name)
        source_copy = root / "source.bin"
        source_copy.write_bytes(artifact.data)
        adapters = {
            file_type: _PipelineAdapter(
                file_type,
                source_copy,
                deadline,
                config.max_candidates,
                config.jpeg_priors,
            )
            for file_type in _TYPE_ORDER
        }

        def adapter_progress() -> None:
            nonlocal latest_audit_json
            partial_validations = {
                adapter.file_type: adapter.source_validation
                for adapter in adapters.values()
                if adapter.source_validation is not None
            }
            partial_issues, partial_candidates = _diagnostic_records(adapters)
            partial_warnings = _deduplicate(
                [*warnings, *(warning for adapter in adapters.values() for warning in adapter.warnings)]
            )
            latest_audit_json = _emit_progress(
                progress,
                _audit_payload(
                    source_path,
                    artifact.size,
                    artifact.sha256,
                    detection,
                    partial_validations,
                    partial_issues,
                    partial_candidates,
                    None,
                    None,
                    None,
                    partial_warnings,
                    artifacts=_artifact_audit_records(
                        staged_artifacts.entries if staged_artifacts is not None else ()
                    ),
                ),
            )

        for adapter in adapters.values():
            adapter.on_change = adapter_progress
        if detection.state in {DecisionState.AMBIGUOUS, DecisionState.UNKNOWN_CANDIDATE}:
            detection = escalate_detection(
                artifact.data,
                detection,
                adapters,
                budget_seconds=max(0.0, deadline - monotonic()),
            )
        source_validations = {
            adapter.file_type: adapter.source_validation
            for adapter in adapters.values()
            if adapter.source_validation is not None
        }
        for adapter in adapters.values():
            warnings.extend(adapter.warnings)
        issues, diagnostic_candidates = _diagnostic_records(adapters)
        latest_audit_json = _emit_progress(
            progress,
            _audit_payload(
                source_path,
                artifact.size,
                artifact.sha256,
                detection,
                source_validations,
                issues,
                diagnostic_candidates,
                None,
                None,
                None,
                _deduplicate(warnings),
                stage1_detection=stage1_detection,
            ),
        )
        final_type = detection.selected if detection.selected in _TYPE_ORDER else FileType.UNKNOWN
        text_bom = final_type is FileType.PDF
        if final_type is FileType.UNKNOWN:
            cleanup_attempted = True
            try:
                temporary.cleanup()
            except OSError as error:
                warnings.append(f"temporary_cleanup_error:{type(error).__name__}")
            issues, diagnostic_candidates = _diagnostic_records(adapters)
            payload = _audit_payload(
                source_path,
                artifact.size,
                artifact.sha256,
                detection,
                source_validations,
                issues,
                diagnostic_candidates,
                None,
                None,
                None,
                _deduplicate(warnings),
                stage1_detection=stage1_detection,
            )
            return _WorkerResult(
                RecoveryOutcome(
                    source_path,
                    FileType.UNKNOWN,
                    detection.state,
                    None,
                    destinations.audit_path,
                    None,
                    _deduplicate(warnings),
                ),
                serialize_audit(payload),
                None,
            )

        source_artifacts = RecoveredArtifacts("", ())
        try:
            structure = _parse_structure(artifact.data, final_type)
            source_artifacts = _extract_artifacts(artifact.data, final_type, structure)
            staged_artifacts = stage_artifacts_new(
                destinations.artifact_staging_dir,
                destinations.jpeg_path.parent,
                destinations.jpeg_path.stem,
                source_artifacts,
                text_bom=text_bom,
            )
            warnings.extend(staged_artifacts.warnings)
        except Exception as error:
            warnings.append(f"artifact_stage_error:{type(error).__name__}")

        latest_audit_json = _emit_progress(
            progress,
            _audit_payload(
                source_path,
                artifact.size,
                artifact.sha256,
                detection,
                source_validations,
                issues,
                diagnostic_candidates,
                None,
                None,
                None,
                _deduplicate(warnings),
                stage1_detection=stage1_detection,
                artifacts=_artifact_audit_records(
                    staged_artifacts.entries if staged_artifacts is not None else ()
                ),
            ),
        )

        adapter = adapters[final_type]
        source_validation = adapter.validate_source(artifact.data)
        source_validations[final_type] = source_validation
        if final_type is FileType.EML and source_validation.loadable:
            # A permissive mail parser can load a message whose first body
            # lines are actually transport/MIME headers after a premature
            # separator.  Prefer only evidence-backed EML repairs when that
            # condition generates a strictly reparsed candidate.
            eml_repairs = adapter.build_candidates(artifact.data)
            built = eml_repairs or ((PatchPlan("source_passthrough", (), (), 0.0, 1.0), artifact.data),)
        elif (
            final_type is FileType.JPEG
            and source_validation.loadable
            and (
                source_validation.warnings
                or float(source_validation.metrics.get("discarded_mcus", 0.0)) > 0.0
                or float(source_validation.metrics.get("entropy_preservation", 1.0)) < 1.0
                or float(source_validation.metrics.get("issue_count", 0.0)) > 0.0
            )
        ):
            # A truncated JPEG can still decode a visually plausible prefix.
            # Keep that source candidate, but also evaluate coefficient-level
            # repairs so verified MCU recovery is not discarded merely because
            # a permissive decoder accepts the damaged source.
            repaired = adapter.build_candidates(artifact.data)
            built = (
                (PatchPlan("source_passthrough", (), (), 0.0, 1.0), artifact.data),
                *repaired,
            )
        else:
            built = (
                ((PatchPlan("source_passthrough", (), (), 0.0, 1.0), artifact.data),)
                if source_validation.loadable
                else adapter.build_candidates(artifact.data)
            )
        if final_type is FileType.PDF and not source_validation.loadable:
            try:
                layout = recover_page_layout(artifact.data, structure, source_artifacts)
                if layout is not None:
                    built = ((layout, layout.operations[0].data), *built)
            except Exception as error:
                warnings.append(f"page_layout_unavailable:{type(error).__name__}")
        materialized: list[CandidateResult] = []
        for index, (plan, candidate_data) in enumerate(
            _limit_candidates(built, config.max_candidates)
        ):
            if monotonic() >= deadline:
                warnings.extend(adapter.warnings)
                issues, _ = _diagnostic_records(adapters)
                partial_payload = _audit_payload(
                    source_path,
                    artifact.size,
                    artifact.sha256,
                    detection,
                    source_validations,
                    issues,
                    tuple(materialized),
                    None,
                    None,
                    None,
                    _deduplicate(warnings),
                    stage1_detection=stage1_detection,
                    artifacts=_artifact_audit_records(
                        staged_artifacts.entries if staged_artifacts is not None else ()
                    ),
                )
                return _worker_failure(
                    source_path,
                    destinations,
                    "per_file_deadline_exceeded",
                    serialize_audit(partial_payload),
                    staged_artifacts,
                )
            candidate_path = root / f"candidate-{index}{_EXTENSIONS[final_type]}"
            candidate_path.write_bytes(candidate_data)
            validation = adapter.validate_candidate(candidate_path, plan)
            materialized.append(CandidateResult(plan, candidate_path, validation, 0.0))
            current_issues, _ = _diagnostic_records(adapters)
            latest_audit_json = _emit_progress(
                progress,
                _audit_payload(
                    source_path,
                    artifact.size,
                    artifact.sha256,
                    detection,
                    source_validations,
                    current_issues,
                    tuple(
                        replace(candidate, output_path=Path(candidate.output_path.name))
                        for candidate in materialized
                    ),
                    None,
                    None,
                    None,
                    _deduplicate([*warnings, *adapter.warnings]),
                    stage1_detection=stage1_detection,
                    artifacts=_artifact_audit_records(
                        staged_artifacts.entries if staged_artifacts is not None else ()
                    ),
                ),
            )

        candidates = tuple(materialized)
        ranked = rank_candidates(source_validation, candidates)
        output_path: Path | None = None
        selected_sha256: str | None = None
        selected: CandidateResult | None = None
        if ranked:
            best = ranked[0]
            candidate_data = best.output_path.read_bytes()
            atomic_publish_new(candidate_data, destinations.staging_path)
            staging_path = destinations.staging_path
            output_path = destinations.output_path(final_type)
            selected_sha256 = sha256(candidate_data).hexdigest()
            selected = replace(best, output_path=output_path)
            try:
                # Re-extract artifacts from the selected repaired bytes. This
                # is important for EML/PDF repairs that restore MIME/page
                # structure: source extraction may have been truncated before
                # the repair became parseable.
                selected_data_artifacts = RecoveredArtifacts("", ())
                try:
                    selected_structure = _parse_structure(candidate_data, final_type)
                    selected_data_artifacts = _extract_artifacts(candidate_data, final_type, selected_structure)
                except Exception:
                    selected_data_artifacts = RecoveredArtifacts("", ())
                selected_artifacts = _selected_artifacts_with_source_provenance(
                    artifact.data,
                    candidate_data,
                    final_type,
                    best.plan,
                )
                if len(selected_data_artifacts.text.encode("utf-8")) > len(selected_artifacts.text.encode("utf-8")):
                    selected_artifacts = selected_data_artifacts
                merged_artifacts = _merge_artifacts(
                    source_artifacts,
                    selected_artifacts,
                    prefer_selected_text=best.plan.name == "pdf.source_page_layout",
                )
                if merged_artifacts != source_artifacts and staged_artifacts is not None:
                    staged_artifacts = _restage_selected_artifacts(
                        staged_artifacts,
                        destinations.jpeg_path.parent,
                        destinations.jpeg_path.stem,
                        merged_artifacts,
                        text_bom=text_bom,
                    )
                    warnings.extend(staged_artifacts.warnings)
            except Exception as error:
                warnings.append(f"selected_artifact_stage_error:{type(error).__name__}")

        warnings.extend(adapter.warnings)
        cleanup_attempted = True
        try:
            temporary.cleanup()
        except OSError as error:
            warnings.append(f"temporary_cleanup_error:{type(error).__name__}")
        audit_candidates = tuple(
            replace(candidate, output_path=Path(candidate.output_path.name))
            for candidate in candidates
        )
        final_issues, _ = _diagnostic_records(adapters)
        payload = _audit_payload(
            source_path,
            artifact.size,
            artifact.sha256,
            detection,
            source_validations,
            final_issues,
            audit_candidates,
            selected,
            output_path,
            selected_sha256,
            _deduplicate(warnings),
            stage1_detection=stage1_detection,
            artifacts=_artifact_audit_records(
                staged_artifacts.entries if staged_artifacts is not None else ()
            ),
        )
        outcome = RecoveryOutcome(
            source_path,
            final_type,
            detection.state,
            output_path,
            destinations.audit_path,
            selected_sha256,
            _deduplicate(warnings),
        )
        return _WorkerResult(outcome, serialize_audit(payload), staging_path, staged_artifacts)
    except Exception as error:
        return _worker_failure(
            source_path,
            destinations,
            f"pipeline_crash:{type(error).__name__}",
            latest_audit_json,
            staged_artifacts,
        )
    finally:
        if not cleanup_attempted:
            try:
                temporary.cleanup()
            except OSError:
                pass


def _worker_entry(
    source: str,
    destinations: _Destinations,
    config: RecoveryConfig,
    deadline: float,
    connection: Any,
) -> None:
    def progress(audit_json: str) -> None:
        connection.send(("progress", audit_json))

    try:
        result = _recover_one_impl(Path(source), destinations, config, deadline, progress)
        connection.send(("result", result))
    except BaseException as error:
        try:
            connection.send(("error", type(error).__name__))
        except (BrokenPipeError, EOFError, OSError):
            pass
    finally:
        connection.close()


_single_worker = _worker_entry
_batch_worker = _worker_entry


def _cleanup_staging(
    destinations: _Destinations,
    *,
    cleanup_artifacts: bool = True,
) -> tuple[str, ...]:
    try:
        if destinations.staging_path.exists():
            destinations.staging_path.unlink()
        if cleanup_artifacts and destinations.artifact_staging_dir.exists():
            shutil.rmtree(destinations.artifact_staging_dir)
    except OSError as error:
        return (f"staging_cleanup_error:{type(error).__name__}",)
    return ()


def _publish_staging(staging_path: Path, output_path: Path) -> None:
    atomic_move_new(staging_path, output_path)


def _write_final_audit(
    outcome: RecoveryOutcome,
    payload: dict[str, Any],
) -> RecoveryOutcome:
    payload["warnings"] = list(outcome.warnings)
    try:
        write_audit_new(outcome.audit_path, payload)
        return outcome
    except Exception as error:
        return replace(
            outcome,
            warnings=_deduplicate([*outcome.warnings, f"audit_write_error:{type(error).__name__}"]),
        )


def _finalize_worker_result(
    result: _WorkerResult,
    destinations: _Destinations,
) -> RecoveryOutcome:
    outcome = result.outcome
    payload = json.loads(result.audit_json)
    if result.staging_path is not None and outcome.output_path is not None:
        try:
            _publish_staging(result.staging_path, outcome.output_path)
        except Exception as error:
            cleanup_warnings = _cleanup_staging(destinations, cleanup_artifacts=False)
            warning = (
                "publish_collision"
                if isinstance(error, FileExistsError)
                else f"publish_error:{type(error).__name__}"
            )
            outcome = replace(
                outcome,
                output_path=None,
                selected_sha256=None,
                warnings=_deduplicate([*outcome.warnings, warning, *cleanup_warnings]),
            )
            payload["selected"] = None
            payload["output_path"] = None
            payload["selected_sha256"] = None
    else:
        cleanup_warnings = _cleanup_staging(destinations, cleanup_artifacts=False)
        if cleanup_warnings:
            outcome = replace(
                outcome,
                warnings=_deduplicate([*outcome.warnings, *cleanup_warnings]),
            )
    if result.staged_artifacts is not None:
        try:
            published = publish_staged_artifacts_new(
                destinations.jpeg_path.parent,
                result.staged_artifacts,
            )
        except Exception as error:
            outcome = replace(
                outcome,
                warnings=_deduplicate(
                    [*outcome.warnings, f"artifact_publish_error:{type(error).__name__}"]
                ),
            )
            payload["artifacts"] = []
        else:
            outcome = replace(
                outcome,
                artifact_paths=tuple(entry.path for entry in published.entries),
                warnings=_deduplicate([*outcome.warnings, *published.warnings]),
            )
            payload["artifacts"] = _artifact_audit_records(published.entries)
    return _write_final_audit(outcome, payload)


def _finalize_failure(
    source: Path,
    destinations: _Destinations,
    warning: str,
    latest_audit_json: str | None,
) -> RecoveryOutcome:
    cleanup_warnings = _cleanup_staging(destinations)
    payload = _failure_payload_from_progress(source, warning, latest_audit_json)
    payload["artifacts"] = []
    warnings = _deduplicate([*payload["warnings"], *cleanup_warnings])
    outcome = RecoveryOutcome(
        source,
        FileType.UNKNOWN,
        DecisionState.FINAL_UNKNOWN,
        None,
        destinations.audit_path,
        None,
        warnings,
    )
    return _write_final_audit(outcome, payload)


def _drain_connection(connection: Any) -> tuple[str | None, Any, str | None]:
    status: str | None = None
    payload: Any = None
    latest: str | None = None
    while True:
        try:
            ready = connection.poll()
        except (BrokenPipeError, EOFError, OSError):
            return status or "error", payload, latest
        if not ready:
            break
        try:
            message, value = connection.recv()
        except (EOFError, OSError):
            return status or "error", payload, latest
        if message == "progress":
            latest = value
        else:
            status, payload = message, value
    return status, payload, latest


def _stop_and_drain(process: Any, connection: Any) -> tuple[str | None, Any, str | None]:
    _stop_process(process)
    return _drain_connection(connection)


def _latest_audit_json(
    current: str | None,
    payload: Any,
    latest: str | None,
) -> str | None:
    if isinstance(payload, _WorkerResult):
        return payload.audit_json
    return latest or current


def recover_one(path: Path, output_dir: Path, config: RecoveryConfig) -> RecoveryOutcome:
    if not config.jpeg_priors:
        config = replace(config, jpeg_priors=_load_configured_jpeg_priors(config))
    source = Path(path)
    started_at = monotonic()
    destinations = _reserve_destinations((source,), Path(output_dir), Path(output_dir))[source]
    deadline = _deadline_from_seconds(started_at, config.per_file_seconds)
    outer_deadline = deadline
    context = multiprocessing.get_context("spawn")
    receiving, sending = context.Pipe(duplex=False)
    process = context.Process(
        target=_single_worker,
        args=(str(source), destinations, config, deadline, sending),
        daemon=False,
    )
    latest_audit_json: str | None = None
    process_started = False
    try:
        process.start()
        process_started = True
        sending.close()
        while True:
            status, payload, latest = _drain_connection(receiving)
            latest_audit_json = latest or latest_audit_json
            if status == "result" and isinstance(payload, _WorkerResult):
                process.join(_PROCESS_CLEANUP_SECONDS)
                return _finalize_worker_result(payload, destinations)
            if status == "error":
                _, stopped_payload, latest = _stop_and_drain(process, receiving)
                latest_audit_json = _latest_audit_json(
                    latest_audit_json,
                    stopped_payload,
                    latest,
                )
                return _finalize_failure(source, destinations, "worker_crash", latest_audit_json)
            if not process.is_alive():
                status, payload, latest = _drain_connection(receiving)
                latest_audit_json = latest or latest_audit_json
                if status == "result" and isinstance(payload, _WorkerResult):
                    return _finalize_worker_result(payload, destinations)
                return _finalize_failure(source, destinations, "worker_crash", latest_audit_json)
            if monotonic() >= outer_deadline:
                status, payload, latest = _drain_connection(receiving)
                latest_audit_json = latest or latest_audit_json
                if status == "result" and isinstance(payload, _WorkerResult):
                    process.join(_PROCESS_CLEANUP_SECONDS)
                    return _finalize_worker_result(payload, destinations)
                _, stopped_payload, latest = _stop_and_drain(process, receiving)
                latest_audit_json = _latest_audit_json(
                    latest_audit_json,
                    stopped_payload,
                    latest,
                )
                return _finalize_failure(
                    source,
                    destinations,
                    "per_file_deadline_exceeded",
                    latest_audit_json,
                )
            sleep(0.005)
    except (OSError, RuntimeError, ValueError):
        if process_started:
            _stop_process(process)
        return _finalize_failure(source, destinations, "worker_start_error", latest_audit_json)
    finally:
        sending.close()
        receiving.close()
        if process_started:
            _stop_process(process)
        process.close()


def inspect_path(path: Path, config: RecoveryConfig | None = None) -> dict[str, Any]:
    selected_config = config or RecoveryConfig()
    artifact = read_source(Path(path), max_bytes=max(0, selected_config.max_bytes))
    detection, warnings = _detect(artifact.data, threshold_config=selected_config.threshold_config)
    return {
        "source_path": artifact.path,
        "source_size": artifact.size,
        "source_sha256": artifact.sha256,
        "detection": detection,
        "warnings": warnings,
    }


def _finish_job(
    job: _BatchJob,
    terminate: bool = False,
) -> tuple[str | None, Any, str | None]:
    drained: tuple[str | None, Any, str | None] = (None, None, None)
    if terminate:
        drained = _stop_and_drain(job.process, job.connection)
    else:
        job.process.join(_PROCESS_CLEANUP_SECONDS)
        if job.process.is_alive():
            drained = _stop_and_drain(job.process, job.connection)
    job.connection.close()
    job.process.close()
    return drained


def _recover_batch(
    input_dir: Path,
    output_dir: Path,
    config: RecoveryConfig,
    audit_dir: Path | None = None,
) -> tuple[RecoveryOutcome, ...]:
    source_root = Path(input_dir)
    configured_priors = config.jpeg_priors or _load_configured_jpeg_priors(config)
    batch_priors = _batch_local_jpeg_priors(source_root)
    config = replace(config, jpeg_priors=_merge_jpeg_priors(configured_priors, batch_priors))
    output_root = Path(output_dir)
    audit_root = Path(audit_dir) if audit_dir is not None else output_root
    paths = tuple(sorted((path for path in source_root.iterdir() if path.is_file()), key=lambda path: path.name))
    if not paths:
        return ()
    destinations = _reserve_destinations(paths, output_root, audit_root)
    batch_deadline = _deadline_from_seconds(monotonic(), config.batch_seconds)
    cpu_limit = min(os.cpu_count() or 1, 4)
    worker_limit = max(1, min(config.workers, cpu_limit, len(paths)))
    context = multiprocessing.get_context("spawn")
    pending = list(paths)
    running: dict[str, _BatchJob] = {}
    outcomes: dict[Path, RecoveryOutcome] = {}

    while pending or running:
        completed: list[str] = []
        for key, job in tuple(running.items()):
            status, payload, latest = _drain_connection(job.connection)
            job.latest_audit_json = latest or job.latest_audit_json
            if status == "result" and isinstance(payload, _WorkerResult):
                _finish_job(job)
                outcomes[job.path] = _finalize_worker_result(payload, job.destinations)
                completed.append(key)
            elif status == "error":
                _, stopped_payload, latest = _finish_job(job, terminate=True)
                job.latest_audit_json = _latest_audit_json(
                    job.latest_audit_json,
                    stopped_payload,
                    latest,
                )
                outcomes[job.path] = _finalize_failure(
                    job.path,
                    job.destinations,
                    "worker_crash",
                    job.latest_audit_json,
                )
                completed.append(key)
            elif not job.process.is_alive():
                status, payload, latest = _drain_connection(job.connection)
                job.latest_audit_json = latest or job.latest_audit_json
                _finish_job(job)
                outcomes[job.path] = (
                    _finalize_worker_result(payload, job.destinations)
                    if status == "result" and isinstance(payload, _WorkerResult)
                    else _finalize_failure(
                        job.path,
                        job.destinations,
                        "worker_crash",
                        job.latest_audit_json,
                    )
                )
                completed.append(key)
        for key in completed:
            running.pop(key, None)

        now = monotonic()
        if now >= batch_deadline:
            for key, job in tuple(running.items()):
                _, stopped_payload, latest = _finish_job(job, terminate=True)
                job.latest_audit_json = _latest_audit_json(
                    job.latest_audit_json,
                    stopped_payload,
                    latest,
                )
                outcomes[job.path] = _finalize_failure(
                    job.path,
                    job.destinations,
                    "batch_deadline_exceeded",
                    job.latest_audit_json,
                )
                running.pop(key, None)
            for path in pending:
                outcomes[path] = _finalize_failure(
                    path,
                    destinations[path],
                    "batch_deadline_exceeded",
                    None,
                )
            pending.clear()
            break

        timed_out: list[str] = []
        for key, job in running.items():
            if now >= job.deadline:
                _, stopped_payload, latest = _finish_job(job, terminate=True)
                job.latest_audit_json = _latest_audit_json(
                    job.latest_audit_json,
                    stopped_payload,
                    latest,
                )
                outcomes[job.path] = _finalize_failure(
                    job.path,
                    job.destinations,
                    "per_file_deadline_exceeded",
                    job.latest_audit_json,
                )
                timed_out.append(key)
        for key in timed_out:
            running.pop(key, None)

        while pending and len(running) < worker_limit and monotonic() < batch_deadline:
            path = pending.pop(0)
            receiving, sending = context.Pipe(duplex=False)
            started_at = monotonic()
            deadline = _deadline_from_seconds(started_at, config.per_file_seconds)
            process = context.Process(
                target=_batch_worker,
                args=(str(path), destinations[path], config, deadline, sending),
                daemon=False,
            )
            try:
                process.start()
                sending.close()
                running[str(path)] = _BatchJob(
                    path,
                    destinations[path],
                    process,
                    receiving,
                    deadline,
                )
            except (OSError, RuntimeError, ValueError):
                sending.close()
                receiving.close()
                _stop_process(process)
                process.close()
                outcomes[path] = _finalize_failure(
                    path,
                    destinations[path],
                    "worker_start_error",
                    None,
                )
        if running:
            sleep(0.005)

    return tuple(outcomes[path] for path in paths)


def recover_batch(
    input_dir: Path,
    output_dir: Path,
    config: RecoveryConfig,
) -> tuple[RecoveryOutcome, ...]:
    return _recover_batch(Path(input_dir), Path(output_dir), config)
