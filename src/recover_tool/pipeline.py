from __future__ import annotations

import importlib
import multiprocessing
import os
import re
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from typing import Any, Callable

from recover_tool.core.audit import write_audit
from recover_tool.core.candidates import rank_candidates
from recover_tool.core.io import atomic_publish, read_source
from recover_tool.core.model import (
    CandidateResult,
    DamageIssue,
    DecisionState,
    DetectionResult,
    Evidence,
    FileType,
    FormatEvidence,
    PatchPlan,
    ValidationResult,
)
from recover_tool.core.patches import apply_patch_plan
from recover_tool.detection.fusion import DiagnosticAdapter, escalate_detection, fuse_evidence
from recover_tool.formats.eml.detect import detect_eml
from recover_tool.formats.eml.parse import parse_eml
from recover_tool.formats.eml.repair import diagnose_eml, generate_eml_plans
from recover_tool.formats.jpeg.detect import detect_jpeg
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.repair import diagnose_jpeg, generate_hard_jpeg_plans
from recover_tool.formats.pdf.detect import detect_pdf
from recover_tool.formats.pdf.parse import parse_pdf
from recover_tool.formats.pdf.repair import diagnose_pdf, generate_pdf_plans


_TYPE_ORDER = (FileType.JPEG, FileType.PDF, FileType.EML)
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


@dataclass(frozen=True, slots=True)
class RecoveryConfig:
    per_file_seconds: float = 60.0
    max_bytes: int = 256 * 1024 * 1024
    max_candidates: int = 3
    workers: int = min(os.cpu_count() or 1, 4)
    batch_seconds: float = 6600.0


@dataclass(frozen=True, slots=True)
class RecoveryOutcome:
    source_path: Path
    file_type: FileType
    detection_state: DecisionState
    output_path: Path | None
    audit_path: Path
    selected_sha256: str | None
    warnings: tuple[str, ...]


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
        return f"{int(stem):02d}"
    stem = re.sub(r"[\x00-\x1f<>:\"/\\|?*\s]+", "_", stem).strip(" ._")
    stem = re.sub(r"_+", "_", stem)
    if not stem:
        stem = "recovered"
    if stem.upper() in _WINDOWS_RESERVED:
        stem = f"_{stem}"
    return stem[:120]


def _audit_path(source: Path, audit_dir: Path) -> Path:
    return Path(audit_dir) / f"{_safe_stem(source)}.audit.json"


def _output_path(source: Path, output_dir: Path, file_type: FileType) -> Path:
    extension = _EXTENSIONS[file_type]
    target = Path(output_dir) / f"{_safe_stem(source)}{extension}"
    try:
        same_as_source = target.resolve(strict=False) == source.resolve(strict=False)
    except OSError:
        same_as_source = target.absolute() == source.absolute()
    if same_as_source:
        target = target.with_name(f"{target.stem}.recovered{extension}")
    return target


def _detect(data: bytes) -> tuple[DetectionResult, tuple[str, ...]]:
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
    return fuse_evidence(tuple(results)), tuple(warnings)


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
    try:
        process.start()
        sending.close()
        process.join(budget_seconds)
        if process.is_alive():
            process.terminate()
            process.join(2.0)
            if process.is_alive() and hasattr(process, "kill"):
                process.kill()
                process.join(2.0)
            return None, (f"validator_timeout:{name}",)
        try:
            status, payload = receiving.recv() if receiving.poll() else ("error", None)
        except (EOFError, OSError):
            status, payload = "error", None
        if status == "ok" and isinstance(payload, ValidationResult):
            return payload, ()
        return None, (f"validator_crash:{name}",)
    except (OSError, RuntimeError, ValueError):
        if process.is_alive():
            process.terminate()
            process.join(2.0)
        return None, (f"validator_crash:{name}",)
    finally:
        sending.close()
        receiving.close()
        if process.is_alive():
            process.terminate()
            process.join(2.0)
        process.close()


def _diagnose_and_plan(
    file_type: FileType,
    data: bytes,
    max_candidates: int,
) -> tuple[tuple[DamageIssue, ...], tuple[PatchPlan, ...]]:
    if file_type is FileType.JPEG:
        structure = parse_jpeg(data)
        return (
            diagnose_jpeg(data, structure),
            generate_hard_jpeg_plans(data, structure, max_candidates=max_candidates),
        )
    if file_type is FileType.PDF:
        graph = parse_pdf(data)
        return diagnose_pdf(data, graph), generate_pdf_plans(data, graph)[:max_candidates]
    if file_type is FileType.EML:
        structure = parse_eml(data)
        return diagnose_eml(data, structure), generate_eml_plans(data, structure)[:max_candidates]
    return (), ()


class _PipelineAdapter(DiagnosticAdapter):
    def __init__(
        self,
        file_type: FileType,
        source_path: Path,
        deadline: float,
        max_candidates: int,
    ) -> None:
        self.file_type = file_type
        self.source_path = source_path
        self.deadline = deadline
        self.max_candidates = max(0, max_candidates)
        self.source_validation: ValidationResult | None = None
        self.issues: tuple[DamageIssue, ...] = ()
        self.built: tuple[tuple[PatchPlan, bytes], ...] | None = None
        self.validations: dict[str, ValidationResult] = {}
        self.warnings: list[str] = []

    @property
    def validator_name(self) -> str:
        return self.file_type.value.lower()

    def _budget(self) -> float:
        return min(20.0, max(0.0, self.deadline - monotonic()))

    def validate_source(self, data: bytes) -> ValidationResult:
        if self.source_validation is None:
            result, warnings = _run_validator(self.source_path, self.validator_name, self._budget())
            self.warnings.extend(warnings)
            self.source_validation = result or ValidationResult(False, 0.0, 0.0, warnings, {})
        return self.source_validation

    def build_candidates(self, data: bytes) -> tuple[tuple[PatchPlan, bytes], ...]:
        if self.built is not None:
            return self.built
        self.issues, plans = _diagnose_and_plan(self.file_type, data, self.max_candidates)
        candidates: list[tuple[PatchPlan, bytes]] = []
        for plan in plans[: self.max_candidates]:
            try:
                candidates.append((plan, apply_patch_plan(data, plan)))
            except Exception as error:
                self.warnings.append(f"candidate_build_error:{plan.name}:{type(error).__name__}")
        self.built = tuple(candidates)
        return self.built

    def validate_candidate(self, path: Path) -> ValidationResult:
        try:
            digest = sha256(path.read_bytes()).hexdigest()
        except OSError as error:
            warning = f"candidate_read_error:{type(error).__name__}"
            self.warnings.append(warning)
            return ValidationResult(False, 0.0, 0.0, (warning,), {})
        cached = self.validations.get(digest)
        if cached is not None:
            return cached
        result, warnings = _run_validator(path, self.validator_name, self._budget())
        self.warnings.extend(warnings)
        validation = result or ValidationResult(False, 0.0, 0.0, warnings, {})
        self.validations[digest] = validation
        return validation


def _failure_payload(source: Path, warning: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "source_path": source,
        "source_size": None,
        "source_sha256": None,
        "detection": _empty_detection(),
        "source_validations": {},
        "issues": (),
        "candidates": (),
        "selected": None,
        "output_path": None,
        "selected_sha256": None,
        "warnings": (warning,),
    }


def _failure_outcome(
    source: Path,
    audit_dir: Path,
    warning: str,
) -> RecoveryOutcome:
    audit_path = _audit_path(source, audit_dir)
    try:
        write_audit(audit_path, _failure_payload(source, warning))
        warnings = (warning,)
    except Exception as error:
        warnings = (warning, f"audit_write_error:{type(error).__name__}")
    return RecoveryOutcome(
        source,
        FileType.UNKNOWN,
        DecisionState.FINAL_UNKNOWN,
        None,
        audit_path,
        None,
        warnings,
    )


def _recover_one(
    path: Path,
    output_dir: Path,
    audit_dir: Path,
    config: RecoveryConfig,
) -> RecoveryOutcome:
    source_path = Path(path)
    audit_path = _audit_path(source_path, audit_dir)
    try:
        artifact = read_source(source_path, max_bytes=max(0, config.max_bytes))
    except Exception as error:
        return _failure_outcome(source_path, audit_dir, f"source_error:{type(error).__name__}")

    deadline = monotonic() + max(0.0, config.per_file_seconds)
    warnings: list[str] = []
    detection, detector_warnings = _detect(artifact.data)
    warnings.extend(detector_warnings)
    if monotonic() >= deadline:
        return _failure_outcome(source_path, audit_dir, "per_file_deadline_exceeded")

    output_path: Path | None = None
    selected_sha256: str | None = None
    selected: CandidateResult | None = None
    candidates: tuple[CandidateResult, ...] = ()
    all_issues: tuple[DamageIssue, ...] = ()
    source_validations: dict[FileType, ValidationResult] = {}

    try:
        temporary = TemporaryDirectory(prefix="recover-tool-")
    except OSError as error:
        return _failure_outcome(source_path, audit_dir, f"temporary_error:{type(error).__name__}")
    cleanup_attempted = False
    try:
        root = Path(temporary.name)
        source_copy = root / "source.bin"
        source_copy.write_bytes(artifact.data)
        adapters = {
            file_type: _PipelineAdapter(file_type, source_copy, deadline, config.max_candidates)
            for file_type in _TYPE_ORDER
        }
        if detection.state in {DecisionState.AMBIGUOUS, DecisionState.UNKNOWN_CANDIDATE}:
            detection = escalate_detection(
                artifact.data,
                detection,
                adapters,
                budget_seconds=max(0.0, deadline - monotonic()),
            )
        final_type = detection.selected if detection.selected in _TYPE_ORDER else FileType.UNKNOWN
        for adapter in adapters.values():
            warnings.extend(adapter.warnings)
            if adapter.source_validation is not None:
                source_validations[adapter.file_type] = adapter.source_validation
        if final_type is not FileType.UNKNOWN and monotonic() < deadline:
            adapter = adapters[final_type]
            source_validation = adapter.validate_source(artifact.data)
            source_validations[final_type] = source_validation
            built = adapter.build_candidates(artifact.data)
            all_issues = adapter.issues
            if not built and source_validation.loadable:
                built = (
                    (
                        PatchPlan("source_passthrough", (), (), 0.0, 1.0),
                        artifact.data,
                    ),
                )
            materialized: list[CandidateResult] = []
            for index, (plan, candidate_data) in enumerate(built[: max(0, config.max_candidates)]):
                if monotonic() >= deadline:
                    warnings.append("per_file_deadline_exceeded")
                    break
                candidate_path = root / f"candidate-{index}{_EXTENSIONS[final_type]}"
                candidate_path.write_bytes(candidate_data)
                validation = adapter.validate_candidate(candidate_path)
                materialized.append(CandidateResult(plan, candidate_path, validation, 0.0))
            candidates = tuple(materialized)
            ranked = rank_candidates(source_validation, candidates)
            if ranked:
                best = ranked[0]
                candidate_data = best.output_path.read_bytes()
                target = _output_path(source_path, output_dir, final_type)
                try:
                    atomic_publish(candidate_data, target)
                    output_path = target
                    selected_sha256 = sha256(candidate_data).hexdigest()
                    selected = replace(best, output_path=target)
                except OSError as error:
                    warnings.append(f"publish_error:{type(error).__name__}")
            warnings.extend(adapter.warnings)
        cleanup_attempted = True
        try:
            temporary.cleanup()
        except OSError as error:
            warnings.append(f"temporary_cleanup_error:{type(error).__name__}")
        warnings_tuple = _deduplicate(warnings)
        audit_candidates = tuple(
            replace(candidate, output_path=Path(candidate.output_path.name))
            for candidate in candidates
        )
        payload = {
            "schema_version": 1,
            "source_path": source_path,
            "source_size": artifact.size,
            "source_sha256": artifact.sha256,
            "detection": detection,
            "source_validations": source_validations,
            "issues": all_issues,
            "candidates": audit_candidates,
            "selected": selected,
            "output_path": output_path,
            "selected_sha256": selected_sha256,
            "warnings": warnings_tuple,
        }
        try:
            write_audit(audit_path, payload)
        except Exception as error:
            warnings_tuple = _deduplicate([*warnings_tuple, f"audit_write_error:{type(error).__name__}"])
        return RecoveryOutcome(
            source_path,
            final_type,
            detection.state,
            output_path,
            audit_path,
            selected_sha256,
            warnings_tuple,
        )
    except Exception as error:
        return _failure_outcome(source_path, audit_dir, f"pipeline_crash:{type(error).__name__}")
    finally:
        if not cleanup_attempted:
            try:
                temporary.cleanup()
            except OSError:
                pass


def recover_one(path: Path, output_dir: Path, config: RecoveryConfig) -> RecoveryOutcome:
    return _recover_one(Path(path), Path(output_dir), Path(output_dir), config)


def inspect_path(path: Path, config: RecoveryConfig | None = None) -> dict[str, Any]:
    selected_config = config or RecoveryConfig()
    artifact = read_source(Path(path), max_bytes=max(0, selected_config.max_bytes))
    detection, warnings = _detect(artifact.data)
    return {
        "source_path": artifact.path,
        "source_size": artifact.size,
        "source_sha256": artifact.sha256,
        "detection": detection,
        "warnings": warnings,
    }


def _batch_worker(
    source: str,
    output_dir: str,
    audit_dir: str,
    config: RecoveryConfig,
    connection: Any,
) -> None:
    try:
        outcome = _recover_one(Path(source), Path(output_dir), Path(audit_dir), config)
        connection.send(("ok", outcome))
    except BaseException as error:
        try:
            connection.send(("error", type(error).__name__))
        except (BrokenPipeError, EOFError, OSError):
            pass
    finally:
        connection.close()


@dataclass(slots=True)
class _BatchJob:
    path: Path
    process: Any
    connection: Any
    started: float


def _finish_job(job: _BatchJob, terminate: bool = False) -> None:
    if terminate and job.process.is_alive():
        job.process.terminate()
    job.process.join(2.0)
    if job.process.is_alive() and hasattr(job.process, "kill"):
        job.process.kill()
        job.process.join(2.0)
    job.connection.close()
    job.process.close()


def _recover_batch(
    input_dir: Path,
    output_dir: Path,
    config: RecoveryConfig,
    audit_dir: Path | None = None,
) -> tuple[RecoveryOutcome, ...]:
    source_root = Path(input_dir)
    output_root = Path(output_dir)
    audit_root = Path(audit_dir) if audit_dir is not None else output_root
    paths = tuple(sorted((path for path in source_root.iterdir() if path.is_file()), key=lambda path: path.name))
    if not paths:
        return ()
    deadline = monotonic() + max(0.0, config.batch_seconds)
    cpu_limit = min(os.cpu_count() or 1, 4)
    worker_limit = max(1, min(config.workers, cpu_limit, len(paths)))
    context = multiprocessing.get_context("spawn")
    pending = list(paths)
    running: dict[str, _BatchJob] = {}
    outcomes: dict[Path, RecoveryOutcome] = {}

    while pending or running:
        now = monotonic()
        completed_keys: list[str] = []
        for key, job in tuple(running.items()):
            if job.connection.poll():
                try:
                    status, payload = job.connection.recv()
                except (EOFError, OSError):
                    status, payload = "error", None
                _finish_job(job)
                outcomes[job.path] = (
                    payload
                    if status == "ok" and isinstance(payload, RecoveryOutcome)
                    else _failure_outcome(job.path, audit_root, "worker_crash")
                )
                completed_keys.append(key)
            elif not job.process.is_alive():
                _finish_job(job)
                outcomes[job.path] = _failure_outcome(job.path, audit_root, "worker_crash")
                completed_keys.append(key)
            elif now - job.started >= max(0.0, config.per_file_seconds):
                _finish_job(job, terminate=True)
                outcomes[job.path] = _failure_outcome(
                    job.path,
                    audit_root,
                    "per_file_deadline_exceeded",
                )
                completed_keys.append(key)
        for key in completed_keys:
            running.pop(key, None)

        now = monotonic()
        if now >= deadline:
            for key, job in tuple(running.items()):
                _finish_job(job, terminate=True)
                outcomes[job.path] = _failure_outcome(job.path, audit_root, "batch_deadline_exceeded")
                running.pop(key, None)
            for path in pending:
                outcomes[path] = _failure_outcome(path, audit_root, "batch_deadline_exceeded")
            pending.clear()
            break

        while pending and len(running) < worker_limit and monotonic() < deadline:
            path = pending.pop(0)
            receiving, sending = context.Pipe(duplex=False)
            process = context.Process(
                target=_batch_worker,
                args=(str(path), str(output_root), str(audit_root), config, sending),
                daemon=False,
            )
            try:
                process.start()
                sending.close()
                running[str(path)] = _BatchJob(path, process, receiving, monotonic())
            except (OSError, RuntimeError, ValueError):
                sending.close()
                receiving.close()
                if process.is_alive():
                    process.terminate()
                    process.join(2.0)
                process.close()
                outcomes[path] = _failure_outcome(path, audit_root, "worker_start_error")
        if running:
            sleep(0.01)

    return tuple(outcomes[path] for path in paths)


def recover_batch(
    input_dir: Path,
    output_dir: Path,
    config: RecoveryConfig,
) -> tuple[RecoveryOutcome, ...]:
    return _recover_batch(Path(input_dir), Path(output_dir), config)
