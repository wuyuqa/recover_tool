from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from math import isfinite
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from typing import Protocol

from recover_tool.core.model import (
    DecisionState,
    DetectionResult,
    Evidence,
    FileType,
    FormatEvidence,
    PatchPlan,
    ValidationResult,
)

_TYPE_ORDER = (FileType.JPEG, FileType.PDF, FileType.EML)
_TYPE_INDEX = {file_type: index for index, file_type in enumerate(_TYPE_ORDER)}
_SCORE_TOLERANCE = 1e-12


@dataclass(frozen=True, slots=True)
class ThresholdConfig:
    version: str = "1"
    confident_threshold: float = 0.70
    unknown_threshold: float = 0.35
    margin: float = 0.15

    def __post_init__(self) -> None:
        values = (self.confident_threshold, self.unknown_threshold, self.margin)
        if not all(isfinite(value) and 0.0 <= value <= 1.0 for value in values):
            raise ValueError("thresholds must be finite values from 0.0 to 1.0")
        if self.unknown_threshold > self.confident_threshold:
            raise ValueError("unknown_threshold cannot exceed confident_threshold")


class DiagnosticAdapter(Protocol):
    file_type: FileType

    def validate_source(self, data: bytes) -> ValidationResult:
        raise NotImplementedError

    def build_candidates(self, data: bytes) -> tuple[tuple[PatchPlan, bytes], ...]:
        raise NotImplementedError

    def validate_candidate(self, path: Path, plan: PatchPlan) -> ValidationResult:
        raise NotImplementedError


def _clamp_score(score: float) -> float:
    return min(1.0, max(0.0, score))


def _meets_threshold(score: float, threshold: float) -> bool:
    return score >= threshold - _SCORE_TOLERANCE


def _within_margin(top_score: float, score: float, margin: float) -> bool:
    return top_score - score <= margin + _SCORE_TOLERANCE


def _merge_evidence(groups: tuple[tuple[Evidence, ...], ...]) -> tuple[Evidence, ...]:
    merged: list[Evidence] = []
    seen: set[tuple[str, int | None]] = set()
    for group in groups:
        for item in group:
            key = (item.code, item.offset)
            if key not in seen:
                seen.add(key)
                merged.append(item)
    return tuple(merged)


def fuse_evidence(
    results: tuple[FormatEvidence, ...],
    confident_threshold: float = 0.70,
    unknown_threshold: float = 0.35,
    margin: float = 0.15,
    *,
    threshold_config: ThresholdConfig | None = None,
) -> DetectionResult:
    """Fuse detector output using stable format ordering and explicit thresholds."""
    if threshold_config is not None:
        confident_threshold = threshold_config.confident_threshold
        unknown_threshold = threshold_config.unknown_threshold
        margin = threshold_config.margin
    known_results = tuple(result for result in results if result.file_type in _TYPE_INDEX)
    ordered_results = tuple(
        sorted(
            known_results,
            key=lambda result: (-_clamp_score(result.score), _TYPE_INDEX[result.file_type]),
        )
    )
    scores = {file_type: 0.0 for file_type in _TYPE_ORDER}
    coverage_by_type: dict[FileType, float] = {}
    for result in ordered_results:
        score = _clamp_score(result.score)
        if score > scores[result.file_type]:
            scores[result.file_type] = score
            coverage_by_type[result.file_type] = result.coverage
        elif result.file_type not in coverage_by_type:
            coverage_by_type[result.file_type] = result.coverage

    ranked_types = tuple(sorted(_TYPE_ORDER, key=lambda file_type: (-scores[file_type], _TYPE_INDEX[file_type])))
    top, second = ranked_types[:2]
    top_score = scores[top]
    if _meets_threshold(top_score, confident_threshold) and _meets_threshold(top_score - scores[second], margin):
        state = DecisionState.CONFIDENT
        selected: FileType | None = top
        coverage = coverage_by_type.get(top, 0.0)
    elif _meets_threshold(top_score, unknown_threshold):
        state = DecisionState.AMBIGUOUS
        selected = None
        coverage = min((result.coverage for result in known_results), default=0.0)
    else:
        state = DecisionState.UNKNOWN_CANDIDATE
        selected = None
        coverage = min((result.coverage for result in known_results), default=0.0)
    return DetectionResult(
        selected,
        state,
        scores,
        _merge_evidence(tuple(result.evidence for result in ordered_results)),
        _merge_evidence(tuple(result.conflicts for result in ordered_results)),
        coverage,
    )


def _has_fatal_warning(warnings: tuple[str, ...]) -> bool:
    return any(warning.strip().lower().startswith("fatal:") for warning in warnings)


def _diagnostic_conflict(file_type: FileType, stage: str, detail: str) -> Evidence:
    return Evidence(f"diagnostic.{file_type.value.lower()}.{stage}", -1.0, None, detail)


def _validation_conflicts(file_type: FileType, stage: str, validation: ValidationResult) -> tuple[Evidence, ...]:
    return tuple(
        _diagnostic_conflict(file_type, f"{stage}.warning.{index}", warning)
        for index, warning in enumerate(validation.warnings)
    )


def _eligible_types(detection: DetectionResult) -> tuple[FileType, ...]:
    ranked = tuple(
        sorted(
            _TYPE_ORDER,
            key=lambda file_type: (-_clamp_score(detection.scores.get(file_type, 0.0)), _TYPE_INDEX[file_type]),
        )
    )
    if detection.state is DecisionState.UNKNOWN_CANDIDATE:
        return ranked
    top_score = _clamp_score(detection.scores.get(ranked[0], 0.0))
    return tuple(
        file_type
        for file_type in ranked
        if _within_margin(top_score, _clamp_score(detection.scores.get(file_type, 0.0)), 0.20)
    )


def escalate_detection(
    data: bytes,
    detection: DetectionResult,
    adapters: Mapping[FileType, DiagnosticAdapter],
    budget_seconds: float,
) -> DetectionResult:
    """Run bounded diagnostics for unresolved detection states only."""
    if detection.state not in {DecisionState.AMBIGUOUS, DecisionState.UNKNOWN_CANDIDATE}:
        return detection

    targets = _eligible_types(detection)
    total_budget = max(0.0, budget_seconds)
    deadline = monotonic() + total_budget
    per_adapter_budget = total_budget / len(targets) if targets else 0.0
    conflicts = list(detection.conflicts)
    promotions: list[tuple[int, int, FileType]] = []

    try:
        directory = TemporaryDirectory(prefix="recover-tool-diagnostic-")
    except OSError as error:
        conflicts.append(_diagnostic_conflict(FileType.UNKNOWN, "temporary", f"temporary_directory_error:{type(error).__name__}"))
        return DetectionResult(
            FileType.UNKNOWN,
            DecisionState.FINAL_UNKNOWN,
            detection.scores,
            detection.evidence,
            tuple(conflicts),
            detection.coverage,
        )

    try:
        root = Path(directory.name)
        for adapter_index, file_type in enumerate(targets):
            adapter = adapters.get(file_type)
            adapter_deadline = min(deadline, monotonic() + per_adapter_budget)
            if adapter is None:
                conflicts.append(_diagnostic_conflict(file_type, "adapter", "adapter_missing"))
                continue
            if adapter.file_type is not file_type:
                conflicts.append(_diagnostic_conflict(file_type, "adapter", "adapter_file_type_mismatch"))
                continue
            if monotonic() >= adapter_deadline:
                conflicts.append(_diagnostic_conflict(file_type, "budget", "diagnostic_budget_exhausted"))
                continue

            source_validation: ValidationResult | None = None
            try:
                source_validation = adapter.validate_source(data)
            except Exception as error:
                conflicts.append(_diagnostic_conflict(file_type, "source", f"source_validation_error:{type(error).__name__}"))
            if source_validation is not None:
                conflicts.extend(_validation_conflicts(file_type, "source", source_validation))
            if monotonic() >= adapter_deadline:
                conflicts.append(_diagnostic_conflict(file_type, "budget", "diagnostic_budget_exhausted"))
                continue

            try:
                built_candidates = adapter.build_candidates(data)
            except Exception as error:
                conflicts.append(_diagnostic_conflict(file_type, "build", f"candidate_build_error:{type(error).__name__}"))
                continue
            if not built_candidates:
                conflicts.append(_diagnostic_conflict(file_type, "build", "no_candidates"))
                continue

            source_yield: float | None = None
            if source_validation is None:
                conflicts.append(_diagnostic_conflict(file_type, "source", "source_validation_unavailable"))
            elif not isfinite(source_validation.content_yield) or not 0.0 <= source_validation.content_yield <= 1.0:
                conflicts.append(_diagnostic_conflict(file_type, "source", "source_validation_invalid"))
            else:
                source_yield = source_validation.content_yield
            for candidate_index, (candidate_plan, candidate_data) in enumerate(built_candidates):
                if monotonic() >= adapter_deadline:
                    conflicts.append(_diagnostic_conflict(file_type, "budget", "diagnostic_budget_exhausted"))
                    break
                candidate_path = root / f"candidate-{adapter_index}-{candidate_index}"
                try:
                    candidate_path.write_bytes(candidate_data)
                    candidate_validation = adapter.validate_candidate(candidate_path, candidate_plan)
                except Exception as error:
                    conflicts.append(
                        _diagnostic_conflict(
                            file_type,
                            f"candidate.{candidate_index}",
                            f"candidate_validation_error:{type(error).__name__}",
                        )
                    )
                    continue
                if monotonic() >= adapter_deadline:
                    conflicts.append(_diagnostic_conflict(file_type, "budget", "diagnostic_budget_exhausted"))
                    continue
                conflicts.extend(_validation_conflicts(file_type, f"candidate.{candidate_index}", candidate_validation))
                non_finite = []
                if not isfinite(candidate_validation.structural_score):
                    non_finite.append("non_finite_structural_score")
                if not isfinite(candidate_validation.content_yield):
                    non_finite.append("non_finite_content_yield")
                for failure in non_finite:
                    conflicts.append(_diagnostic_conflict(file_type, f"candidate.{candidate_index}", failure))
                qualifies = (
                    source_yield is not None
                    and not non_finite
                    and candidate_validation.loadable
                    and candidate_validation.structural_score >= 0.80
                    and candidate_validation.content_yield > source_yield
                    and not _has_fatal_warning(candidate_validation.warnings)
                )
                if qualifies:
                    promotions.append((adapter_index, candidate_index, file_type))
                    continue
                if not candidate_validation.loadable:
                    conflicts.append(_diagnostic_conflict(file_type, f"candidate.{candidate_index}", "candidate_not_loadable"))
                if isfinite(candidate_validation.structural_score) and candidate_validation.structural_score < 0.80:
                    conflicts.append(_diagnostic_conflict(file_type, f"candidate.{candidate_index}", "structural_score_below_0.80"))
                if source_yield is not None and isfinite(candidate_validation.content_yield) and candidate_validation.content_yield <= source_yield:
                    conflicts.append(_diagnostic_conflict(file_type, f"candidate.{candidate_index}", "content_yield_not_improved"))
                if _has_fatal_warning(candidate_validation.warnings):
                    conflicts.append(_diagnostic_conflict(file_type, f"candidate.{candidate_index}", "fatal_warning"))
    finally:
        try:
            directory.cleanup()
        except OSError as error:
            conflicts.append(_diagnostic_conflict(FileType.UNKNOWN, "temporary", f"temporary_cleanup_error:{type(error).__name__}"))

    if promotions:
        _, _, selected = min(promotions)
        return DetectionResult(
            selected,
            DecisionState.CONFIDENT,
            detection.scores,
            detection.evidence,
            tuple(conflicts),
            detection.coverage,
        )
    return DetectionResult(
        FileType.UNKNOWN,
        DecisionState.FINAL_UNKNOWN,
        detection.scores,
        detection.evidence,
        tuple(conflicts),
        detection.coverage,
    )
