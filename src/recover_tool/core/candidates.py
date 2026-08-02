from __future__ import annotations

from dataclasses import replace
from math import isfinite

from recover_tool.core.model import CandidateResult, ValidationResult


def _has_fatal_warning(warnings: tuple[str, ...]) -> bool:
    """Fatal validator diagnostics use the stable ``fatal:`` prefix."""
    return any(warning.strip().lower().startswith("fatal:") for warning in warnings)


def _normalized_content_gain(source_yield: float, candidate_yield: float) -> float:
    source = min(1.0, max(0.0, source_yield))
    candidate = min(1.0, max(0.0, candidate_yield))
    return max(0.0, candidate - source)


def _is_accepted(source_validation: ValidationResult, candidate: CandidateResult) -> bool:
    validation = candidate.validation
    if not validation.loadable or validation.content_yield <= 0.0:
        return False
    if _has_fatal_warning(validation.warnings):
        return False
    if source_validation.loadable and validation.content_yield < source_validation.content_yield:
        return False
    if not 0.0 <= candidate.plan.source_preservation <= 1.0:
        return False
    return all(
        isfinite(value)
        for value in (
            source_validation.content_yield,
            validation.structural_score,
            validation.content_yield,
            candidate.plan.source_preservation,
            candidate.plan.estimated_cost,
        )
    )


def rank_candidates(
    source_validation: ValidationResult,
    candidates: tuple[CandidateResult, ...],
) -> tuple[CandidateResult, ...]:
    """Apply common hard gates and rank candidates without mutating inputs."""
    ranked: list[CandidateResult] = []
    for candidate in candidates:
        if not _is_accepted(source_validation, candidate):
            continue
        validation = candidate.validation
        total = (
            0.40 * validation.structural_score
            + 0.35 * _normalized_content_gain(source_validation.content_yield, validation.content_yield)
            + 0.20 * candidate.plan.source_preservation
            - 0.03 * len(validation.warnings)
            - 0.02 * len(candidate.plan.assumptions)
        )
        ranked.append(replace(candidate, total_score=total))
    return tuple(
        sorted(
            ranked,
            key=lambda candidate: (
                -candidate.total_score,
                -candidate.plan.source_preservation,
                len(candidate.plan.operations),
                candidate.plan.estimated_cost,
                candidate.plan.name,
            ),
        )
    )
