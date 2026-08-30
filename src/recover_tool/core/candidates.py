from __future__ import annotations

from dataclasses import replace
from math import isfinite

from recover_tool.core.model import CandidateResult, ValidationResult


def _has_fatal_warning(warnings: tuple[str, ...]) -> bool:
    """Fatal validator diagnostics use the stable ``fatal:`` prefix."""
    return any(warning.strip().lower().startswith("fatal:") for warning in warnings)


def _metric(validation: ValidationResult, name: str) -> float:
    value = validation.metrics.get(name, 0)
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and isfinite(value) else 0.0


def _semantic_gain(source: ValidationResult, candidate: ValidationResult) -> float:
    return max(0.0, _metric(candidate, "semantic_payload_bytes") - _metric(source, "semantic_payload_bytes"))


def _issue_count(validation: ValidationResult) -> float:
    return _metric(validation, "issue_count") if "issue_count" in validation.metrics else float(len(validation.warnings))


def _has_finite_metrics(validation: ValidationResult) -> bool:
    return all(
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or isfinite(value)
        for value in validation.metrics.values()
    )


def _has_semantic_payload(validation: ValidationResult) -> bool:
    if "semantic_payload_bytes" in validation.metrics:
        return _metric(validation, "semantic_payload_bytes") > 0.0
    # Non-EML validators have not yet adopted the byte metric. Their positive
    # yield remains evidence of content, but is never compared to the source.
    return validation.content_yield > 0.0


def _is_accepted(source_validation: ValidationResult, candidate: CandidateResult) -> bool:
    validation = candidate.validation
    if not validation.loadable or not (_has_semantic_payload(validation) or not source_validation.loadable):
        return False
    if _has_fatal_warning(validation.warnings):
        return False
    if not 0.0 <= candidate.plan.source_preservation <= 1.0:
        return False
    return _has_finite_metrics(source_validation) and _has_finite_metrics(validation) and all(
        isfinite(value)
        for value in (
            source_validation.structural_score,
            source_validation.content_yield,
            validation.structural_score,
            validation.content_yield,
            candidate.plan.source_preservation,
            candidate.plan.estimated_cost,
        )
    )


def _total_score(source: ValidationResult, candidate: CandidateResult) -> float:
    validation = candidate.validation
    if "semantic_payload_bytes" not in source.metrics and "semantic_payload_bytes" not in validation.metrics:
        return (
            0.40 * validation.structural_score
            + 0.35 * max(0.0, validation.content_yield - source.content_yield)
            + 0.20 * candidate.plan.source_preservation
            - 0.03 * len(validation.warnings)
            - 0.02 * len(candidate.plan.assumptions)
        )
    clean = 1.0 if not validation.warnings else 0.0
    semantic_gain = _semantic_gain(source, validation)
    issue_reduction = max(0.0, _issue_count(source) - _issue_count(validation))
    return (
        0.40 * clean
        + 0.35 * semantic_gain
        + 0.20 * issue_reduction
        + 0.10 * validation.structural_score
        + 0.05 * candidate.plan.source_preservation
        - 0.02 * len(candidate.plan.assumptions)
        - 0.01 * len(candidate.plan.operations)
        - 0.001 * candidate.plan.estimated_cost
    )


def rank_candidates(
    source_validation: ValidationResult,
    candidates: tuple[CandidateResult, ...],
) -> tuple[CandidateResult, ...]:
    """Apply common hard gates and rank candidates without mutating inputs."""
    ranked = [
        replace(candidate, total_score=_total_score(source_validation, candidate))
        for candidate in candidates
        if _is_accepted(source_validation, candidate)
    ]
    return tuple(
        sorted(
            ranked,
            key=lambda candidate: (
                -(not candidate.validation.warnings),
                # A PDF reconstructed from page content must retain visible
                # source text rather than yielding to an image-only wrapper
                # with a larger unrelated image payload.
                -_metric(candidate.validation, "visible_text_payload_bytes"),
                -_semantic_gain(source_validation, candidate.validation),
                -max(0.0, _issue_count(source_validation) - _issue_count(candidate.validation)),
                -_metric(candidate.validation, "full_stream_verified"),
                -_metric(candidate.validation, "entropy_preservation"),
                -_metric(candidate.validation, "coefficient_coverage"),
                # A rendered canvas is only a diagnostic presentation of a
                # recovered prefix.  It must not outrank bytes proven by the
                # source entropy stream.
                -candidate.plan.source_preservation,
                # When a structural JPEG prior provides complete MCU rows,
                # their source order is retained in a raster canvas.  That is
                # stronger positional evidence than a wider one-row strip of
                # the same entropy prefix.
                -_metric(candidate.validation, "coordinate_preserving_prior_geometry"),
                -_metric(candidate.validation, "headerless_full_canvas"),
                -_metric(candidate.validation, "headerless_preview_order"),
                # A JPEG prefix candidate earns this evidence only after its
                # first-pass progressive AC scans complete in the coefficient
                # domain. Prefer it to a longer image known to cross an
                # unverified entropy-table boundary.
                -_metric(candidate.validation, "verified_progressive_prefix"),
                -_metric(candidate.validation, "verified_progressive_scan_count"),
                # When topology was recovered from a structural prior, the
                # complete MCU count is direct source evidence.  Prefer a
                # longer verified prefix over a cheaper short preview.
                -_metric(candidate.validation, "decoded_pixels"),
                -_metric(candidate.validation, "decoded_mcus"),
                -_metric(candidate.validation, "pixel_confidence"),
                -_metric(candidate.validation, "image_payload_bytes"),
                -_metric(candidate.validation, "text_payload_bytes"),
                -_metric(candidate.validation, "semantic_payload_bytes"),
                -candidate.validation.structural_score,
                len(candidate.plan.assumptions),
                len(candidate.plan.operations),
                candidate.plan.estimated_cost,
                candidate.plan.name,
            ),
        )
    )
