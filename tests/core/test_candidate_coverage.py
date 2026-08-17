from __future__ import annotations

from pathlib import Path

from recover_tool.core.candidates import rank_candidates
from recover_tool.core.model import CandidateResult, PatchPlan, ValidationResult


def _candidate(name: str, coverage: float, preservation: float) -> CandidateResult:
    return CandidateResult(
        PatchPlan(name, (), (), 1.0, preservation),
        Path(f"{name}.jpg"),
        ValidationResult(
            True,
            1.0,
            coverage,
            (),
            {
                "entropy_preservation": coverage,
                "coefficient_coverage": coverage,
                "decoded_pixels": 512,
            },
        ),
        0.0,
    )


def test_source_relative_coverage_outranks_container_preservation() -> None:
    source = ValidationResult(False, 0.0, 0.0, (), {})
    tiny = _candidate("tiny", 0.01, 0.9)
    useful = _candidate("useful", 0.5, 0.1)

    ranked = rank_candidates(source, (tiny, useful))

    assert ranked[0].plan.name == "useful"
