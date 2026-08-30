from __future__ import annotations

from math import inf, nan
from pathlib import Path

import pytest

from recover_tool.core.model import (
    CandidateResult,
    DecisionState,
    Evidence,
    FileType,
    FormatEvidence,
    PatchOp,
    PatchOpKind,
    PatchPlan,
    ValidationResult,
)
from recover_tool.detection.fusion import ThresholdConfig, escalate_detection, fuse_evidence
from recover_tool.core.candidates import rank_candidates


def ev(kind: FileType, score: float, coverage: float = 1.0) -> FormatEvidence:
    return FormatEvidence(kind, score, (), (), coverage)


def validation(
    *,
    loadable: bool = False,
    structural_score: float = 0.0,
    content_yield: float = 0.0,
    warnings: tuple[str, ...] = (),
) -> ValidationResult:
    return ValidationResult(loadable, structural_score, content_yield, warnings, {})


def plan(name: str, *, preservation: float = 0.8, operations: int = 0, cost: float = 1.0) -> PatchPlan:
    return PatchPlan(
        name,
        tuple(PatchOp(PatchOpKind.INSERT, index, 0, b"x", "test") for index in range(operations)),
        (),
        cost,
        preservation,
    )


def test_confident_ambiguous_and_unknown_candidate_states():
    confident = fuse_evidence((ev(FileType.JPEG, 0.82), ev(FileType.PDF, 0.30), ev(FileType.EML, 0.10)))
    ambiguous = fuse_evidence((ev(FileType.JPEG, 0.76), ev(FileType.PDF, 0.69), ev(FileType.EML, 0.10)))
    unknown = fuse_evidence((ev(FileType.JPEG, 0.20), ev(FileType.PDF, 0.18), ev(FileType.EML, 0.12)))

    assert confident.selected is FileType.JPEG and confident.state is DecisionState.CONFIDENT
    assert ambiguous.selected is None and ambiguous.state is DecisionState.AMBIGUOUS
    assert unknown.selected is None and unknown.state is DecisionState.UNKNOWN_CANDIDATE


def test_fusion_accepts_serializable_threshold_config_without_changing_defaults():
    results = (
        ev(FileType.JPEG, 0.69),
        ev(FileType.PDF, 0.10),
        ev(FileType.EML, 0.05),
    )

    assert fuse_evidence(results).state is DecisionState.AMBIGUOUS
    configured = fuse_evidence(
        results,
        threshold_config=ThresholdConfig(confident_threshold=0.65),
    )

    assert configured.state is DecisionState.CONFIDENT
    assert configured.selected is FileType.JPEG


def test_fusion_clamps_scores_deduplicates_evidence_and_uses_deterministic_coverage():
    shared = Evidence("shared", 0.1, 4, "same location")
    confident = fuse_evidence(
        (
            FormatEvidence(FileType.PDF, 1.4, (shared,), (), 0.4),
            FormatEvidence(FileType.JPEG, -1.0, (shared,), (), 0.9),
            FormatEvidence(FileType.EML, 0.2, (), (), 0.6),
        )
    )
    ambiguous = fuse_evidence((ev(FileType.JPEG, 0.8, 0.9), ev(FileType.PDF, 0.7, 0.4), ev(FileType.EML, 0.1, 0.6)))

    assert confident.selected is FileType.PDF
    assert confident.scores == {FileType.JPEG: 0.0, FileType.PDF: 1.0, FileType.EML: 0.2}
    assert confident.evidence == (shared,)
    assert confident.coverage == 0.4
    assert ambiguous.state is DecisionState.AMBIGUOUS
    assert ambiguous.coverage == 0.4


def test_exact_float_boundaries_preserve_confidence_and_ambiguous_eligibility():
    confident = fuse_evidence((ev(FileType.JPEG, 0.70), ev(FileType.PDF, 0.55), ev(FileType.EML, 0.10)))
    ambiguous = fuse_evidence((ev(FileType.JPEG, 0.90), ev(FileType.PDF, 0.70), ev(FileType.EML, 0.10)), margin=0.25)
    rejected = validation()
    adapters = {
        kind: FakeAdapter(kind, validation(content_yield=0.2), (), rejected)
        for kind in (FileType.JPEG, FileType.PDF, FileType.EML)
    }

    escalate_detection(b"source", ambiguous, adapters, budget_seconds=3.0)

    assert confident.selected is FileType.JPEG
    assert confident.state is DecisionState.CONFIDENT
    assert adapters[FileType.JPEG].calls == ["source", "build"]
    assert adapters[FileType.PDF].calls == ["source", "build"]
    assert adapters[FileType.EML].calls == []


class FakeAdapter:
    def __init__(
        self,
        file_type: FileType,
        source: ValidationResult,
        candidates: tuple[tuple[PatchPlan, bytes], ...],
        candidate_validation: ValidationResult,
    ) -> None:
        self.file_type = file_type
        self._source = source
        self._candidates = candidates
        self._candidate_validation = candidate_validation
        self.calls: list[str] = []

    def validate_source(self, data: bytes) -> ValidationResult:
        self.calls.append("source")
        return self._source

    def build_candidates(self, data: bytes) -> tuple[tuple[PatchPlan, bytes], ...]:
        self.calls.append("build")
        return self._candidates

    def validate_candidate(self, path: Path, candidate_plan: PatchPlan) -> ValidationResult:
        self.calls.append("candidate")
        assert path.read_bytes() == b"repaired"
        assert candidate_plan is self._candidates[0][0]
        return self._candidate_validation


class SourceFailureAdapter(FakeAdapter):
    def validate_source(self, data: bytes) -> ValidationResult:
        self.calls.append("source")
        raise RuntimeError("source unavailable")


class CleanupFailureDirectory:
    def __init__(self, root: Path) -> None:
        self.name = str(root)

    def __enter__(self) -> str:
        return self.name

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.cleanup()

    def cleanup(self) -> None:
        raise PermissionError("candidate handle remains open")


def test_unknown_reverse_promotes_a_low_score_pdf_after_strong_candidate_validation():
    detection = fuse_evidence((ev(FileType.JPEG, 0.25), ev(FileType.PDF, 0.18), ev(FileType.EML, 0.10)))
    rejected = validation()
    promoted = validation(loadable=True, structural_score=0.80, content_yield=0.75)
    adapters = {
        FileType.JPEG: FakeAdapter(FileType.JPEG, validation(content_yield=0.2), (), rejected),
        FileType.PDF: FakeAdapter(FileType.PDF, validation(content_yield=0.2), ((plan("pdf"), b"repaired"),), promoted),
        FileType.EML: FakeAdapter(FileType.EML, validation(content_yield=0.2), (), rejected),
    }

    result = escalate_detection(b"source", detection, adapters, budget_seconds=3.0)

    assert result.selected is FileType.PDF
    assert result.state is DecisionState.CONFIDENT
    assert adapters[FileType.PDF].calls == ["source", "build", "candidate"]


def test_unknown_with_three_failed_adapters_returns_final_unknown_and_retains_failures():
    detection = fuse_evidence((ev(FileType.JPEG, 0.25), ev(FileType.PDF, 0.18), ev(FileType.EML, 0.10)))
    failed = validation(loadable=False, warnings=("fatal: invalid structure",))
    adapters = {
        kind: FakeAdapter(kind, validation(content_yield=0.1), ((plan(kind.value), b"repaired"),), failed)
        for kind in (FileType.JPEG, FileType.PDF, FileType.EML)
    }

    result = escalate_detection(b"source", detection, adapters, budget_seconds=3.0)

    assert result.selected is FileType.UNKNOWN
    assert result.state is DecisionState.FINAL_UNKNOWN
    assert all(adapter.calls == ["source", "build", "candidate"] for adapter in adapters.values())
    assert sum(item.detail == "fatal: invalid structure" for item in result.conflicts) == 3


def test_source_validation_failure_cannot_authorize_a_candidate_promotion():
    detection = fuse_evidence((ev(FileType.JPEG, 0.25), ev(FileType.PDF, 0.18), ev(FileType.EML, 0.10)))
    promoted = validation(loadable=True, structural_score=0.9, content_yield=0.75)
    adapters = {
        FileType.JPEG: SourceFailureAdapter(FileType.JPEG, validation(), ((plan("jpeg"), b"repaired"),), promoted),
        FileType.PDF: FakeAdapter(FileType.PDF, validation(), (), validation()),
        FileType.EML: FakeAdapter(FileType.EML, validation(), (), validation()),
    }

    result = escalate_detection(b"source", detection, adapters, budget_seconds=3.0)

    assert result.selected is FileType.UNKNOWN
    assert result.state is DecisionState.FINAL_UNKNOWN
    assert any(item.detail == "source_validation_error:RuntimeError" for item in result.conflicts)
    assert any(item.detail == "source_validation_unavailable" for item in result.conflicts)


def test_cleanup_failure_returns_final_unknown_with_a_retained_conflict(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    detection = fuse_evidence((ev(FileType.JPEG, 0.25), ev(FileType.PDF, 0.18), ev(FileType.EML, 0.10)))
    adapters = {
        kind: FakeAdapter(kind, validation(content_yield=0.2), (), validation())
        for kind in (FileType.JPEG, FileType.PDF, FileType.EML)
    }
    monkeypatch.setattr("recover_tool.detection.fusion.TemporaryDirectory", lambda prefix: CleanupFailureDirectory(tmp_path))

    result = escalate_detection(b"source", detection, adapters, budget_seconds=3.0)

    assert result.selected is FileType.UNKNOWN
    assert result.state is DecisionState.FINAL_UNKNOWN
    assert any(item.detail == "temporary_cleanup_error:PermissionError" for item in result.conflicts)


@pytest.mark.parametrize(
    ("candidate_validation", "failure"),
    (
        (validation(loadable=True, structural_score=inf, content_yield=0.75), "non_finite_structural_score"),
        (validation(loadable=True, structural_score=0.9, content_yield=nan), "non_finite_content_yield"),
        (validation(loadable=True, structural_score=0.9, content_yield=inf), "non_finite_content_yield"),
    ),
)
def test_non_finite_candidate_validation_cannot_promote(candidate_validation: ValidationResult, failure: str):
    detection = fuse_evidence((ev(FileType.JPEG, 0.25), ev(FileType.PDF, 0.18), ev(FileType.EML, 0.10)))
    adapters = {
        FileType.JPEG: FakeAdapter(FileType.JPEG, validation(content_yield=0.2), ((plan("jpeg"), b"repaired"),), candidate_validation),
        FileType.PDF: FakeAdapter(FileType.PDF, validation(), (), validation()),
        FileType.EML: FakeAdapter(FileType.EML, validation(), (), validation()),
    }

    result = escalate_detection(b"source", detection, adapters, budget_seconds=3.0)

    assert result.selected is FileType.UNKNOWN
    assert result.state is DecisionState.FINAL_UNKNOWN
    assert any(item.detail == failure for item in result.conflicts)


def test_rank_candidates_applies_hard_gates_scores_and_deterministic_ties():
    source = validation(loadable=True, structural_score=0.5, content_yield=0.2)
    accepted_a = CandidateResult(plan("a", preservation=0.8, cost=2.0), Path("a"), validation(loadable=True, structural_score=0.8, content_yield=0.6), 0.0)
    accepted_b = CandidateResult(plan("b", preservation=0.9, cost=1.0), Path("b"), validation(loadable=True, structural_score=0.8, content_yield=0.6), 0.0)
    rejected = CandidateResult(plan("bad", preservation=1.1), Path("bad"), validation(loadable=True, structural_score=1.0, content_yield=1.0), 0.0)
    fatal = CandidateResult(plan("fatal"), Path("fatal"), validation(loadable=True, structural_score=1.0, content_yield=1.0, warnings=("fatal: parser",)), 0.0)

    ranked = rank_candidates(source, (accepted_a, rejected, fatal, accepted_b))

    assert [item.plan.name for item in ranked] == ["b", "a"]
    assert ranked[0].total_score == 0.40 * 0.8 + 0.35 * 0.4 + 0.20 * 0.9


def test_rank_candidates_does_not_let_unloadable_source_yield_block_repair():
    source = validation(loadable=False, structural_score=0.55, content_yield=0.9)
    repaired = CandidateResult(
        plan("repaired", preservation=1.0),
        Path("repaired"),
        validation(loadable=True, structural_score=1.0, content_yield=0.3),
        0.0,
    )

    ranked = rank_candidates(source, (repaired,))

    assert [item.plan.name for item in ranked] == ["repaired"]
def test_rank_candidates_prefers_higher_entropy_fidelity():
    from pathlib import Path
    source = ValidationResult(True, 1.0, 1.0, (), {"semantic_payload_bytes": 1})
    low = CandidateResult(plan("low"), Path("low"), ValidationResult(True, 1.0, 1.0, (), {"semantic_payload_bytes": 2, "entropy_preservation": 0.1}), 0)
    high = CandidateResult(plan("high"), Path("high"), ValidationResult(True, 1.0, 1.0, (), {"semantic_payload_bytes": 2, "entropy_preservation": 0.9}), 0)
    assert rank_candidates(source, (low, high))[0].plan.name == "high"


def test_rank_candidates_prefers_visible_pdf_text_over_image_only_wrapper():
    source = ValidationResult(True, 1.0, 1.0, (), {"semantic_payload_bytes": 0})
    image_only = CandidateResult(
        plan("pdf.image_xobject_reconstruction", preservation=0.8),
        Path("image-only.pdf"),
        ValidationResult(
            True,
            1.0,
            1.0,
            (),
            {"semantic_payload_bytes": 12_000, "visible_text_payload_bytes": 0},
        ),
        0,
    )
    text_page = CandidateResult(
        plan("canonical_pdf_reconstruction", preservation=0.45),
        Path("text-page.pdf"),
        ValidationResult(
            True,
            1.0,
            1.0,
            (),
            {"semantic_payload_bytes": 7_000, "visible_text_payload_bytes": 700},
        ),
        0,
    )

    assert rank_candidates(source, (image_only, text_page))[0].plan.name == "canonical_pdf_reconstruction"


def test_rank_candidates_prefers_source_preserving_prefix_over_resized_headerless_preview():
    source = ValidationResult(True, 1.0, 1.0, (), {})
    partial = CandidateResult(
        plan("jpeg.headerless_partial_grayscale_recovery", preservation=0.25),
        Path("partial"),
        ValidationResult(
            True,
            1.0,
            1.0,
            (),
            {"entropy_preservation": 1.0, "coefficient_coverage": 1.0},
        ),
        0.0,
    )
    resized = CandidateResult(
        plan("jpeg.headerless_resized_preview", preservation=0.0),
        Path("resized"),
        ValidationResult(
            True,
            1.0,
            1.0,
            (),
            {"headerless_full_canvas": 1.0, "headerless_preview_order": 1.0},
        ),
        0.0,
    )

    assert rank_candidates(source, (partial, resized))[0].plan.name == "jpeg.headerless_partial_grayscale_recovery"
