from dataclasses import FrozenInstanceError

import pytest

from recover_tool.core.model import (
    DecisionState,
    Evidence,
    FileType,
    FormatEvidence,
    PatchOp,
    PatchOpKind,
    PatchPlan,
)


def test_contracts_are_immutable_and_type_names_are_stable():
    evidence = Evidence("jpeg.dqt", 0.25, 12, "valid DQT")
    result = FormatEvidence(FileType.JPEG, 0.75, (evidence,), (), 1.0)
    assert result.file_type is FileType.JPEG
    assert DecisionState.UNKNOWN_CANDIDATE.value == "unknown_candidate"
    with pytest.raises(FrozenInstanceError):
        evidence.weight = 1.0


def test_patch_plan_rejects_negative_offsets():
    with pytest.raises(ValueError, match="offset"):
        PatchPlan("bad", (PatchOp(PatchOpKind.INSERT, -1, 0, b"x", "bad"),), (), 1.0)
