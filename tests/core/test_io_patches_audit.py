import json
from pathlib import Path

import pytest

from recover_tool.core.audit import write_audit
from recover_tool.core.io import atomic_publish, read_source
from recover_tool.core.model import (
    CandidateResult,
    DamageIssue,
    DamagePrecision,
    DetectionResult,
    DecisionState,
    Evidence,
    FileType,
    PatchOp,
    PatchOpKind,
    PatchPlan,
    ValidationResult,
)
from recover_tool.core.patches import apply_patch_plan


def test_patch_operations_use_original_source_offsets():
    plan = PatchPlan(
        "repair",
        (
            PatchOp(PatchOpKind.INSERT, 1, 0, b"X", "insert"),
            PatchOp(PatchOpKind.REPLACE, 3, 2, b"YZ", "replace"),
        ),
        (),
        0.1,
        0.8,
    )
    assert apply_patch_plan(b"abcdef", plan) == b"aXbcYZf"


def test_overlapping_patch_operations_are_rejected():
    plan = PatchPlan(
        "overlap",
        (
            PatchOp(PatchOpKind.DELETE, 1, 3, b"", "first"),
            PatchOp(PatchOpKind.REPLACE, 2, 1, b"x", "second"),
        ),
        (),
        0.1,
        0.5,
    )
    with pytest.raises(ValueError, match="overlap"):
        apply_patch_plan(b"abcdef", plan)


def test_read_and_atomic_publish(tmp_path: Path):
    source = tmp_path / "source"
    source.write_bytes(b"abc")
    artifact = read_source(source, max_bytes=8)
    assert artifact.data == b"abc"
    assert len(artifact.sha256) == 64
    target = tmp_path / "recover" / "01.jpg"
    atomic_publish(b"fixed", target)
    assert target.read_bytes() == b"fixed"


def test_audit_serialization_is_deterministic_and_contains_core_records(tmp_path: Path):
    plan = PatchPlan(
        "repair",
        (PatchOp(PatchOpKind.INSERT, 0, 0, b"\xff", "restore SOI"),),
        ("header missing",),
        0.1,
        0.8,
    )
    evidence = Evidence("jpeg.soi", 0.4, 0, "missing header")
    detection = DetectionResult(
        FileType.JPEG,
        DecisionState.CONFIDENT,
        {FileType.JPEG: 0.9},
        (evidence,),
        (),
        1.0,
    )
    issue = DamageIssue(
        FileType.JPEG,
        0,
        2,
        DamagePrecision.EXACT,
        "header",
        3,
        (evidence,),
        ("insert_soi",),
    )
    candidate = CandidateResult(
        plan,
        tmp_path / "recover" / "01.jpg",
        ValidationResult(True, 1.0, 1.0, (), {"pages": 1}),
        0.9,
    )
    path = tmp_path / "audit.json"

    write_audit(
        path,
        {
            "source_sha256": "a" * 64,
            "detection": detection,
            "issues": (issue,),
            "candidates": (candidate,),
            "selected": candidate,
            "evidence": {"bytes": b"\xff"},
        },
    )

    text = path.read_text(encoding="utf-8")
    decoded = json.loads(text)
    assert decoded["detection"]["selected"] == "JPEG"
    assert decoded["detection"]["scores"] == {"JPEG": 0.9}
    assert decoded["issues"][0]["precision"] == "exact"
    assert decoded["candidates"][0]["output_path"] == str(candidate.output_path)
    assert decoded["evidence"]["bytes"] == "ff"
    assert set(decoded) == {
        "source_sha256",
        "detection",
        "issues",
        "candidates",
        "selected",
        "evidence",
    }
