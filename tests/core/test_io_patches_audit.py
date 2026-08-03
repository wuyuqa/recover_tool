import json
import os
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from threading import Barrier

import pytest

from recover_tool.core.audit import evidence_bytes, serialize_audit, write_audit
from recover_tool.core.io import atomic_move_new, atomic_publish, atomic_publish_new, read_source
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


def test_read_source_enforces_limit_from_open_stream_not_pre_read_stat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    source = tmp_path / "source"
    source.write_bytes(b"0123456789")
    original_stat = Path.stat

    def stale_stat(path: Path, *args, **kwargs):
        result = original_stat(path, *args, **kwargs)
        if path == source:
            return type("StaleStat", (), {"st_size": 0})()
        return result

    monkeypatch.setattr(Path, "stat", stale_stat)

    with pytest.raises(ValueError, match="maximum size"):
        read_source(source, max_bytes=4)


def test_read_source_requests_only_maximum_plus_one_bytes(monkeypatch: pytest.MonkeyPatch):
    reads: list[int] = []

    class RecordingStream(BytesIO):
        def read(self, size: int = -1) -> bytes:
            reads.append(size)
            return super().read(size)

    stream = RecordingStream(b"abc")
    monkeypatch.setattr(Path, "open", lambda self, mode: stream)
    monkeypatch.setattr(Path, "stat", lambda self: type("Stat", (), {"st_size": 3})())

    artifact = read_source(Path("source"), max_bytes=3)

    assert artifact.data == b"abc"
    assert reads == [4]


def test_atomic_publish_cleans_up_temporary_file_when_replace_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    target = tmp_path / "recover" / "01.jpg"

    def fail_replace(source: Path, destination: Path) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr("recover_tool.core.io.os.replace", fail_replace)
    with pytest.raises(OSError, match="replace failed"):
        atomic_publish(b"fixed", target)

    assert list(target.parent.glob(f".{target.name}.*.tmp")) == []


def test_atomic_publish_new_never_replaces_an_existing_destination(tmp_path: Path):
    target = tmp_path / "recover" / "01.jpg"
    target.parent.mkdir()
    target.write_bytes(b"existing")

    with pytest.raises(FileExistsError):
        atomic_publish_new(b"new", target)

    assert target.read_bytes() == b"existing"
    assert list(target.parent.glob(f".{target.name}.*.tmp")) == []


def test_atomic_publish_new_does_not_require_hard_link_support(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    def unsupported_link(*args, **kwargs):
        raise OSError("hard links are unavailable")

    monkeypatch.setattr(os, "link", unsupported_link)
    target = tmp_path / "recover" / "01.audit.json"

    atomic_publish_new(b"first", target)

    assert target.read_bytes() == b"first"
    with pytest.raises(FileExistsError):
        atomic_publish_new(b"second", target)
    assert target.read_bytes() == b"first"
    assert list(target.parent.glob(f".{target.name}.*.tmp")) == []


def test_atomic_move_new_allows_exactly_one_racing_publisher(tmp_path: Path):
    first = tmp_path / ".first.stage"
    second = tmp_path / ".second.stage"
    target = tmp_path / "01.jpg"
    first.write_bytes(b"first")
    second.write_bytes(b"second")
    barrier = Barrier(2)

    def attempt(staging: Path) -> str:
        barrier.wait()
        try:
            atomic_move_new(staging, target)
            return "published"
        except FileExistsError:
            return "collision"

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = tuple(executor.map(attempt, (first, second)))

    assert sorted(results) == ["collision", "published"]
    assert target.read_bytes() in {b"first", b"second"}
    assert sum(path.exists() for path in (first, second)) == 1


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key: {key}")
        result[key] = value
    return result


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
            "evidence": {"bytes": evidence_bytes(b"\xff")},
        },
    )

    text = path.read_text(encoding="utf-8")
    decoded = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    assert decoded["detection"]["selected"] == "JPEG"
    assert decoded["detection"]["scores"] == {"JPEG": 0.9}
    assert decoded["issues"][0]["precision"] == "exact"
    assert decoded["candidates"][0]["output_path"] == candidate.output_path.name
    assert decoded["evidence"]["bytes"] == "ff"
    assert set(decoded) == {
        "source_sha256",
        "detection",
        "issues",
        "candidates",
        "selected",
        "evidence",
    }
    with pytest.raises(ValueError, match="duplicate key"):
        json.loads('{"source_sha256":"first","source_sha256":"second"}', object_pairs_hook=_reject_duplicate_keys)


def test_audit_serializes_patch_bytes_as_metadata_not_raw_content(tmp_path: Path):
    patch_data = b"\xff\xd8"
    candidate = CandidateResult(
        PatchPlan("repair", (PatchOp(PatchOpKind.INSERT, 0, 0, patch_data, "restore"),), (), 0.1, 0.8),
        tmp_path / "recover" / "01.jpg",
        ValidationResult(True, 1.0, 1.0, (), {}),
        0.9,
    )
    path = tmp_path / "audit.json"

    write_audit(path, {"candidate": candidate})

    operation = json.loads(path.read_text(encoding="utf-8"))["candidate"]["plan"]["operations"][0]
    assert operation["data_length"] == len(patch_data)
    assert operation["data_sha256"] == sha256(patch_data).hexdigest()
    assert "data" not in operation


def test_audit_rejects_unmarked_bytes(tmp_path: Path):
    with pytest.raises(TypeError, match="evidence_bytes"):
        write_audit(tmp_path / "audit.json", {"unexpected": b"\xff"})


def test_audit_rejects_mapping_keys_that_collide_after_normalization(tmp_path: Path):
    class CollidingScores(Mapping[object, float]):
        def __getitem__(self, key: object) -> float:
            return 0.9

        def __iter__(self):
            return iter((FileType.JPEG, "JPEG"))

        def __len__(self) -> int:
            return 2

    with pytest.raises(ValueError, match="JPEG"):
        write_audit(
            tmp_path / "audit.json",
            {"scores": CollidingScores()},
        )


def test_audit_serializes_only_stable_artifact_names() -> None:
    payload = serialize_audit(
        {"artifacts": [{"path": Path("candidate-0-1.jpg"), "kind": "image"}]}
    )

    assert "candidate-0-1.jpg" in payload
    assert "recover-tool-" not in payload
