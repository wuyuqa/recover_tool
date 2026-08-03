from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from recover_tool.core.artifacts import publish_artifacts_new
from recover_tool.core.model import (
    DecisionState,
    Evidence,
    FileType,
    FormatEvidence,
    PatchOp,
    PatchOpKind,
    PatchPlan,
    RecoveredArtifact,
    RecoveredArtifacts,
)
from tests.builders.jpeg import baseline_jpeg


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


def test_artifact_publication_writes_text_and_numbered_jpegs_without_overwrite(
    tmp_path: Path,
) -> None:
    artifacts = RecoveredArtifacts(
        text="body text\n",
        images=(RecoveredArtifact("image", baseline_jpeg(), "image/jpeg", ((4, 9),)),),
    )
    (tmp_path / "mail.txt").write_text("existing", encoding="ascii")

    paths, warnings = publish_artifacts_new(tmp_path, "mail", artifacts)

    assert [path.name for path in paths] == ["mail-1.txt", "mail-1-1.jpg"]
    assert paths[0].read_text(encoding="utf-8") == "body text\n"
    assert paths[1].read_bytes() == artifacts.images[0].data
    assert warnings == ()


def test_artifact_publication_omits_invalid_deduplicated_and_oversized_images(
    tmp_path: Path,
) -> None:
    good = RecoveredArtifact("image", baseline_jpeg(), "image/jpeg", ((0, 5),))
    artifacts = RecoveredArtifacts(
        text="",
        images=(
            good,
            good,
            RecoveredArtifact("text", b"ignored", "image/jpeg", ((0, 7),)),
            RecoveredArtifact("image", b"ignored", "image/png", ((0, 7),)),
            RecoveredArtifact("image", b"ignored", "image/jpeg", ((3, 2),)),
            RecoveredArtifact("image", b"x" * (64 * 1024 * 1024 + 1), "image/jpeg", ((0, 1),)),
        ),
    )

    paths, warnings = publish_artifacts_new(tmp_path, "mail", artifacts)

    assert [path.name for path in paths] == ["mail-1.jpg"]
    assert paths[0].read_bytes() == good.data
    assert warnings == ("image artifact exceeds 64 MiB and was omitted",)


def test_artifact_publication_rejects_unverified_jpegs_and_boolean_offsets(
    tmp_path: Path,
) -> None:
    valid = baseline_jpeg()
    artifacts = RecoveredArtifacts(
        text="",
        images=(
            RecoveredArtifact("image", b"not a jpeg", "image/jpeg", ((0, 10),)),
            RecoveredArtifact("image", valid, "image/jpeg", ((True, 10),)),
            RecoveredArtifact("image", valid, "image/jpeg", ((0, False),)),
        ),
    )

    paths, warnings = publish_artifacts_new(tmp_path, "mail", artifacts)

    assert paths == ()
    assert warnings == ()


def test_artifact_publication_omits_oversized_text(tmp_path: Path) -> None:
    artifacts = RecoveredArtifacts(text="x" * (4 * 1024 * 1024 + 1), images=())

    paths, warnings = publish_artifacts_new(tmp_path, "mail", artifacts)

    assert paths == ()
    assert warnings == ("text artifact exceeds 4 MiB and was omitted",)
