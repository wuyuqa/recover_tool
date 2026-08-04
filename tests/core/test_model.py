from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

import recover_tool.core.artifacts as artifact_core
from recover_tool.core.artifacts import (
    publish_artifacts_new,
    publish_staged_artifacts_new,
    stage_artifacts_new,
)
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
from recover_tool.formats.jpeg.model import (
    JpegDimensionEvidence,
    JpegEntropyRegion,
    JpegFrame,
    JpegFrameComponent,
    JpegHeaderTopology,
    JpegScan,
    JpegScanComponent,
)
from recover_tool.formats.pdf.model import PdfGraph, PdfObject
from tests.builders.jpeg import baseline_jpeg


def test_contracts_are_immutable_and_type_names_are_stable():
    evidence = Evidence("jpeg.dqt", 0.25, 12, "valid DQT")
    result = FormatEvidence(FileType.JPEG, 0.75, (evidence,), (), 1.0)
    assert result.file_type is FileType.JPEG
    assert DecisionState.UNKNOWN_CANDIDATE.value == "unknown_candidate"
    with pytest.raises(FrozenInstanceError):
        evidence.weight = 1.0


def test_jpeg_topology_evidence_records_are_immutable_and_separate_from_parse_state() -> None:
    frame = JpegFrame(
        0xC0,
        0,
        8,
        32,
        16,
        (JpegFrameComponent(1, 2, 2, 0),),
        True,
    )
    scan = JpegScan(
        0,
        0,
        0,
        0,
        (JpegScanComponent(1, 0, 0),),
        0,
        63,
        0,
        0,
        0xC0,
        (1,),
        True,
    )
    topology = JpegHeaderTopology(
        4,
        frame,
        scan,
        JpegEntropyRegion(4, 8, (6,), 0xD9),
        JpegDimensionEvidence(32, 16, "exif_exact", 2),
        ("source-derived dimensions",),
    )

    assert topology.entropy.restart_markers == (6,)
    with pytest.raises(FrozenInstanceError):
        topology.insertion_offset = 5


def test_pdf_provenance_defaults_preserve_existing_constructor_shapes() -> None:
    obj = PdfObject(1, 0, 0, 17, 7, 10, (), (), None)
    graph = PdfGraph(b"1 0 obj endobj", 14, (), (obj,), (), (), (), (), None, False, (), (), (), (), ())

    assert not obj.orphan
    assert graph.orphan_objects == ()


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


def test_staged_artifact_manifest_tracks_only_published_images(tmp_path: Path) -> None:
    valid = RecoveredArtifact("image", baseline_jpeg(), "image/jpeg", ((10, 20),))
    ignored = RecoveredArtifact("image", b"not a jpeg", "image/jpeg", ((30, 40),))
    staged = stage_artifacts_new(
        tmp_path / "worker-stage",
        tmp_path / "output",
        "mail",
        RecoveredArtifacts("body", (valid, valid, ignored)),
    )

    published = publish_staged_artifacts_new(tmp_path / "output", staged)

    assert [entry.path.name for entry in published.entries] == ["mail.txt", "mail-1.jpg"]
    assert [entry.source_ranges for entry in published.entries] == [(), ((10, 20),)]


def test_staged_artifact_publish_retains_earlier_entries_after_a_later_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    image = RecoveredArtifact("image", baseline_jpeg(), "image/jpeg", ((10, 20),))
    staged = stage_artifacts_new(
        tmp_path / "worker-stage",
        tmp_path / "output",
        "mail",
        RecoveredArtifacts("body", (image,)),
    )
    original_move = artifact_core.atomic_move_new
    calls = 0

    def fail_second_move(source: Path, target: Path) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("publish interrupted")
        original_move(source, target)

    monkeypatch.setattr(artifact_core, "atomic_move_new", fail_second_move)

    published = publish_staged_artifacts_new(tmp_path / "output", staged)

    assert [entry.path.name for entry in published.entries] == ["mail.txt"]
    assert published.entries[0].path.is_file()
    assert published.warnings == ("artifact_publish_error:OSError",)
