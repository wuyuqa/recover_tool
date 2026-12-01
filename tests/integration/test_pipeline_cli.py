from __future__ import annotations

import base64
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

import pikepdf
import pytest

from recover_tool import __version__
import recover_tool.pipeline as pipeline
from recover_tool.cli import main
from recover_tool.core.model import (
    DecisionState,
    FileType,
    RecoveredArtifacts,
    RecoveredText,
)
from recover_tool.pipeline import RecoveryConfig, _run_validator, recover_batch, recover_one
from tests.builders.eml import multipart_eml
from tests.builders.jpeg import baseline_jpeg
from tests.builders.pdf import minimal_pdf


def test_default_recovery_budget_is_competition_safe() -> None:
    """Defaults provide a bounded, useful competition run."""
    assert RecoveryConfig().per_file_seconds == 300.0
    assert RecoveryConfig().batch_seconds == 0.0
    assert RecoveryConfig().max_candidates == 1024


def test_zero_timeout_and_candidates_are_unlimited() -> None:
    config = RecoveryConfig(per_file_seconds=0.0, max_candidates=0)
    assert config.per_file_seconds == 0.0
    assert config.max_candidates == 0


def test_zero_candidate_limit_means_unbounded_cli_search() -> None:
    from recover_tool.cli import _parser

    repair = _parser().parse_args(["repair", "input.jpg", "--output", "out"])
    batch = _parser().parse_args(
        ["batch", "input", "--output", "out", "--audit", "audit"]
    )
    explicit = _parser().parse_args(
        ["repair", "input.jpg", "--output", "out", "--max-candidates", "0"]
    )

    assert repair.max_candidates == 1024
    assert batch.max_candidates == 1024
    assert explicit.max_candidates == 0


def test_negative_candidate_limit_is_rejected() -> None:
    from recover_tool.cli import _parser

    with pytest.raises(SystemExit):
        _parser().parse_args(
            ["repair", "input.jpg", "--output", "out", "--max-candidates", "-1"]
        )


def test_default_config_loads_bundled_content_free_jpeg_priors() -> None:
    priors = pipeline._load_configured_jpeg_priors(RecoveryConfig())

    assert priors
    assert all(prior.data is None for prior in priors)
    assert all(prior.pack_id for prior in priors)


def test_bundled_jpeg_priors_include_the_verified_headerless_prefix_structure() -> None:
    """Keep the default pack broad enough for headerless prefix recovery."""
    priors = pipeline._load_configured_jpeg_priors(RecoveryConfig())

    assert any(
        prior.pack_id == "256bf4d1231d6b4fc02901443254a08929fcef1a7d2b99cb895a10903ddccffb"
        and prior.record_id == "d3fda458a50ba48f4ee9f5a141c05368f0b7fd0501e39b567c4c37600f7846c0"
        for prior in priors
    )


def test_batch_local_jpeg_priors_keep_only_complete_content_free_headers(tmp_path: Path) -> None:
    """A batch may contribute decoder structure, but never donor image bytes."""
    (tmp_path / "complete.jpg").write_bytes(baseline_jpeg(size=(32, 16), color=(31, 97, 151)))
    (tmp_path / "incomplete.jpg").write_bytes(b"\xff\xd8\xff\xdb\x00\x04\x00\x01\xff\xd9")
    nested = tmp_path / "previous-output"
    nested.mkdir()
    (nested / "ignored.jpg").write_bytes(baseline_jpeg(size=(16, 16), color=(77, 13, 211)))

    priors = pipeline._batch_local_jpeg_priors(tmp_path)

    assert len(priors) == 1
    assert priors[0].data is None
    assert priors[0].origin == "user_library"
    assert priors[0].source_name == "batch-local complete JPEG headers"
    assert priors[0].header.startswith(b"\xff\xd8")
    assert b"\xff\xd9" not in priors[0].header


def test_cli_accepts_repeatable_jpeg_prior_library(tmp_path: Path) -> None:
    parser = __import__("recover_tool.cli", fromlist=["_parser"])._parser()

    arguments = parser.parse_args(
        ["repair", "input.jpg", "--output", "out", "--jpeg-prior-library", str(tmp_path)]
    )

    assert arguments.jpeg_prior_library == [tmp_path]


def test_cli_accepts_build_and_repeatable_jpeg_prior_pack(tmp_path: Path) -> None:
    from recover_tool.cli import _parser

    arguments = _parser().parse_args([
        "repair", "input.jpg", "--output", "out", "--jpeg-prior-pack", str(tmp_path), "--jpeg-prior-pack", str(tmp_path),
    ])
    assert arguments.jpeg_prior_pack == [tmp_path, tmp_path]
    build = _parser().parse_args([
        "build-jpeg-prior-pack", str(tmp_path), "--output", str(tmp_path / "pack.json"), "--origin", "training_reference", "--license", "internal", "--source-name", "train",
    ])
    assert build.command == "build-jpeg-prior-pack"


def test_cli_does_not_expose_same_content_eml_prior_library(tmp_path: Path) -> None:
    from recover_tool.cli import _parser

    with pytest.raises(SystemExit):
        _parser().parse_args(
            [
                "repair",
                "damaged.eml",
                "--output",
                "output",
                "--eml-prior-library",
                str(tmp_path),
            ]
        )


def _damaged_jpeg() -> bytes:
    return baseline_jpeg(size=(16, 16), color=(10, 20, 30))[2:-2]


def _multipart_eml_with_jpeg() -> bytes:
    encoded = base64.b64encode(baseline_jpeg(size=(2, 2)))
    wrapped = b"\r\n".join(encoded[index : index + 76] for index in range(0, len(encoded), 76))
    return multipart_eml().replace(
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n"
        b"QUJDRA==",
        b"Content-Type: image/jpeg\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n" + wrapped,
    )


def _damaged_pdf_with_verified_jpeg_xobject() -> bytes:
    jpeg = baseline_jpeg(size=(2, 2))
    return (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Page /MediaBox [0 0 72 72] /Contents 2 0 R "
        b"/Resources << /XObject << /Im0 3 0 R >> >> >> endobj\n"
        b"2 0 obj << /Length 7 >>\nstream\n/Im0 Do\nendstream\nendobj\n"
        b"3 0 obj << /Type /XObject /Subtype /Image /Width 2 /Height 2 "
        b"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length "
        + str(len(jpeg)).encode("ascii")
        + b" >>\nstream\n"
        + jpeg
        + b"\nendstream\nendobj\n"
    )


def _slow_single_worker(*args, **kwargs) -> None:
    time.sleep(5)


def _cleanup_failure_single_worker(source, destinations, config, deadline, connection) -> None:
    temporary_root = Path(source).parent / "cleanup-probe"
    temporary_root.mkdir(exist_ok=True)

    class CleanupFailureDirectory:
        def __init__(self, prefix: str) -> None:
            self.name = str(temporary_root)

        def cleanup(self) -> None:
            raise PermissionError("open validator handle")

    pipeline.TemporaryDirectory = CleanupFailureDirectory
    pipeline._worker_entry(source, destinations, config, deadline, connection)


def _progress_then_slow_worker(source, destinations, config, deadline, connection) -> None:
    artifact = pipeline.read_source(Path(source), config.max_bytes)
    detection, warnings = pipeline._detect(artifact.data)
    payload = pipeline._audit_payload(
        Path(source),
        artifact.size,
        artifact.sha256,
        detection,
        {},
        (),
        (),
        None,
        None,
        None,
        warnings,
    )
    connection.send(("progress", pipeline.serialize_audit(payload)))
    time.sleep(5)


def _result_then_slow_worker(source, destinations, config, deadline, connection) -> None:
    artifact = pipeline.read_source(Path(source), config.max_bytes)
    detection, warnings = pipeline._detect(artifact.data)
    audit_json = pipeline.serialize_audit(
        pipeline._audit_payload(
            Path(source),
            artifact.size,
            artifact.sha256,
            detection,
            {},
            (),
            (),
            None,
            None,
            None,
            warnings,
        )
    )
    outcome = pipeline.RecoveryOutcome(
        Path(source),
        FileType.UNKNOWN,
        DecisionState.FINAL_UNKNOWN,
        None,
        destinations.audit_path,
        None,
        warnings,
    )
    connection.send(("result", pipeline._WorkerResult(outcome, audit_json, None)))
    time.sleep(5)


def test_cli_reports_formal_version(capsys: pytest.CaptureFixture[str]):
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])

    assert exit_info.value.code == 0
    assert __version__ == "6.0.0"
    assert capsys.readouterr().out.strip() == "recover-tool 6.0.0"


def test_random_filename_does_not_change_detection_or_repair(tmp_path: Path):
    damaged = _damaged_jpeg()
    first = tmp_path / "01_6"
    second = tmp_path / "random.bin"
    first.write_bytes(damaged)
    second.write_bytes(damaged)
    config = RecoveryConfig(per_file_seconds=20, max_bytes=16 * 1024 * 1024, max_candidates=3)

    out1 = recover_one(first, tmp_path / "out1", config)
    out2 = recover_one(second, tmp_path / "out2", config)

    assert out1.file_type == out2.file_type == FileType.JPEG
    assert out1.selected_sha256 == out2.selected_sha256
    assert out1.output_path is not None and out2.output_path is not None
    assert out1.output_path.read_bytes() == out2.output_path.read_bytes()
    assert first.read_bytes() == second.read_bytes() == damaged


def test_output_name_is_assigned_only_after_type_decision(tmp_path: Path):
    damaged = _damaged_jpeg()
    numeric = tmp_path / "7"
    arbitrary = tmp_path / "a bad_name.bin"
    numeric.write_bytes(damaged)
    arbitrary.write_bytes(damaged)
    config = RecoveryConfig(per_file_seconds=20)

    numeric_outcome = recover_one(numeric, tmp_path / "numeric-out", config)
    arbitrary_outcome = recover_one(arbitrary, tmp_path / "arbitrary-out", config)

    assert numeric_outcome.output_path is not None
    assert arbitrary_outcome.output_path is not None
    assert numeric_outcome.output_path.name == "07.jpg"
    assert arbitrary_outcome.output_path.name == "a_bad_name.jpg"
    assert numeric_outcome.file_type is arbitrary_outcome.file_type is FileType.JPEG


@pytest.mark.parametrize(
    ("name", "damaged", "expected_type", "extension"),
    (
        ("pdf-random.bin", minimal_pdf()[8:-6], FileType.PDF, ".pdf"),
        (
            "eml-random.bin",
            multipart_eml()
            .replace(b"MIME-Version: 1.0\r\n", b"", 1)
            .replace(b"\r\n\r\n", b"", 1),
            FileType.EML,
            ".eml",
        ),
    ),
)
def test_pipeline_integrates_pdf_and_eml_repair_modules(
    tmp_path: Path,
    name: str,
    damaged: bytes,
    expected_type: FileType,
    extension: str,
):
    source = tmp_path / name
    source.write_bytes(damaged)

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=60))

    assert outcome.file_type is expected_type
    assert outcome.output_path is not None
    assert outcome.output_path.suffix == extension
    assert outcome.selected_sha256 is not None


def test_pipeline_publishes_pdf_text_with_utf8_bom(tmp_path: Path) -> None:
    buffer = __import__("io").BytesIO()
    with pikepdf.Pdf.new() as pdf:
        font = pdf.make_indirect(
            pikepdf.Dictionary(Type=pikepdf.Name.Font, Subtype=pikepdf.Name.Type1, BaseFont=pikepdf.Name.Helvetica)
        )
        page = pdf.add_blank_page(page_size=(72, 72))
        page.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=font))
        page.Contents = pdf.make_stream(b"BT /F1 12 Tf (hello) Tj T* ET")
        pdf.save(buffer)
    source = tmp_path / "document"
    source.write_bytes(buffer.getvalue())

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))

    assert outcome.output_path is not None
    text_path = next(path for path in outcome.artifact_paths if path.suffix == ".txt")
    assert text_path.read_bytes() == b"\xef\xbb\xbfhello\n"


def test_pipeline_publishes_eml_text_and_jpeg_artifacts(tmp_path: Path) -> None:
    source = tmp_path / "mail"
    source.write_bytes(_multipart_eml_with_jpeg())

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))

    assert outcome.output_path is not None
    assert [path.name for path in outcome.artifact_paths] == ["mail.txt", "mail-1.jpg"]
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))
    assert audit["artifacts"][0]["kind"] == "text"
    assert audit["artifacts"][1]["source_ranges"]
def test_pipeline_merges_text_unlocked_by_selected_eml_repair_with_source_provenance(
    tmp_path: Path,
) -> None:
    source = tmp_path / "mail"
    source_bytes = (
        multipart_eml()
        .replace(b"MIME-Version: 1.0\r\n", b"", 1)
        .replace(b"\r\n\r\n", b"", 1)
    )
    source.write_bytes(source_bytes)

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))

    assert outcome.output_path is not None
    text_path = next(path for path in outcome.artifact_paths if path.suffix == ".txt")
    assert "Hello world" in text_path.read_text(encoding="utf-8")
    text_record = next(record for record in audit["artifacts"] if record["kind"] == "text")
    assert text_record["source_ranges"]
    assert any(b"Hello=20world" in source_bytes[start:end] for start, end in text_record["source_ranges"])


def test_pipeline_repairs_a_loadable_eml_with_a_premature_separator(tmp_path: Path) -> None:
    source = tmp_path / "mail"
    body = b"Recovered body text.\r\n"
    source_bytes = (
        b"From: sender@example.test\r\n"
        b"To: recipient@example.test\r\n"
        b"Date: Wed, 1 Jan 2025 00:00:00 +0000\r\n"
        b"Subject: Traditional message\r\n"
        b"Message-ID: <example@test>\r\n\r\n"
        b"Received: from relay.example.test by mailbox.example.test\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: base64"
        + base64.b64encode(body)
        + b"\r\n"
    )
    source.write_bytes(source_bytes)

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))

    assert audit["source_validations"]["EML"]["loadable"] is True
    assert audit["selected"]["plan"]["name"] == "eml.merge_premature_separator_and_transfer_body"
    text_path = next(path for path in outcome.artifact_paths if path.suffix == ".txt")
    assert text_path.read_bytes() == body


def test_pipeline_publishes_selected_repaired_jpeg_as_artifact_with_source_provenance(
    tmp_path: Path,
) -> None:
    source = tmp_path / "image"
    source_bytes = _damaged_jpeg()
    source.write_bytes(source_bytes)

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))

    assert outcome.output_path is not None
    image_path = next(path for path in outcome.artifact_paths if path.suffix == ".jpg")
    assert image_path.read_bytes() == outcome.output_path.read_bytes()
    image_record = next(record for record in audit["artifacts"] if record["kind"] == "image")
    assert image_record["source_ranges"]
    assert sum(end - start for start, end in image_record["source_ranges"]) == len(source_bytes)


def test_artifact_merge_unions_distinct_text_chunks_in_source_order_without_duplicates(
    tmp_path: Path,
) -> None:
    source_chunk = RecoveredText("source text\n", ((10, 20),))
    selected_chunk = RecoveredText("selected text\n", ((30, 40),))
    source = RecoveredArtifacts(
        source_chunk.text,
        (),
        text_source_ranges=source_chunk.source_ranges,
        text_chunks=(source_chunk,),
    )
    selected = RecoveredArtifacts(
        source_chunk.text + selected_chunk.text,
        (),
        text_source_ranges=source_chunk.source_ranges + selected_chunk.source_ranges,
        text_chunks=(source_chunk, selected_chunk),
    )

    merged = pipeline._merge_artifacts(source, selected)
    staged = pipeline.stage_artifacts_new(
        tmp_path / "staging",
        tmp_path / "output",
        "mail",
        merged,
    )
    audit_records = pipeline._artifact_audit_records(staged.entries)

    assert merged.text == "source text\nselected text\n"
    assert merged.text_chunks == (source_chunk, selected_chunk)
    assert merged.text_source_ranges == ((10, 20), (30, 40))
    assert audit_records[0]["source_ranges"] == ((10, 20), (30, 40))


def test_artifact_merge_preserves_additional_repeated_selected_text() -> None:
    source_chunk = RecoveredText("same\n", ((10, 20),))
    selected_chunks = (
        RecoveredText("same\n", ((100, 110),)),
        RecoveredText("same\n", ((200, 210),)),
    )
    source = RecoveredArtifacts("same\n", (), text_chunks=(source_chunk,))
    selected = RecoveredArtifacts("same\nsame\n", (), text_chunks=selected_chunks)

    merged = pipeline._merge_artifacts(source, selected)

    assert merged.text == "same\nsame\n"
    assert merged.text_source_ranges == ((10, 20), (200, 210))


def test_artifact_text_union_truncates_only_final_chunk_at_utf8_boundary_and_publishes(
    tmp_path: Path,
) -> None:
    byte_limit = 4 * 1024 * 1024
    source_chunk = RecoveredText("a" * (byte_limit - 2), ((10, 20),))
    selected_chunk = RecoveredText("\u00e9Z", ((30, 40),))
    source = RecoveredArtifacts(
        source_chunk.text,
        (),
        text_source_ranges=source_chunk.source_ranges,
        text_chunks=(source_chunk,),
    )
    selected = RecoveredArtifacts(
        selected_chunk.text,
        (),
        text_source_ranges=selected_chunk.source_ranges,
        text_chunks=(selected_chunk,),
    )

    merged = pipeline._merge_artifacts(source, selected)
    staged = pipeline.stage_artifacts_new(
        tmp_path / "staging",
        tmp_path / "output",
        "mail",
        merged,
    )
    published = pipeline.publish_staged_artifacts_new(tmp_path / "output", staged)
    audit_records = pipeline._artifact_audit_records(published.entries)

    assert len(merged.text.encode("utf-8")) == byte_limit
    assert merged.text.endswith("\u00e9")
    assert merged.text_chunks[0] == source_chunk
    assert merged.text_chunks[1].text == "\u00e9"
    assert merged.text_source_ranges == ((10, 20), (30, 40))
    assert "text_union_truncated" in published.warnings
    assert len(published.entries) == 1
    assert published.entries[0].path.stat().st_size == byte_limit
    assert audit_records[0]["source_ranges"] == ((10, 20), (30, 40))


def test_pipeline_publishes_source_artifacts_without_accepted_eml_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "mail"
    source.write_bytes(_multipart_eml_with_jpeg())
    destinations = pipeline._reserve_destinations((source,), tmp_path / "output", tmp_path / "output")
    monkeypatch.setattr(pipeline, "rank_candidates", lambda source_validation, candidates: ())

    result = pipeline._recover_one_impl(
        source,
        destinations[source],
        RecoveryConfig(per_file_seconds=20),
        time.monotonic() + 20,
    )
    outcome = pipeline._finalize_worker_result(result, destinations[source])

    assert outcome.output_path is None
    assert [path.name for path in outcome.artifact_paths] == ["mail.txt", "mail-1.jpg"]


def test_pipeline_publishes_pdf_artifacts_when_container_reconstruction_is_declined(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "damaged"
    source.write_bytes(_damaged_pdf_with_verified_jpeg_xobject())
    destinations = pipeline._reserve_destinations((source,), tmp_path / "output", tmp_path / "output")
    monkeypatch.setattr(pipeline, "rank_candidates", lambda source_validation, candidates: ())

    result = pipeline._recover_one_impl(
        source,
        destinations[source],
        RecoveryConfig(per_file_seconds=20),
        time.monotonic() + 20,
    )
    outcome = pipeline._finalize_worker_result(result, destinations[source])

    assert outcome.output_path is None
    assert [path.name for path in outcome.artifact_paths] == ["damaged-1.jpg"]
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))
    assert audit["artifacts"][0]["source_ranges"]


def test_worker_progress_records_staged_artifact_basenames(tmp_path: Path) -> None:
    source = tmp_path / "mail"
    source.write_bytes(_multipart_eml_with_jpeg())
    destinations = pipeline._reserve_destinations((source,), tmp_path / "output", tmp_path / "output")
    progress: list[dict[str, object]] = []

    pipeline._recover_one_impl(
        source,
        destinations[source],
        RecoveryConfig(per_file_seconds=20),
        time.monotonic() + 20,
        lambda audit_json: progress.append(json.loads(audit_json)),
    )

    records = next(payload["artifacts"] for payload in progress if payload["artifacts"])
    assert [record["path"] for record in records] == ["mail.txt", "mail-1.jpg"]
    first_staged = next(index for index, payload in enumerate(progress) if payload["artifacts"])
    assert all(payload["artifacts"] for payload in progress[first_staged:])
    assert destinations[source].artifact_staging_dir.is_dir()


def test_worker_failure_publishes_already_staged_source_artifacts(tmp_path: Path) -> None:
    source = tmp_path / "mail"
    source.write_bytes(_multipart_eml_with_jpeg())
    destinations = pipeline._reserve_destinations((source,), tmp_path / "output", tmp_path / "output")
    result = pipeline._recover_one_impl(
        source, destinations[source], RecoveryConfig(per_file_seconds=20), time.monotonic() + 20
    )

    failed = pipeline._worker_failure(
        source,
        destinations[source],
        "per_file_deadline_exceeded",
        result.audit_json,
        result.staged_artifacts,
    )
    outcome = pipeline._finalize_worker_result(failed, destinations[source])

    assert outcome.output_path is None
    assert [path.name for path in outcome.artifact_paths] == ["mail.txt", "mail-1.jpg"]


def test_artifact_publish_exception_clears_staged_audit_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "mail"
    source.write_bytes(_multipart_eml_with_jpeg())
    destinations = pipeline._reserve_destinations((source,), tmp_path / "output", tmp_path / "output")
    result = pipeline._recover_one_impl(
        source, destinations[source], RecoveryConfig(per_file_seconds=20), time.monotonic() + 20
    )
    monkeypatch.setattr(pipeline, "publish_staged_artifacts_new", lambda *args: (_ for _ in ()).throw(OSError()))

    outcome = pipeline._finalize_worker_result(result, destinations[source])
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))

    assert outcome.artifact_paths == ()
    assert audit["artifacts"] == []
    assert "artifact_publish_error:OSError" in outcome.warnings


def test_post_stage_rank_exception_publishes_source_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "mail"
    source.write_bytes(_multipart_eml_with_jpeg())
    destinations = pipeline._reserve_destinations((source,), tmp_path / "output", tmp_path / "output")
    monkeypatch.setattr(pipeline, "rank_candidates", lambda *args: (_ for _ in ()).throw(RuntimeError()))

    result = pipeline._recover_one_impl(
        source, destinations[source], RecoveryConfig(per_file_seconds=20), time.monotonic() + 20
    )
    outcome = pipeline._finalize_worker_result(result, destinations[source])

    assert outcome.output_path is None
    assert [path.name for path in outcome.artifact_paths] == ["mail.txt", "mail-1.jpg"]
    assert "pipeline_crash:RuntimeError" in outcome.warnings


@pytest.mark.parametrize("warning", ["worker_crash", "per_file_deadline_exceeded"])
def test_parent_failure_cleanup_clears_stale_staged_artifact_audit_records(
    tmp_path: Path, warning: str
) -> None:
    source = tmp_path / "mail"
    source.write_bytes(_multipart_eml_with_jpeg())
    destinations = pipeline._reserve_destinations((source,), tmp_path / "output", tmp_path / "output")
    staging_dir = destinations[source].artifact_staging_dir
    staging_dir.mkdir(parents=True)
    (staging_dir / "0.stage").write_bytes(b"staged")
    progress = pipeline.serialize_audit(
        pipeline._audit_payload(
            source,
            source.stat().st_size,
            "digest",
            pipeline._empty_detection(),
            {},
            (),
            (),
            None,
            None,
            None,
            (),
            artifacts=(
                {
                    "kind": "text",
                    "media_type": "text/plain",
                    "path": "mail.txt",
                    "source_ranges": ((0, 1),),
                    "warnings": (),
                },
            ),
        )
    )

    outcome = pipeline._finalize_failure(source, destinations[source], warning, progress)
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))

    assert not staging_dir.exists()
    assert audit["artifacts"] == []


def test_unknown_and_oversized_sources_still_write_audits(tmp_path: Path):
    unknown = tmp_path / "mystery.jpg"
    unknown.write_bytes(b"not a supported file format")
    oversized = tmp_path / "too-large"
    oversized.write_bytes(b"0123456789")

    unknown_outcome = recover_one(unknown, tmp_path / "unknown-out", RecoveryConfig(per_file_seconds=10))
    oversized_outcome = recover_one(
        oversized,
        tmp_path / "oversized-out",
        RecoveryConfig(per_file_seconds=10, max_bytes=4),
    )

    assert unknown_outcome.file_type is FileType.UNKNOWN
    assert unknown_outcome.detection_state is DecisionState.FINAL_UNKNOWN
    assert unknown_outcome.output_path is None
    assert unknown_outcome.audit_path.is_file()
    assert json.loads(unknown_outcome.audit_path.read_text(encoding="utf-8"))["selected"] is None
    assert oversized_outcome.audit_path.is_file()
    assert "source_error:ValueError" in oversized_outcome.warnings


def test_batch_reserves_all_sources_before_publishing_into_input_directory(tmp_path: Path):
    first = tmp_path / "x"
    second = tmp_path / "x.jpg"
    first_bytes = _damaged_jpeg()
    second_bytes = baseline_jpeg(size=(16, 16), color=(30, 20, 10))[2:-2]
    first.write_bytes(first_bytes)
    second.write_bytes(second_bytes)

    outcomes = recover_batch(
        tmp_path,
        tmp_path,
        RecoveryConfig(per_file_seconds=20, workers=2, batch_seconds=30),
    )

    assert first.read_bytes() == first_bytes
    assert second.read_bytes() == second_bytes
    assert len({outcome.output_path for outcome in outcomes}) == 2
    assert all(outcome.output_path is not None and outcome.output_path not in {first, second} for outcome in outcomes)
    assert len({outcome.audit_path for outcome in outcomes}) == 2


def test_batch_reserves_sanitized_equivalent_output_and_audit_names(tmp_path: Path):
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    (input_dir / "a b").write_bytes(_damaged_jpeg())
    (input_dir / "a_b").write_bytes(_damaged_jpeg())

    outcomes = recover_batch(
        input_dir,
        tmp_path / "output",
        RecoveryConfig(per_file_seconds=20, workers=2, batch_seconds=30),
    )

    assert len({outcome.output_path for outcome in outcomes}) == 2
    assert len({outcome.audit_path for outcome in outcomes}) == 2
    assert all(outcome.output_path is not None and outcome.output_path.is_file() for outcome in outcomes)
    assert all(outcome.audit_path.is_file() for outcome in outcomes)


def test_recover_one_never_overwrites_preexisting_output_or_audit(tmp_path: Path):
    source = tmp_path / "source"
    source.write_bytes(_damaged_jpeg())
    output_dir = tmp_path / "output"
    output_dir.mkdir()
    existing_output = output_dir / "source.jpg"
    existing_audit = output_dir / "source.audit.json"
    existing_output.write_bytes(b"existing output")
    existing_audit.write_bytes(b"existing audit")

    outcome = recover_one(source, output_dir, RecoveryConfig(per_file_seconds=20))

    assert existing_output.read_bytes() == b"existing output"
    assert existing_audit.read_bytes() == b"existing audit"
    assert outcome.output_path is not None and outcome.output_path != existing_output
    assert outcome.audit_path != existing_audit
    assert outcome.output_path.is_file() and outcome.audit_path.is_file()


def test_recover_one_publishes_without_hard_link_support(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    source = tmp_path / "source"
    source.write_bytes(_damaged_jpeg())

    def unsupported_link(*args, **kwargs):
        raise OSError("hard links are unavailable")

    monkeypatch.setattr(os, "link", unsupported_link)

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))

    assert outcome.output_path is not None and outcome.output_path.is_file()
    assert outcome.audit_path.is_file()
    assert not any(warning.startswith("publish_error:") for warning in outcome.warnings)
    assert not any(warning.startswith("audit_write_error:") for warning in outcome.warnings)


def test_staging_unlink_failure_cannot_reclassify_committed_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    source = tmp_path / "source"
    source.write_bytes(_damaged_jpeg())
    original_unlink = Path.unlink

    def fail_staging_unlink(path: Path, *args, **kwargs):
        if path.suffix == ".stage":
            raise PermissionError("staging handle is open")
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail_staging_unlink)

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))

    assert outcome.output_path is not None and outcome.output_path.is_file()
    assert audit["output_path"] == outcome.output_path.name
    assert audit["selected"] is not None
    assert not any((tmp_path / "output").glob("*.stage"))
    assert "staging_cleanup_error:PermissionError" not in outcome.warnings


def test_long_numeric_stem_is_capped_for_output_and_audit_components(tmp_path: Path):
    extended_root = Path("\\\\?\\" + str(tmp_path.resolve()))
    source = extended_root / ("9" * 245)
    source.write_bytes(_damaged_jpeg())

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))

    assert outcome.output_path is not None and outcome.output_path.is_file()
    assert outcome.audit_path.is_file()
    assert len(outcome.output_path.name) <= 255
    assert len(outcome.audit_path.name) <= 255
    assert not any(warning.startswith("audit_write_error:") for warning in outcome.warnings)


def test_public_recover_one_enforces_hard_wall_clock_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    source = tmp_path / "source"
    source.write_bytes(_damaged_jpeg())
    monkeypatch.setattr(pipeline, "_single_worker", _slow_single_worker, raising=False)

    started = time.monotonic()
    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=0.1))
    elapsed = time.monotonic() - started

    assert elapsed < 2.0
    assert outcome.file_type is FileType.UNKNOWN
    assert outcome.output_path is None
    assert "per_file_deadline_exceeded" in outcome.warnings
    assert outcome.audit_path.is_file()


def test_outer_timeout_retains_progress_from_terminated_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    source = tmp_path / "source"
    source_bytes = _damaged_jpeg()
    source.write_bytes(source_bytes)
    monkeypatch.setattr(pipeline, "_single_worker", _progress_then_slow_worker)

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=3.0))
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))

    assert outcome.file_type is FileType.UNKNOWN
    assert "per_file_deadline_exceeded" in outcome.warnings
    assert audit["source_size"] == len(source_bytes)
    assert audit["source_sha256"]
    assert audit["detection"]["scores"]["JPEG"] > 0.7
    assert audit["detection"]["evidence"]


def test_timeout_cleanup_drains_progress_buffered_during_process_stop():
    class Process:
        alive = True

        def is_alive(self) -> bool:
            return self.alive

        def terminate(self) -> None:
            self.alive = False

        def join(self, timeout: float) -> None:
            assert timeout == pipeline._PROCESS_CLEANUP_SECONDS

    process = Process()

    class Connection:
        received = False

        def poll(self) -> bool:
            return not process.alive and not self.received

        def recv(self) -> tuple[str, str]:
            self.received = True
            return "progress", "latest audit"

    status, payload, latest = pipeline._stop_and_drain(process, Connection())

    assert status is None
    assert payload is None
    assert latest == "latest audit"


def test_timeout_uses_a_buffered_worker_result_as_final_audit_progress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    source = tmp_path / "source"
    source_bytes = _damaged_jpeg()
    source.write_bytes(source_bytes)
    monkeypatch.setattr(pipeline, "_single_worker", _result_then_slow_worker)
    original_drain = pipeline._drain_connection
    original_stop = pipeline._stop_process
    stopped = False

    def delayed_drain(connection):
        if not stopped:
            return None, None, None
        return original_drain(connection)

    def tracked_stop(process):
        nonlocal stopped
        original_stop(process)
        stopped = True

    monkeypatch.setattr(pipeline, "_drain_connection", delayed_drain)
    monkeypatch.setattr(pipeline, "_stop_process", tracked_stop)

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=3.0))
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))

    assert "per_file_deadline_exceeded" in outcome.warnings
    assert audit["source_size"] == len(source_bytes)
    assert audit["source_sha256"]
    assert audit["detection"]["evidence"]


def test_zero_timeout_allows_single_file_recovery(tmp_path: Path):
    source = tmp_path / "source"
    source_bytes = _damaged_jpeg()
    source.write_bytes(source_bytes)

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=0.0))
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))

    assert outcome.file_type is FileType.JPEG
    assert outcome.output_path is not None and outcome.output_path.is_file()
    assert audit["source_size"] == len(source_bytes)
    assert audit["source_sha256"]
    assert audit["detection"]["scores"]["JPEG"] > 0.7
    assert audit["detection"]["evidence"]
    assert "per_file_deadline_exceeded" not in audit["warnings"]


def test_zero_timeout_audit_records_completed_detection(tmp_path: Path):
    source = tmp_path / "source"
    source.write_bytes(baseline_jpeg()[2:])

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=0.0))
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))

    assert audit["detection_stage1"]["selected"] == "JPEG"
    assert audit["detection"]["state"] == "confident"
    assert outcome.output_path is not None and outcome.output_path.is_file()


def test_escalated_final_unknown_audit_retains_diagnostics_and_candidates(tmp_path: Path):
    source = tmp_path / "mystery"
    source.write_bytes(b"not a supported file format")

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))

    assert outcome.file_type is FileType.UNKNOWN
    assert audit["detection"]["state"] == "final_unknown"
    assert audit["detection"]["scores"] == {"EML": 0.0, "JPEG": 0.0, "PDF": 0.0}
    assert audit["source_validations"]
    assert audit["candidates"]
    assert any(candidate["validation"]["warnings"] for candidate in audit["candidates"])


def test_validator_uses_spawn_and_converts_crash_and_timeout_to_warnings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    module = tmp_path / "validator_probe.py"
    module.write_text(
        "from __future__ import annotations\n"
        "import os\n"
        "import time\n"
        "from recover_tool.core.model import ValidationResult\n"
        "def pid(path):\n"
        "    return ValidationResult(True, 1.0, 1.0, (), {'pid': os.getpid()})\n"
        "def crash(path):\n"
        "    raise RuntimeError('probe')\n"
        "def hang(path):\n"
        "    time.sleep(5)\n"
        "    return ValidationResult(True, 1.0, 1.0, (), {})\n",
        encoding="ascii",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    source = tmp_path / "source"
    source.write_bytes(b"local")

    isolated, isolated_warnings = _run_validator(source, "validator_probe:pid", 5.0)
    crashed, crash_warnings = _run_validator(source, "validator_probe:crash", 5.0)
    timed_out, timeout_warnings = _run_validator(source, "validator_probe:hang", 0.1)

    assert isolated is not None and isolated.metrics["pid"] != os.getpid()
    assert isolated_warnings == ()
    assert crashed is None
    assert crash_warnings == ("validator_crash:validator_probe:crash",)
    assert timed_out is None
    assert timeout_warnings == ("validator_timeout:validator_probe:hang",)


def test_batch_is_sorted_and_one_failure_does_not_stop_other_files(tmp_path: Path):
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    (input_dir / "b-broken").write_bytes(b"unsupported")
    (input_dir / "a-image").write_bytes(_damaged_jpeg())

    outcomes = recover_batch(
        input_dir,
        tmp_path / "output",
        RecoveryConfig(per_file_seconds=20, workers=2, batch_seconds=30),
    )

    assert [outcome.source_path.name for outcome in outcomes] == ["a-image", "b-broken"]
    assert outcomes[0].file_type is FileType.JPEG
    assert outcomes[0].output_path is not None
    assert outcomes[1].file_type is FileType.UNKNOWN
    assert all(outcome.audit_path.is_file() for outcome in outcomes)


def test_valid_jpeg_is_published_without_repair_search(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "complete.jpg"
    source.write_bytes(baseline_jpeg(size=(16, 16), color=(10, 20, 30)))
    destinations = pipeline._reserve_destinations((source,), tmp_path / "output", tmp_path / "output")[source]
    monkeypatch.setattr(
        pipeline,
        "_diagnose_and_plan",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("repair search must not run")),
    )

    result = pipeline._recover_one_impl(
        source, destinations, RecoveryConfig(per_file_seconds=20), time.monotonic() + 20
    )
    audit = json.loads(result.audit_json)

    assert result.outcome.output_path == destinations.jpeg_path
    assert audit["selected"]["plan"]["name"] == "source_passthrough"
    assert not any(warning.startswith("candidate_build_error") for warning in result.outcome.warnings)


def test_zero_batch_timeout_processes_every_path(tmp_path: Path):
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    for name in ("c", "a", "b"):
        (input_dir / name).write_bytes(_damaged_jpeg())

    outcomes = recover_batch(
        input_dir,
        tmp_path / "output",
        RecoveryConfig(workers=2, batch_seconds=0.0),
    )

    assert [outcome.source_path.name for outcome in outcomes] == ["a", "b", "c"]
    assert all(outcome.file_type is FileType.JPEG for outcome in outcomes)
    assert all(outcome.output_path is not None and outcome.output_path.is_file() for outcome in outcomes)
    assert all("batch_deadline_exceeded" not in outcome.warnings for outcome in outcomes)
    assert all(outcome.audit_path.is_file() for outcome in outcomes)


def test_all_cli_commands_remain_offline_and_batch_honors_audit_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    calls: list[str] = []

    def blocked(name: str):
        def fail(*args, **kwargs):
            calls.append(name)
            raise AssertionError(f"network primitive used: {name}")

        return fail

    monkeypatch.setattr("socket.socket", blocked("socket.socket"))
    monkeypatch.setattr("urllib.request.urlopen", blocked("urllib.request.urlopen"))
    monkeypatch.setattr("http.client.HTTPConnection", blocked("http.client.HTTPConnection"))

    source = tmp_path / "random.bin"
    source.write_bytes(_damaged_jpeg())
    batch_input = tmp_path / "batch-input"
    batch_input.mkdir()
    (batch_input / "9").write_bytes(_damaged_jpeg())
    repair_output = tmp_path / "repair-output"
    batch_output = tmp_path / "batch-output"
    audit_output = tmp_path / "reports"

    assert main(["inspect", str(source)]) == 0
    assert main(["repair", str(source), "--output", str(repair_output)]) == 0
    assert main(
        [
            "batch",
            str(batch_input),
            "--output",
            str(batch_output),
            "--workers",
            "1",
            "--audit",
            str(audit_output),
        ]
    ) == 0

    assert calls == []
    assert (batch_output / "09.jpg").is_file()
    assert list(audit_output.glob("*.audit.json"))
    printed = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert {item["command"] for item in printed} == {"inspect", "repair", "batch"}


def test_cli_returns_nonzero_for_unknown_repair_and_failed_batch(tmp_path: Path):
    unknown = tmp_path / "unknown"
    unknown.write_bytes(b"unsupported")
    batch_input = tmp_path / "batch"
    batch_input.mkdir()
    (batch_input / "unknown").write_bytes(b"unsupported")

    repair_status = main(["repair", str(unknown), "--output", str(tmp_path / "repair")])
    batch_status = main(
        [
            "batch",
            str(batch_input),
            "--output",
            str(tmp_path / "batch-output"),
            "--audit",
            str(tmp_path / "batch-audit"),
            "--workers",
            "1",
        ]
    )

    assert repair_status != 0
    assert batch_status != 0


def test_runtime_pipeline_does_not_load_evaluation_modules(tmp_path: Path):
    before = {name for name in sys.modules if name.startswith("recover_tool.evaluation")}
    source = tmp_path / "source"
    source.write_bytes(_damaged_jpeg())

    recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))

    after = {name for name in sys.modules if name.startswith("recover_tool.evaluation")}
    assert after == before


def test_audit_uses_stable_candidate_names_not_random_temporary_paths(tmp_path: Path):
    source = tmp_path / "source"
    source.write_bytes(_damaged_jpeg())

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))

    audit_text = outcome.audit_path.read_text(encoding="utf-8")
    assert "recover-tool-" not in audit_text
    assert '"output_path":"candidate-0.jpg"' in audit_text


def test_jpeg_topology_audit_records_plan_evidence(tmp_path: Path):
    from tests.evaluation.test_runtime_isolation import _delete_segments, _with_exif_dimensions

    source = tmp_path / "renamed-input.bin"
    source.write_bytes(
        _delete_segments(
            _with_exif_dimensions(
                baseline_jpeg(size=(64, 32)),
                width=64,
                height=32,
                thumbnail=baseline_jpeg(size=(16, 8)),
            ),
            markers=(0xC0, 0xDA),
        )
    )

    outcome = recover_one(source, tmp_path / "out", RecoveryConfig(per_file_seconds=30))
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))
    topology_candidates = [
        candidate
        for candidate in audit["candidates"]
        if candidate["plan"]["name"] == "jpeg.header_topology_recovery"
    ]

    assert topology_candidates
    assert all("reference" not in json.dumps(candidate).lower() for candidate in topology_candidates)
    assert any(
        assumption.startswith("dimension_source=")
        for candidate in topology_candidates
        for assumption in candidate["plan"]["assumptions"]
    )
    assert any(
        assumption.startswith("entropy_region=")
        for candidate in topology_candidates
        for assumption in candidate["plan"]["assumptions"]
    )
    assert audit["selected"]["plan"]["assumptions"] == topology_candidates[0]["plan"]["assumptions"]


def test_temporary_cleanup_failure_is_retained_as_an_audit_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    source = tmp_path / "source"
    source.write_bytes(_damaged_jpeg())
    monkeypatch.setattr(pipeline, "_single_worker", _cleanup_failure_single_worker)

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))

    assert "temporary_cleanup_error:PermissionError" in outcome.warnings
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))
    assert "temporary_cleanup_error:PermissionError" in audit["warnings"]


@pytest.mark.integration
def test_preliminary_hard_pdf_page_and_artifact_baseline(tmp_path: Path) -> None:
    from recover_tool.evaluation.metrics import normalized_lcs, normalized_text_payload, pixel_match

    expected = {
        "03": ((1, 0, 1, 1, 1), (595.2756, 841.8898)),
        "49": ((1, 0, 1, 1, 1), (595.2756, 841.8898)),
        "64": ((1, 0, 1, 1, 1), (595.2756, 841.8898)),
        "79": ((1, 0, 1, 1), (612.0, 792.0)),
    }
    if any(not Path(f"初赛数据集/damaged/{ident}_20").is_file() for ident in expected):
        pytest.skip("preliminary competition dataset is unavailable")

    text_coverage = {"03": 1.0, "49": 0.999, "64": 1.0, "79": 1.0}
    baseline_order = {
        "03": (1, 2, 4, 3),
        "49": (2, 3, 1, 4),
        "64": (2, 1, 3, 4),
        "79": (1, 2, 3),
    }
    page_total = 0
    image_total = 0
    for ident, (image_pages, page_size) in expected.items():
        outcome = recover_one(
            Path(f"初赛数据集/damaged/{ident}_20"),
            tmp_path / ident,
            RecoveryConfig(per_file_seconds=300),
        )
        audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))
        assert outcome.output_path is not None
        assert audit["selected"]["plan"]["name"] == "pdf.source_page_layout"
        assert audit["selected"]["validation"]["loadable"] is True
        assumptions = audit["selected"]["plan"]["assumptions"]
        assert any(item.startswith("partial_page_programs=") for item in assumptions)
        assert any(item.startswith("images_with_estimated_placement=") for item in assumptions)

        records = [record for record in audit["artifacts"] if record["kind"] == "image"]
        published = [
            (outcome.output_path.parent / record["path"]).read_bytes()
            for record in records
        ]
        with pikepdf.open(outcome.output_path) as pdf:
            assert len(pdf.pages) == len(image_pages)
            actual_pages = []
            embedded = []
            for page in pdf.pages:
                assert float(page.MediaBox[2]) == pytest.approx(page_size[0])
                assert float(page.MediaBox[3]) == pytest.approx(page_size[1])
                images = [
                    value.read_raw_bytes()
                    for value in page.Resources.get("/XObject", {}).values()
                ]
                actual_pages.append(len(images))
                embedded.extend(images)
        assert tuple(actual_pages) == image_pages
        assert embedded == published
        assert all(record["source_ranges"] for record in records)
        for new_index, old_index in enumerate(baseline_order[ident], 1):
            baseline_image = Path(f"WWD-初赛结果/recover/{ident}-{old_index}.jpg")
            if not baseline_image.is_file():
                continue
            recovered_image = outcome.output_path.parent / records[new_index - 1]["path"]
            rate = pixel_match(baseline_image, recovered_image)
            minimum = 0.4009 if (ident, new_index) == ("03", 3) else 1.0
            assert rate >= minimum
        page_total += len(actual_pages)
        image_total += len(records)

        text_record = next(
            record for record in audit["artifacts"] if record["kind"] == "text"
        )
        published_text = (outcome.output_path.parent / text_record["path"]).read_text(
            encoding="utf-8"
        )
        baseline_text = Path(f"WWD-初赛结果/recover/{ident}.txt").read_text(encoding="utf-8")
        assert normalized_lcs(
            normalized_text_payload(baseline_text), normalized_text_payload(published_text)
        ) >= text_coverage[ident]

        if ident == "03":
            inserted = [
                record for record in records
                if "pdf.ascii85_single_symbol_insert:14583508:0x55" in record["warnings"]
            ]
            assert [record["path"] for record in inserted] == ["03_20-3.jpg"]
            assert inserted[0]["source_ranges"] == [[13056415, 14583508], [14583508, 18160312]]
            assert "jpeg.partial_ascii85_prefix" not in inserted[0]["warnings"]
            assert published_text.count("IMG_20240802_115204.jpg") == 1
        if ident == "49":
            assert "images_with_estimated_placement=1" in assumptions

    assert (page_total, image_total) == (19, 15)
