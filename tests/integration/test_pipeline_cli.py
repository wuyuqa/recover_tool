from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

import recover_tool.pipeline as pipeline
from recover_tool.cli import main
from recover_tool.core.model import DecisionState, FileType
from recover_tool.pipeline import RecoveryConfig, _run_validator, recover_batch, recover_one
from tests.builders.eml import multipart_eml
from tests.builders.jpeg import baseline_jpeg
from tests.builders.pdf import minimal_pdf


def _damaged_jpeg() -> bytes:
    return baseline_jpeg(size=(16, 16), color=(10, 20, 30))[2:-2]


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


def test_batch_deadline_records_every_unscheduled_path(tmp_path: Path):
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
    assert all(outcome.warnings == ("batch_deadline_exceeded",) for outcome in outcomes)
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


def test_temporary_cleanup_failure_is_retained_as_an_audit_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    source = tmp_path / "source"
    source.write_bytes(_damaged_jpeg())
    temporary_root = tmp_path / "temporary"
    temporary_root.mkdir()

    class CleanupFailureDirectory:
        def __init__(self, prefix: str) -> None:
            self.name = str(temporary_root)

        def cleanup(self) -> None:
            raise PermissionError("open validator handle")

    monkeypatch.setattr(pipeline, "TemporaryDirectory", CleanupFailureDirectory)

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))

    assert "temporary_cleanup_error:PermissionError" in outcome.warnings
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))
    assert "temporary_cleanup_error:PermissionError" in audit["warnings"]
