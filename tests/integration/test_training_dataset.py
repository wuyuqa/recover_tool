from __future__ import annotations

import ast
import json
from pathlib import Path

import pytest

from recover_tool.core.model import DecisionState, DetectionResult, FileType, ValidationResult
from tests.builders.eml import multipart_eml
from tests.builders.jpeg import baseline_jpeg
from tests.builders.pdf import minimal_pdf


def _write_pair(root: Path, file_id: int, suffix: str, data: bytes) -> None:
    ident = f"{file_id:02d}"
    (root / "damaged").mkdir(parents=True, exist_ok=True)
    (root / "reference" / ident).mkdir(parents=True, exist_ok=True)
    (root / "damaged" / f"{ident}_6").write_bytes(data)
    (root / "reference" / ident / f"{ident}{suffix}").write_bytes(data)


def test_gate_report_contains_metrics_and_per_file_evidence(tmp_path: Path) -> None:
    for index in range(1, 6):
        _write_pair(tmp_path, index, ".jpg", baseline_jpeg())
        _write_pair(tmp_path, index + 10, ".pdf", minimal_pdf())
        _write_pair(tmp_path, index + 20, ".eml", multipart_eml())

    negative = tmp_path / "negative"
    negative.mkdir()
    for name, payload in {
        "image.png": b"\x89PNG\r\n\x1a\n",
        "archive.zip": b"PK\x03\x04",
        "word.docx": b"PK\x03\x04[Content_Types].xml",
        "video.mp4": b"\x00\x00\x00\x18ftypmp42",
        "note.txt": b"plain text",
        "random.bin": bytes(range(32)),
    }.items():
        (negative / name).write_bytes(payload)

    report_path = tmp_path / ".artifacts" / "gate.json"
    from recover_tool.evaluation.gate import run_gate

    corpus_before = {
        path.relative_to(tmp_path): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file() and ".artifacts" not in path.parts
    }
    report = run_gate(tmp_path, report_path)
    loaded = json.loads(report_path.read_text(encoding="utf-8"))
    corpus_after = {
        path.relative_to(tmp_path): path.read_bytes()
        for path in tmp_path.rglob("*")
        if path.is_file() and ".artifacts" not in path.parts
    }

    for key in (
        "known_recall",
        "unknown_false_positive_rate",
        "easy_load_rate",
        "medium_structure_rate",
        "hard_non_regression_rate",
        "elapsed_seconds",
    ):
        assert key in loaded["metrics"]
    assert loaded["files"]
    assert loaded["counts"]["training"] == 15
    assert loaded["counts"]["synthetic_holdout"] == 18
    assert loaded["counts"]["negative"] == 6
    assert all({"sample_id", "expected", "decision", "evidence"} <= set(item) for item in loaded["files"])
    assert report == loaded
    assert corpus_after == corpus_before


def test_gate_rejects_reports_outside_artifacts(tmp_path: Path) -> None:
    from recover_tool.evaluation.gate import run_gate

    _write_pair(tmp_path, 1, ".jpg", baseline_jpeg())

    with pytest.raises(ValueError, match=r"\.artifacts"):
        run_gate(tmp_path, tmp_path / "gate.json")


def test_runtime_isolation_allows_cli_evaluation_subcommand() -> None:
    from recover_tool.evaluation.gate import _runtime_isolation_violations

    assert "cli.py" not in _runtime_isolation_violations()


def test_official_non_regression_uses_scored_content_not_validator_heuristic() -> None:
    from recover_tool.evaluation.gate import _official_content_non_regressed

    source = ValidationResult(True, 1.0, 0.9, (), {})
    recovered = ValidationResult(True, 1.0, 0.7, (), {})

    assert _official_content_non_regressed(source, recovered, 0.2, 0.3)


def test_official_score_bounds_accept_a_valid_nonperfect_score() -> None:
    from recover_tool.evaluation.gate import _official_scores_in_bounds

    assert _official_scores_in_bounds(
        {
            "type_score": 100.0,
            "repair_score": 90.0,
            "content_score": 490.0,
            "technical_score": 680.0,
            "content_max_score": 600.0,
            "technical_max_score": 800.0,
        }
    )


def test_official_score_bounds_tolerates_accumulated_float_rounding() -> None:
    from recover_tool.evaluation.gate import _official_scores_in_bounds

    assert _official_scores_in_bounds(
        {
            "type_score": 100.00000000000007,
            "repair_score": 90.00000000000004,
            "content_score": 490.18872652894424,
            "technical_score": 680.1887265289444,
            "content_max_score": 600.0,
            "technical_max_score": 800.0,
        }
    )


def test_gate_passes_only_explicit_jpeg_prior_libraries_to_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from recover_tool.evaluation import gate

    _write_pair(tmp_path, 1, ".jpg", baseline_jpeg())
    library = tmp_path / "same-encoder-library"
    library.mkdir()
    captured = []

    # Capture the configuration at the gate/recovery boundary without changing
    # recovery behavior; recursion is avoided by retaining the original first.
    original = gate.recover_one

    def capture(path, output_dir, config):
        captured.append(config.jpeg_prior_libraries)
        return original(path, output_dir, config)

    monkeypatch.setattr(gate, "recover_one", capture)

    gate.run_gate(
        tmp_path,
        tmp_path / ".artifacts" / "gate.json",
        jpeg_prior_libraries=(library,),
    )

    assert captured == [(library,)]


def test_gate_cli_accepts_repeatable_jpeg_prior_library(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from recover_tool.evaluation import gate

    captured = {}

    def run(root, report, *, jpeg_prior_libraries=()):
        captured["root"] = root
        captured["report"] = report
        captured["libraries"] = jpeg_prior_libraries
        return {"passed": True}

    monkeypatch.setattr(gate, "run_gate", run)
    first = tmp_path / "one"
    second = tmp_path / "two"

    assert gate.main(
        [
            "--root",
            str(tmp_path),
            "--report",
            str(tmp_path / ".artifacts" / "gate.json"),
            "--jpeg-prior-library",
            str(first),
            "--jpeg-prior-library",
            str(second),
        ]
    ) == 0
    assert captured["libraries"] == (first, second)


def test_gate_cli_accepts_repeatable_jpeg_prior_pack(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from recover_tool.evaluation import gate

    captured = {}

    def run(root, report, *, jpeg_prior_libraries=(), jpeg_prior_packs=()):
        captured["packs"] = jpeg_prior_packs
        return {"passed": True}

    monkeypatch.setattr(gate, "run_gate", run)
    first = tmp_path / "one.json"
    second = tmp_path / "two.json"

    assert gate.main([
        "--root", str(tmp_path), "--report", str(tmp_path / ".artifacts" / "gate.json"),
        "--jpeg-prior-pack", str(first), "--jpeg-prior-pack", str(second),
    ]) == 0
    assert captured["packs"] == (first, second)


def test_gate_cli_does_not_expose_same_content_eml_prior_library(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from recover_tool.evaluation import gate

    del monkeypatch

    with pytest.raises(SystemExit):
        gate.main(
            [
                "--root",
                str(tmp_path),
                "--report",
                str(tmp_path / ".artifacts" / "gate.json"),
                "--eml-prior-library",
                str(tmp_path / "library"),
            ]
        )


def test_runtime_isolation_audit_rejects_literal_dynamic_evaluation_import(tmp_path: Path) -> None:
    from recover_tool.evaluation.gate import _imports_evaluation

    node = ast.parse(
        "import importlib\nimportlib.import_module('recover_tool.evaluation.metrics')\n"
    ).body[1].value

    assert _imports_evaluation(node, tmp_path / "core" / "module.py", tmp_path)


def test_threshold_calibration_parses_each_development_and_negative_sample_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from recover_tool.evaluation import gate

    samples = (
        gate._SyntheticSample("jpeg", "jpeg", FileType.JPEG, b"jpeg"),
        gate._SyntheticSample("pdf", "pdf", FileType.PDF, b"pdf"),
    )
    calls: list[bytes] = []

    def detected(data: bytes, _config):
        calls.append(data)
        file_type = FileType.JPEG if data == b"jpeg" else FileType.PDF
        scores = {FileType.JPEG: 0.0, FileType.PDF: 0.0, FileType.EML: 0.0}
        scores[file_type] = 1.0
        return DetectionResult(file_type, DecisionState.CONFIDENT, scores, (), (), 1.0)

    monkeypatch.setattr(gate, "_detect_bytes", detected)

    gate._calibrate(samples, {"jpeg", "pdf"}, (("negative", b"negative"),))

    assert calls == [b"jpeg", b"pdf", b"negative"]


def test_gate_lists_failed_sample_ids_and_cli_returns_one(tmp_path: Path) -> None:
    from recover_tool.evaluation.gate import main

    _write_pair(tmp_path, 1, ".jpg", baseline_jpeg())
    (tmp_path / "damaged" / "01_6").write_bytes(b"not a recoverable competition format")
    report_path = tmp_path / ".artifacts" / "failed-gate.json"

    assert main(["--root", str(tmp_path), "--report", str(report_path)]) == 1

    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["passed"] is False
    assert report["gates"]["training_known_recall"] == {
        "passed": False,
        "failed_sample_ids": ["01"],
    }


def test_gate_uses_official_scores_to_fail_unchanged_loadable_files(tmp_path: Path) -> None:
    from recover_tool.evaluation.gate import run_gate

    _write_pair(tmp_path, 1, ".jpg", baseline_jpeg())
    report = run_gate(tmp_path, tmp_path / ".artifacts" / "gate.json")

    assert report["passed"] is True
    assert report["official_scores"]["type_score"] == pytest.approx(100.0)
    assert report["official_scores"]["repair_score"] == pytest.approx(0.0)
    assert report["official_scores"]["content_score"] == pytest.approx(6.0)
    assert report["official_scores"]["content_max_score"] == pytest.approx(6.0)
    assert report["official_scores"]["technical_score"] == pytest.approx(106.0)
    assert report["official_scores"]["technical_max_score"] == pytest.approx(206.0)
    assert report["gates"]["official_technical_score"] == {
        "passed": True,
        "failed_sample_ids": [],
    }
    assert report["files"][0]["official"]["repair_success"] is False
    assert report["files"][0]["official"]["content_score"] == pytest.approx(6.0)


def test_gate_scores_standalone_jpeg_from_recovered_container_pixels(tmp_path: Path) -> None:
    from recover_tool.evaluation.gate import run_gate

    reference = baseline_jpeg(size=(16, 16), color=(10, 20, 30))
    _write_pair(tmp_path, 1, ".jpg", reference)
    (tmp_path / "damaged" / "01_6").write_bytes(reference[2:-2])

    report = run_gate(tmp_path, tmp_path / ".artifacts" / "gate.json")

    sample = report["files"][0]
    assert sample["artifacts"]["jpeg_container_pixel_rate"] == pytest.approx(1.0)
    assert sample["official"]["image_rate"] == pytest.approx(1.0)
    assert sample["official"]["composite_rate"] == pytest.approx(1.0)
    assert sample["official"]["content_score"] == pytest.approx(6.0)


def test_gate_scores_published_artifacts_against_reference_materials(tmp_path: Path) -> None:
    from recover_tool.evaluation.gate import run_gate

    (tmp_path / "damaged").mkdir()
    (tmp_path / "damaged" / "01_12").write_bytes(multipart_eml())
    reference = tmp_path / "reference" / "01"
    (reference / "materials" / "texts").mkdir(parents=True)
    (reference / "01.eml").write_bytes(multipart_eml().replace(b"Hello=20world", b"Other=20body"))
    (reference / "materials" / "texts" / "01.txt").write_text("Hello world\n", encoding="utf-8")

    report = run_gate(tmp_path, tmp_path / ".artifacts" / "gate.json")

    assert "text_score" in report["official_scores"]
    assert "image_score" in report["official_scores"]
    official = report["files"][0]["official"]
    assert official["text_rate"] == pytest.approx(1.0)
    assert official["image_rate"] == 0.0
    assert official["text_weight"] == 1.0
    assert official["composite_rate"] == pytest.approx(1.0)
