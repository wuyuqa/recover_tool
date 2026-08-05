from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

import recover_tool.formats.jpeg.coefficients as coefficients
import recover_tool.pipeline as pipeline
from recover_tool.core.model import FileType
from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.repair import diagnose_jpeg, generate_jpeg_plans
from recover_tool.pipeline import RecoveryConfig
from tests.builders.jpeg import baseline_jpeg


def _budget_exhausted(*args, **kwargs):
    raise ValueError("coefficient decode work budget exceeded")


def test_budget_exhaustion_is_recorded_without_blocking_exact_marker_repair(
    monkeypatch: pytest.MonkeyPatch,
):
    clean = baseline_jpeg(size=(24, 16), color=(31, 97, 151))
    damaged = clean[2:-2]
    monkeypatch.setattr(coefficients, "decode_scan_coefficients", _budget_exhausted)

    structure = parse_jpeg(damaged)
    issues = diagnose_jpeg(damaged, structure)
    plans = generate_jpeg_plans(damaged, structure)

    assert any(issue.category == "jpeg.coefficient_decode_budget_exceeded" for issue in issues)
    exact = next(plan for plan in plans if plan.name == "jpeg.exact_marker_repair")
    assert apply_patch_plan(damaged, exact) == clean


def test_pipeline_publishes_jpeg_marker_repair_when_coefficient_evidence_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    clean = baseline_jpeg(size=(24, 16), color=(31, 97, 151))
    source = tmp_path / "damaged.jpg"
    source.write_bytes(clean[2:-2])
    monkeypatch.setattr(coefficients, "decode_scan_coefficients", _budget_exhausted)
    output_dir = tmp_path / "output"
    destinations = pipeline._reserve_destinations((source,), output_dir, output_dir)[source]

    result = pipeline._recover_one_impl(
        source,
        destinations,
        RecoveryConfig(per_file_seconds=20),
        time.monotonic() + 20,
    )
    outcome = pipeline._finalize_worker_result(result, destinations)

    assert outcome.file_type is FileType.JPEG
    assert outcome.output_path == output_dir / "damaged.jpg"
    assert outcome.output_path.read_bytes() == clean
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))
    assert not any(warning.startswith("pipeline_crash:") for warning in audit["warnings"])
    assert any(issue["category"] == "jpeg.coefficient_decode_budget_exceeded" for issue in audit["issues"])
    assert audit["selected"]["plan"]["name"] == "jpeg.exact_marker_repair"
