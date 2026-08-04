from __future__ import annotations

from dataclasses import replace
from io import BytesIO
import json
from pathlib import Path
from time import monotonic

from PIL import Image

import recover_tool.pipeline as pipeline
from recover_tool.core.model import FileType
from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.repair import generate_hard_jpeg_plans
from tests.builders.jpeg import baseline_jpeg


def _pattern_jpeg(size: tuple[int, int] = (64, 32)) -> bytes:
    image = Image.new("RGB", size)
    image.putdata(
        [
            ((x * 29 + y * 7) % 256, (x * 11 + y * 31) % 256, (x * 17 + y * 13) % 256)
            for y in range(size[1])
            for x in range(size[0])
        ]
    )
    output = BytesIO()
    image.save(output, format="JPEG", quality=87)
    return output.getvalue()


def _crop_fixture() -> tuple[bytes, object]:
    clean = _pattern_jpeg()
    scan = parse_jpeg(clean).scans[0]
    start = scan.entropy_start + (scan.entropy_end - scan.entropy_start) // 3
    damaged = clean[:start] + clean[start + 8 :]
    plan = next(
        plan
        for plan in generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
        if plan.name == "jpeg.coefficient_recovery"
    )
    return damaged, plan


def test_pipeline_crop_candidate_audit_uses_plan_bound_source_metrics(tmp_path: Path) -> None:
    damaged, _ = _crop_fixture()
    source = tmp_path / "damaged.jpg"
    source.write_bytes(damaged)

    outcome = pipeline.recover_one(
        source,
        tmp_path / "output",
        pipeline.RecoveryConfig(per_file_seconds=20, max_candidates=3),
    )
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))
    candidate = next(item for item in audit["candidates"] if item["plan"]["name"] == "jpeg.coefficient_recovery")
    metrics = candidate["validation"]["metrics"]

    assert outcome.file_type is FileType.JPEG
    assert outcome.output_path is not None
    assert metrics["expected_mcus"] == 8
    assert metrics["preserved_mcus"] == 4
    assert metrics["discarded_mcus"] == 4
    assert metrics["entropy_preservation"] == 0.5


def test_pipeline_adapter_rejects_plan_metrics_for_unrelated_candidate(tmp_path: Path) -> None:
    _, plan = _crop_fixture()
    unrelated = tmp_path / "unrelated.jpg"
    unrelated.write_bytes(baseline_jpeg(size=(64, 16), color=(17, 91, 143)))
    adapter = pipeline._PipelineAdapter(FileType.JPEG, unrelated, monotonic() + 20, 3)

    validation = adapter.validate_candidate(unrelated, plan)

    assert validation.metrics["expected_mcus"] == 4
    assert validation.metrics["discarded_mcus"] == 0
    assert validation.metrics["entropy_preservation"] == 1.0


def test_pipeline_validation_cache_keeps_complete_plan_identities_separate(tmp_path: Path) -> None:
    damaged, plan = _crop_fixture()
    candidate = tmp_path / "crop.jpg"
    candidate.write_bytes(apply_patch_plan(damaged, plan))
    altered = replace(
        plan,
        assumptions=tuple(
            "expected_mcus=12"
            if assumption == "expected_mcus=8"
            else "discarded_mcus=8"
            if assumption == "discarded_mcus=4"
            else assumption
            for assumption in plan.assumptions
        ),
    )
    output_digest = next(
        assumption for assumption in plan.assumptions if assumption.startswith("output_sha256=")
    )
    duplicate_digest = replace(plan, assumptions=plan.assumptions + (output_digest,))

    first = pipeline._PipelineAdapter(FileType.JPEG, candidate, monotonic() + 20, 3)
    altered_validation = first.validate_candidate(candidate, altered)
    valid_after_altered = first.validate_candidate(candidate, plan)
    duplicate_after_valid = first.validate_candidate(candidate, duplicate_digest)

    assert altered_validation.metrics["expected_mcus"] == 12
    assert valid_after_altered.metrics["expected_mcus"] == 8
    assert duplicate_after_valid.metrics["expected_mcus"] == 4
    assert duplicate_after_valid.metrics["discarded_mcus"] == 0

    second = pipeline._PipelineAdapter(FileType.JPEG, candidate, monotonic() + 20, 3)
    duplicate_first = second.validate_candidate(candidate, duplicate_digest)
    valid_after_duplicate = second.validate_candidate(candidate, plan)

    assert duplicate_first.metrics["expected_mcus"] == 4
    assert valid_after_duplicate.metrics["expected_mcus"] == 8
