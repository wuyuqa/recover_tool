from __future__ import annotations

from hashlib import sha256
from io import BytesIO

import pytest
from PIL import Image

from recover_tool.core.model import PatchOp, PatchOpKind, PatchPlan
from recover_tool.formats.jpeg.validate import validate_jpeg_bytes


def _loadable_jpeg() -> bytes:
    output = BytesIO()
    Image.new("RGB", (32, 16), "white").save(output, format="JPEG")
    return output.getvalue()


def test_headerless_prefix_reports_source_relative_entropy_coverage() -> None:
    candidate = _loadable_jpeg()
    damaged = candidate + b"discarded-source-entropy"
    plan = PatchPlan(
        "jpeg.headerless_420_recovery",
        (
            PatchOp(
                PatchOpKind.DELETE,
                len(candidate),
                len(damaged) - len(candidate),
                b"",
                "discard unverified source suffix",
            ),
        ),
        (
            "source_entropy_bytes=10000",
            "preserved_entropy_bytes=100",
            f"source_sha256={sha256(damaged).hexdigest()}",
            f"output_sha256={sha256(candidate).hexdigest()}",
        ),
        1.0,
        0.01,
    )

    result = validate_jpeg_bytes(candidate, recovery_plan=plan, damaged_source=damaged)

    assert result.loadable
    assert result.metrics["entropy_preservation"] == pytest.approx(0.01)
    assert result.content_yield == pytest.approx(0.01)


def test_unproven_loadable_preview_does_not_report_complete_content() -> None:
    plan = PatchPlan(
        "jpeg.headerless_resized_preview",
        (),
        ("source_entropy_bytes=10000", "preserved_entropy_bytes=250"),
        1.0,
        0.025,
    )

    result = validate_jpeg_bytes(_loadable_jpeg(), recovery_plan=plan)

    assert result.content_yield == 0.0
    assert "source_entropy_bytes" not in result.metrics
    assert result.metrics["unverified_source_relative_metrics"] is True
    assert result.metrics.get("full_stream_verified", 0) == 0


def test_source_entropy_claim_bound_to_an_unrelated_damaged_source_is_rejected() -> None:
    candidate = _loadable_jpeg()
    claimed_source = candidate + b"claimed-source"
    actual_source = candidate + b"different-source"
    plan = PatchPlan(
        "jpeg.headerless_420_recovery",
        (
            PatchOp(
                PatchOpKind.DELETE,
                len(candidate),
                len(claimed_source) - len(candidate),
                b"",
                "discard claimed suffix",
            ),
        ),
        (
            "source_entropy_bytes=1000",
            "preserved_entropy_bytes=900",
            f"source_sha256={sha256(claimed_source).hexdigest()}",
            f"output_sha256={sha256(candidate).hexdigest()}",
        ),
        1.0,
        0.9,
    )

    result = validate_jpeg_bytes(candidate, recovery_plan=plan, damaged_source=actual_source)

    assert result.content_yield == 0.0
    assert "source_entropy_bytes" not in result.metrics
