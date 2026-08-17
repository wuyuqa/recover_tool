from __future__ import annotations

from io import BytesIO

import pytest
from PIL import Image

from recover_tool.core.model import PatchPlan
from recover_tool.formats.jpeg.validate import validate_jpeg_bytes


def _loadable_jpeg() -> bytes:
    output = BytesIO()
    Image.new("RGB", (32, 16), "white").save(output, format="JPEG")
    return output.getvalue()


def test_headerless_prefix_reports_source_relative_entropy_coverage() -> None:
    plan = PatchPlan(
        "jpeg.headerless_420_recovery",
        (),
        ("source_entropy_bytes=10000", "preserved_entropy_bytes=100"),
        1.0,
        0.01,
    )

    result = validate_jpeg_bytes(_loadable_jpeg(), recovery_plan=plan)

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

    assert result.content_yield == pytest.approx(0.025)
    assert result.metrics.get("full_stream_verified", 0) == 0
