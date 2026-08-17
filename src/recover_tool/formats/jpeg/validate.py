from __future__ import annotations

from hashlib import sha256
from io import BytesIO
from pathlib import Path
import warnings

from PIL import Image, ImageChops

from recover_tool.core.model import PatchPlan, ValidationResult
from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.jpeg.parse import parse_jpeg


_COEFFICIENT_AUDIT_BYTE_LIMIT = 2 * 1024 * 1024
_NON_UNIFORM_EXACT_PIXEL_LIMIT = 2_000_000


def _should_audit_coefficients(source: bytes, recovery_plan: PatchPlan | None) -> bool:
    """Keep coefficient recovery evidence mandatory for modified candidates."""
    if len(source) <= _COEFFICIENT_AUDIT_BYTE_LIMIT:
        return True
    # The missing-segment planner has already proved these insertions by JPEG
    # grammar, reparse, and a strict Pillow decode.  It never changes source
    # entropy bytes; a second Python-level entropy decode of a multi-megabyte
    # image adds runtime without improving that proof.
    return recovery_plan is not None and recovery_plan.name not in {
        "source_passthrough",
        "jpeg.exact_marker_repair",
        "jpeg.inferred_missing_segment_bytes_repair",
    }


def _non_uniformity(rgb: Image.Image) -> tuple[int, bool]:
    """Return exact variance for small images and a C-level proof for large ones."""
    pixel_count = rgb.width * rgb.height
    first_pixel = rgb.getpixel((0, 0)) if pixel_count else None
    if first_pixel is None:
        return 0, True
    if pixel_count <= _NON_UNIFORM_EXACT_PIXEL_LIMIT:
        pixel_data = (
            rgb.get_flattened_data()
            if hasattr(rgb, "get_flattened_data")
            else rgb.getdata()
        )
        pixels = iter(pixel_data)
        next(pixels, None)
        return sum(pixel != first_pixel for pixel in pixels), True
    uniform = Image.new("RGB", rgb.size, first_pixel)
    return (1 if ImageChops.difference(rgb, uniform).getbbox() else 0), False


def _warning_messages(
    captured: list[warnings.WarningMessage],
    failure: Exception | None = None,
) -> tuple[str, ...]:
    messages = [f"{item.category.__name__}: {item.message}" for item in captured]
    if failure is not None:
        messages.append(f"validation_error:{type(failure).__name__}")
    return tuple(sorted(messages))


def _plan_recovery_metrics(
    plan: PatchPlan | None,
    decoded_metrics: dict[str, float | int] | None,
    final_bytes: bytes,
) -> dict[str, float | int] | None:
    """Return source-relative crop metrics only from a generated recovery plan."""
    if plan is None or plan.name != "jpeg.coefficient_recovery" or decoded_metrics is None:
        return None
    if not any(
        assumption in {"coefficient_prefix_crop", "coefficient_restart_row_crop"}
        for assumption in plan.assumptions
    ):
        return None
    output_digests = [
        assumption.removeprefix("output_sha256=")
        for assumption in plan.assumptions
        if assumption.startswith("output_sha256=")
    ]
    # Callers pass only final bytes through this helper, so the digest binds a
    # source-relative plan to this exact output without trusting JPEG metadata.
    if len(output_digests) != 1 or output_digests[0] != sha256(final_bytes).hexdigest():
        return None
    values: dict[str, int] = {}
    for assumption in plan.assumptions:
        key, separator, raw_value = assumption.partition("=")
        if separator and key in {
            "expected_mcus",
            "preserved_mcus",
            "discarded_mcus",
            "verified_post_restart_mcus",
        }:
            try:
                values[key] = int(raw_value)
            except ValueError:
                return None
    if set(values) != {
        "expected_mcus",
        "preserved_mcus",
        "discarded_mcus",
        "verified_post_restart_mcus",
    }:
        return None
    expected = values["expected_mcus"]
    preserved = values["preserved_mcus"]
    discarded = values["discarded_mcus"]
    post_restart = values["verified_post_restart_mcus"]
    if (
        expected <= 0
        or preserved <= 0
        or discarded != expected - preserved
        or not 0 <= post_restart <= preserved
        or decoded_metrics["expected_mcus"] != preserved
        or decoded_metrics["decoded_mcus"] != preserved
        or decoded_metrics["preserved_mcus"] != preserved
        or decoded_metrics["synthetic_mcus"] != 0
    ):
        return None
    return {
        "expected_mcus": expected,
        "decoded_mcus": preserved,
        "preserved_mcus": preserved,
        "verified_post_restart_mcus": post_restart,
        "discarded_mcus": discarded,
        "entropy_preservation": preserved / expected,
        "synthetic_mcus": 0,
    }


def _headerless_preview_metrics(plan: PatchPlan | None) -> dict[str, float] | None:
    """Expose source-row and preview canvases as distinct ranking signals."""
    if plan is not None and plan.name == "jpeg.prior_header_geometry_prefix_recovery":
        return {"coordinate_preserving_prior_geometry": 1.0}
    if plan is None or plan.name != "jpeg.headerless_resized_preview":
        return None
    order = 0
    for assumption in plan.assumptions:
        if not assumption.startswith("preview_order="):
            continue
        try:
            order = max(0, int(assumption.partition("=")[2]))
        except ValueError:
            order = 0
        break
    return {
        "headerless_full_canvas": 1.0,
        "headerless_preview_order": 1.0 / (1.0 + order),
    }


def _source_relative_entropy_metrics(
    plan: PatchPlan | None,
    final_bytes: bytes,
    damaged_source: bytes | None,
) -> dict[str, float | int] | None:
    if plan is None or damaged_source is None:
        return None
    values: dict[str, int] = {}
    output_digest: str | None = None
    source_digest: str | None = None
    for assumption in plan.assumptions:
        key, separator, raw_value = assumption.partition("=")
        if not separator:
            continue
        if key in {
            "source_entropy_bytes",
            "preserved_entropy_bytes",
            "full_stream_verified",
            "roundtrip_exact",
            "optimal_table_fixed_point",
        }:
            try:
                values[key] = int(raw_value)
            except ValueError:
                return None
        elif key == "output_sha256":
            if output_digest is not None:
                return None
            output_digest = raw_value
        elif key == "source_sha256":
            if source_digest is not None:
                return None
            source_digest = raw_value
    source_bytes = values.get("source_entropy_bytes")
    preserved_bytes = values.get("preserved_entropy_bytes")
    if (
        source_bytes is None
        or preserved_bytes is None
        or source_bytes <= 0
        or not 0 <= preserved_bytes <= source_bytes
        or output_digest != sha256(final_bytes).hexdigest()
        or source_digest is not None
        and source_digest != sha256(damaged_source).hexdigest()
    ):
        return None
    try:
        if apply_patch_plan(damaged_source, plan) != final_bytes:
            return None
    except ValueError:
        return None
    full_stream = values.get("full_stream_verified", 0)
    if full_stream:
        if (
            full_stream != 1
            or preserved_bytes != source_bytes
            or values.get("roundtrip_exact") != 1
            or values.get("optimal_table_fixed_point") != 1
        ):
            return None
    coverage = preserved_bytes / source_bytes
    return {
        "source_entropy_bytes": source_bytes,
        "preserved_entropy_bytes": preserved_bytes,
        "entropy_preservation": coverage,
        "coefficient_coverage": coverage,
        "full_stream_verified": full_stream,
    }


def _validated_content_yield(loadable: bool, metrics: dict[str, float | int | str | bool]) -> float:
    if not loadable:
        return 0.0
    if metrics.get("unverified_source_relative_metrics") is True:
        return 0.0
    if "source_entropy_bytes" in metrics:
        return min(
            float(metrics.get("entropy_preservation", 0.0)),
            float(metrics.get("coefficient_coverage", 0.0)),
        )
    return 1.0


def _progressive_prefix_metrics(
    plan: PatchPlan | None,
    final_bytes: bytes,
) -> dict[str, float | int] | None:
    """Expose prefix-verification evidence only for the exact generated bytes."""
    if plan is None or plan.name != "jpeg.progressive_verified_prefix":
        return None
    values: dict[str, int] = {}
    digest: str | None = None
    for assumption in plan.assumptions:
        key, separator, raw_value = assumption.partition("=")
        if not separator:
            continue
        if key == "verified_progressive_first_pass_scans":
            try:
                values[key] = int(raw_value)
            except ValueError:
                return None
        elif key == "output_sha256":
            digest = raw_value
    if (
        digest != sha256(final_bytes).hexdigest()
        or values.get("verified_progressive_first_pass_scans", 0) <= 0
    ):
        return None
    return {
        "verified_progressive_prefix": 1,
        "verified_progressive_first_pass_scans": values["verified_progressive_first_pass_scans"],
        "verified_progressive_scan_count": values["verified_progressive_first_pass_scans"],
    }


def _coefficient_metrics(source: bytes) -> dict[str, float | int] | None:
    """Audit decoded JPEG coefficients; Pillow remains only the final loader."""
    from recover_tool.formats.jpeg.coefficients import (
        parse_huffman_tables,
        recover_entropy_intervals,
    )

    structure = parse_jpeg(source)
    frames = tuple(frame for frame in structure.frames if frame.valid)
    scans = tuple(scan for scan in structure.scans if scan.valid)
    if not frames or not scans:
        return None
    frame_index = 0
    active_frame = None
    prior_grid = None
    expected = decoded = preserved = post_restart = 0
    for scan in scans:
        while frame_index < len(frames) and frames[frame_index].offset < scan.offset:
            active_frame = frames[frame_index]
            frame_index += 1
        if active_frame is None:
            return None
        tables = {}
        try:
            for segment in structure.huffman_segments:
                if segment.offset >= scan.offset:
                    break
                for table in parse_huffman_tables(segment.payload):
                    tables[(table.table_class, table.table_id)] = table
            grid = recover_entropy_intervals(
                source[scan.entropy_start : scan.entropy_end],
                active_frame,
                scan,
                tables,
                structure.restart_interval,
                prior_grid=prior_grid,
            )
        except (KeyError, ValueError):
            return None
        outcome = grid.scan_outcomes[-1]
        expected += outcome.expected_mcus
        decoded += outcome.decoded_mcus
        preserved += outcome.preserved_mcus
        post_restart += sum(
            interval.decoded_mcus
            for interval in outcome.intervals
            if interval.interval_index > 0 and interval.disposition == "preserved"
        )
        prior_grid = grid
    metrics = {
        "expected_mcus": expected,
        "decoded_mcus": decoded,
        "preserved_mcus": preserved,
        "verified_post_restart_mcus": post_restart,
        "discarded_mcus": expected - preserved,
        "entropy_preservation": preserved / expected if expected else 0.0,
        "synthetic_mcus": 0,
    }
    metrics["coefficient_coverage"] = preserved / expected if expected else 0.0
    return metrics


def validate_jpeg(
    path: Path,
    *,
    recovery_plan: PatchPlan | None = None,
    damaged_source: bytes | None = None,
) -> ValidationResult:
    """Strictly validate a JPEG with Pillow without accepting truncated images."""
    metrics: dict[str, float | int | str | bool] = {
        "width": 0,
        "height": 0,
        "decoded_pixels": 0,
        "non_uniform_pixels": 0,
        "scan_count": 0,
        "warning_count": 0,
    }
    with warnings.catch_warnings(record=True) as captured:
        warnings.simplefilter("always")
        try:
            source = path.read_bytes()
            metrics["scan_count"] = len(parse_jpeg(source).scans)
            coefficient_metrics = None
            if _should_audit_coefficients(source, recovery_plan):
                coefficient_metrics = _coefficient_metrics(source)
                if coefficient_metrics is not None:
                    metrics.update(coefficient_metrics)
            else:
                metrics["coefficient_audit_skipped"] = True
            with Image.open(path) as image:
                image.verify()
            with Image.open(path) as image:
                image.load()
                rgb = image.convert("RGB")
                width, height = rgb.size
                decoded_pixels = width * height
                non_uniform_pixels, non_uniform_pixels_exact = _non_uniformity(rgb)
        except Exception as failure:
            warning_messages = _warning_messages(captured, failure)
            metrics["warning_count"] = len(warning_messages)
            return ValidationResult(False, 0.0, 0.0, warning_messages, metrics)

    warning_messages = _warning_messages(captured)
    metrics.update(
        width=width,
        height=height,
        decoded_pixels=decoded_pixels,
        non_uniform_pixels=non_uniform_pixels,
        non_uniform_pixels_exact=non_uniform_pixels_exact,
        warning_count=len(warning_messages),
    )
    plan_metrics = _plan_recovery_metrics(recovery_plan, coefficient_metrics, source)
    if plan_metrics is not None:
        metrics.update(plan_metrics)
    prefix_metrics = _progressive_prefix_metrics(recovery_plan, source)
    if prefix_metrics is not None:
        metrics.update(prefix_metrics)
    preview_metrics = _headerless_preview_metrics(recovery_plan)
    if preview_metrics is not None:
        metrics.update(preview_metrics)
    source_relative_metrics = _source_relative_entropy_metrics(
        recovery_plan, source, damaged_source
    )
    if source_relative_metrics is not None:
        metrics.update(source_relative_metrics)
    elif recovery_plan is not None and any(
        assumption.startswith(("source_entropy_bytes=", "preserved_entropy_bytes="))
        for assumption in recovery_plan.assumptions
    ):
        metrics["unverified_source_relative_metrics"] = True
    loadable = width > 0 and height > 0
    content_yield = _validated_content_yield(loadable, metrics)
    return ValidationResult(loadable, 1.0 if loadable else 0.0, content_yield, warning_messages, metrics)


def validate_jpeg_bytes(
    source: bytes,
    *,
    recovery_plan: PatchPlan | None = None,
    damaged_source: bytes | None = None,
) -> ValidationResult:
    """Strictly validate in-memory JPEG bytes without publishing a temporary file."""
    metrics: dict[str, float | int | str | bool] = {
        "width": 0,
        "height": 0,
        "decoded_pixels": 0,
        "non_uniform_pixels": 0,
        "scan_count": 0,
        "warning_count": 0,
    }
    with warnings.catch_warnings(record=True) as captured:
        warnings.simplefilter("always")
        try:
            metrics["scan_count"] = len(parse_jpeg(source).scans)
            coefficient_metrics = None
            if _should_audit_coefficients(source, recovery_plan):
                coefficient_metrics = _coefficient_metrics(source)
                if coefficient_metrics is not None:
                    metrics.update(coefficient_metrics)
            else:
                metrics["coefficient_audit_skipped"] = True
            with Image.open(BytesIO(source)) as image:
                image.verify()
            with Image.open(BytesIO(source)) as image:
                image.load()
                rgb = image.convert("RGB")
                width, height = rgb.size
                decoded_pixels = width * height
                non_uniform_pixels, non_uniform_pixels_exact = _non_uniformity(rgb)
        except Exception as failure:
            warning_messages = _warning_messages(captured, failure)
            metrics["warning_count"] = len(warning_messages)
            return ValidationResult(False, 0.0, 0.0, warning_messages, metrics)

    warning_messages = _warning_messages(captured)
    metrics.update(
        width=width,
        height=height,
        decoded_pixels=decoded_pixels,
        non_uniform_pixels=non_uniform_pixels,
        non_uniform_pixels_exact=non_uniform_pixels_exact,
        warning_count=len(warning_messages),
    )
    plan_metrics = _plan_recovery_metrics(recovery_plan, coefficient_metrics, source)
    if plan_metrics is not None:
        metrics.update(plan_metrics)
    prefix_metrics = _progressive_prefix_metrics(recovery_plan, source)
    if prefix_metrics is not None:
        metrics.update(prefix_metrics)
    preview_metrics = _headerless_preview_metrics(recovery_plan)
    if preview_metrics is not None:
        metrics.update(preview_metrics)
    source_relative_metrics = _source_relative_entropy_metrics(
        recovery_plan, source, damaged_source
    )
    if source_relative_metrics is not None:
        metrics.update(source_relative_metrics)
    elif recovery_plan is not None and any(
        assumption.startswith(("source_entropy_bytes=", "preserved_entropy_bytes="))
        for assumption in recovery_plan.assumptions
    ):
        metrics["unverified_source_relative_metrics"] = True
    loadable = width > 0 and height > 0
    return ValidationResult(
        loadable,
        1.0 if loadable else 0.0,
        _validated_content_yield(loadable, metrics),
        warning_messages,
        metrics,
    )
