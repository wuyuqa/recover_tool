from __future__ import annotations

from hashlib import sha256
from io import BytesIO
from pathlib import Path
import warnings

from PIL import Image

from recover_tool.core.model import PatchPlan, ValidationResult
from recover_tool.formats.jpeg.parse import parse_jpeg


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
    return metrics


def validate_jpeg(path: Path, *, recovery_plan: PatchPlan | None = None) -> ValidationResult:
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
            coefficient_metrics = _coefficient_metrics(source)
            if coefficient_metrics is not None:
                metrics.update(coefficient_metrics)
            with Image.open(path) as image:
                image.verify()
            with Image.open(path) as image:
                image.load()
                rgb = image.convert("RGB")
                width, height = rgb.size
                decoded_pixels = width * height
                pixel_data = (
                    rgb.get_flattened_data()
                    if hasattr(rgb, "get_flattened_data")
                    else rgb.getdata()
                )
                pixels = iter(pixel_data)
                first_pixel = next(pixels, None)
                non_uniform_pixels = (
                    sum(pixel != first_pixel for pixel in pixels)
                    if first_pixel is not None
                    else 0
                )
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
        warning_count=len(warning_messages),
    )
    plan_metrics = _plan_recovery_metrics(recovery_plan, coefficient_metrics, source)
    if plan_metrics is not None:
        metrics.update(plan_metrics)
    loadable = width > 0 and height > 0
    content_yield = 1.0 if loadable else 0.0
    return ValidationResult(loadable, 1.0 if loadable else 0.0, content_yield, warning_messages, metrics)


def validate_jpeg_bytes(
    source: bytes,
    *,
    recovery_plan: PatchPlan | None = None,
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
            coefficient_metrics = _coefficient_metrics(source)
            if coefficient_metrics is not None:
                metrics.update(coefficient_metrics)
            with Image.open(BytesIO(source)) as image:
                image.verify()
            with Image.open(BytesIO(source)) as image:
                image.load()
                rgb = image.convert("RGB")
                width, height = rgb.size
                decoded_pixels = width * height
                pixel_data = (
                    rgb.get_flattened_data()
                    if hasattr(rgb, "get_flattened_data")
                    else rgb.getdata()
                )
                pixels = iter(pixel_data)
                first_pixel = next(pixels, None)
                non_uniform_pixels = (
                    sum(pixel != first_pixel for pixel in pixels)
                    if first_pixel is not None
                    else 0
                )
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
        warning_count=len(warning_messages),
    )
    plan_metrics = _plan_recovery_metrics(recovery_plan, coefficient_metrics, source)
    if plan_metrics is not None:
        metrics.update(plan_metrics)
    loadable = width > 0 and height > 0
    return ValidationResult(loadable, 1.0 if loadable else 0.0, 1.0 if loadable else 0.0, warning_messages, metrics)
