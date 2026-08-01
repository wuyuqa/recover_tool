from __future__ import annotations

from io import BytesIO
from pathlib import Path
import warnings

from PIL import Image

from recover_tool.core.model import ValidationResult
from recover_tool.formats.jpeg.parse import parse_jpeg


def _warning_messages(
    captured: list[warnings.WarningMessage],
    failure: Exception | None = None,
) -> tuple[str, ...]:
    messages = [f"{item.category.__name__}: {item.message}" for item in captured]
    if failure is not None:
        messages.append(f"validation_error:{type(failure).__name__}")
    return tuple(sorted(messages))


def validate_jpeg(path: Path) -> ValidationResult:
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
    loadable = width > 0 and height > 0
    content_yield = 1.0 if loadable else 0.0
    return ValidationResult(loadable, 1.0 if loadable else 0.0, content_yield, warning_messages, metrics)


def validate_jpeg_bytes(source: bytes) -> ValidationResult:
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
    loadable = width > 0 and height > 0
    return ValidationResult(loadable, 1.0 if loadable else 0.0, 1.0 if loadable else 0.0, warning_messages, metrics)
