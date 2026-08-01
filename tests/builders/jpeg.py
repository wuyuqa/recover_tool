from __future__ import annotations

from io import BytesIO

from PIL import Image


def baseline_jpeg(
    size: tuple[int, int] = (16, 16),
    color: tuple[int, int, int] = (10, 20, 30),
    *,
    progressive: bool = False,
) -> bytes:
    image = Image.new("RGB", size, color)
    output = BytesIO()
    image.save(output, format="JPEG", quality=85, progressive=progressive)
    return output.getvalue()
