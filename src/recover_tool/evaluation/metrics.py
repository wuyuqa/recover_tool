from __future__ import annotations

from pathlib import Path

from PIL import Image


def normalized_lcs(reference: str, recovered: str) -> float:
    """Return the LCS score normalized by the reference text length."""
    if len(reference) < len(recovered):
        columns, rows = reference, recovered
    else:
        columns, rows = recovered, reference

    previous = [0] * (len(columns) + 1)
    for row_value in rows:
        current = [0]
        for index, column_value in enumerate(columns, start=1):
            if row_value == column_value:
                current.append(previous[index - 1] + 1)
            else:
                current.append(max(previous[index], current[-1]))
        previous = current
    return previous[-1] / max(1, len(reference))


def pixel_match(reference_path: Path, recovered_path: Path) -> float:
    """Return the exact per-channel RGB equality rate without resizing images."""
    with Image.open(reference_path) as reference, Image.open(recovered_path) as recovered:
        reference_rgb = reference.convert("RGB")
        recovered_rgb = recovered.convert("RGB")
        if reference_rgb.size != recovered_rgb.size:
            return 0.0

        matching_channels = sum(
            left == right
            for left, right in zip(reference_rgb.tobytes(), recovered_rgb.tobytes())
        )
        width, height = reference_rgb.size
        return matching_channels / (width * height * 3)
