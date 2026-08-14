"""Extract independently verified JPEG payloads directly visible in source bytes."""

from __future__ import annotations

from recover_tool.core.model import RecoveredArtifact, RecoveredArtifacts
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.validate import validate_jpeg_bytes


_REQUIRED_MARKERS = {0xD8, 0xD9, 0xDB, 0xC4, 0xDA}


def _complete_jpeg_island(data: bytes, start: int, end: int) -> RecoveredArtifact | None:
    island = data[start:end]
    structure = parse_jpeg(island)
    markers = {segment.marker for segment in structure.segments}
    if (
        sum(segment.marker == 0xD8 for segment in structure.segments) != 1
        or sum(segment.marker == 0xD9 for segment in structure.segments) != 1
        or not _REQUIRED_MARKERS <= markers
        or structure.issues
        or not any(frame.valid for frame in structure.frames)
        or not any(scan.valid and scan.entropy_end > scan.entropy_start for scan in structure.scans)
        or not validate_jpeg_bytes(island).loadable
    ):
        return None
    return RecoveredArtifact("image", island, "image/jpeg", ((start, end),))


def extract_jpeg_artifacts(data: bytes) -> RecoveredArtifacts:
    """Return every complete decoded JPEG island in raw source order.

    This is intentionally independent of primary-file repair.  In particular,
    a source containing several complete images has no evidence that any one
    image is the source's main file, but each exact image is valid recoverable
    content.
    """
    eoi_offsets = tuple(
        offset + 2 for offset in range(len(data) - 1) if data[offset : offset + 2] == b"\xff\xd9"
    )
    seen: set[tuple[int, int]] = set()
    images: list[RecoveredArtifact] = []
    for start in range(len(data) - 1):
        if data[start : start + 2] != b"\xff\xd8":
            continue
        end = next((candidate for candidate in eoi_offsets if candidate > start), None)
        if end is None or (start, end) in seen:
            continue
        seen.add((start, end))
        artifact = _complete_jpeg_island(data, start, end)
        if artifact is not None:
            images.append(artifact)
    return RecoveredArtifacts("", tuple(images))
