from __future__ import annotations

from collections.abc import Iterator

from recover_tool.formats.jpeg.model import EntropyEvent


def iter_entropy_events(data: bytes, start: int) -> Iterator[EntropyEvent]:
    """Yield JPEG byte-stuffing and marker events from entropy-coded data."""
    offset = max(0, start)
    while offset + 1 < len(data):
        if data[offset] != 0xFF:
            offset += 1
            continue

        next_byte = data[offset + 1]
        if next_byte == 0x00:
            yield EntropyEvent("stuffed", offset, 0x00)
        elif 0xD0 <= next_byte <= 0xD7:
            yield EntropyEvent("restart", offset, next_byte)
        elif next_byte == 0xD9:
            yield EntropyEvent("end", offset, next_byte)
            return
        elif next_byte == 0xFF:
            yield EntropyEvent("fill", offset, next_byte)
            offset += 1
            continue
        else:
            yield EntropyEvent("marker", offset, next_byte)
            return
        offset += 2
