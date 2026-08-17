from __future__ import annotations

from dataclasses import dataclass

from recover_tool.formats.jpeg.model import JpegSegment, JpegStructure


@dataclass(frozen=True, slots=True)
class JpegEvidenceProfile:
    app_identifier: bool
    dqt_count: int
    dht_count: int
    frame_count: int
    scan_count: int
    eoi: bool
    entropy_start: int | None
    entropy_end: int | None
    stuffed_bytes: int
    host_container: str | None

    @property
    def source_entropy_bytes(self) -> int:
        if self.entropy_start is None or self.entropy_end is None:
            return 0
        return max(0, self.entropy_end - self.entropy_start)


def _dqt_tables(segment: JpegSegment) -> int:
    offset = 0
    tables = 0
    while offset < len(segment.payload):
        selector = segment.payload[offset]
        precision = selector >> 4
        if precision not in (0, 1) or selector & 0x0F > 3:
            return 0
        offset += 1 + 64 * (precision + 1)
        tables += 1
    return tables if offset == len(segment.payload) else 0


def _dht_tables(segment: JpegSegment) -> int:
    offset = 0
    tables = 0
    while offset < len(segment.payload):
        if offset + 17 > len(segment.payload):
            return 0
        selector = segment.payload[offset]
        symbols = sum(segment.payload[offset + 1 : offset + 17])
        if selector >> 4 > 1 or selector & 0x0F > 3 or symbols <= 0:
            return 0
        offset += 17 + symbols
        tables += 1
    return tables if offset == len(segment.payload) else 0


def _app_identifier(segment: JpegSegment) -> bool:
    return segment.marker in range(0xE0, 0xF0) and segment.payload.startswith(
        (b"JFIF\x00", b"Exif\x00\x00", b"ICC_PROFILE\x00")
    )


def _ooxml_entry_names(data: bytes) -> tuple[bytes, ...]:
    names: list[bytes] = []
    offset = 0
    while len(names) < 64:
        marker = data.find(b"PK\x03\x04", offset)
        if marker < 0 or marker + 30 > len(data):
            break
        name_length = int.from_bytes(data[marker + 26 : marker + 28], "little")
        extra_length = int.from_bytes(data[marker + 28 : marker + 30], "little")
        name_start = marker + 30
        name_end = name_start + name_length
        if 0 < name_length <= 512 and name_end + extra_length <= len(data):
            names.append(data[name_start:name_end])
        offset = marker + 4
    return tuple(names)


def _host_container(data: bytes) -> str | None:
    names = _ooxml_entry_names(data)
    if any(name.startswith(b"xl/worksheets/") for name in names) and any(
        name.startswith(b"xl/media/") for name in names
    ):
        return "ooxml_spreadsheet"
    return None


def profile_jpeg_evidence(data: bytes, structure: JpegStructure) -> JpegEvidenceProfile:
    """Measure only correlated marker and entropy evidence from source bytes."""
    app_identifier = any(_app_identifier(segment) for segment in structure.segments)
    dqt_count = sum(
        _dqt_tables(segment) for segment in structure.segments if segment.marker == 0xDB
    )
    dht_count = sum(
        _dht_tables(segment) for segment in structure.segments if segment.marker == 0xC4
    )
    frames = tuple(frame for frame in structure.frames if frame.valid)
    scans = tuple(scan for scan in structure.scans if scan.valid)
    eoi_offset = data.rfind(b"\xff\xd9")
    eoi = eoi_offset >= 0
    entropy_start: int | None = None
    entropy_end: int | None = None
    if scans:
        entropy_start = min(scan.entropy_start for scan in scans)
        entropy_end = max(scan.entropy_end for scan in scans)
    elif (
        data.startswith(b"\xff\xd8")
        and app_identifier
        and dqt_count >= 2
        and dht_count >= 1
        and eoi
        and not frames
    ):
        header_segments = tuple(
            segment
            for segment in structure.segments
            if segment.marker in {*range(0xE0, 0xF0), 0xDB, 0xC4}
            and segment.end_offset <= eoi_offset
        )
        if header_segments:
            proposed_start = max(segment.end_offset for segment in header_segments)
            proposed = data[proposed_start:eoi_offset]
            if len(proposed) >= 64 * 1024 and proposed.count(b"\xff\x00") >= 128:
                entropy_start = proposed_start
                entropy_end = eoi_offset
    stuffed_bytes = (
        data[entropy_start:entropy_end].count(b"\xff\x00")
        if entropy_start is not None and entropy_end is not None
        else 0
    )
    return JpegEvidenceProfile(
        app_identifier,
        dqt_count,
        dht_count,
        len(frames),
        len(scans),
        eoi,
        entropy_start,
        entropy_end,
        stuffed_bytes,
        _host_container(data),
    )
