from __future__ import annotations

from recover_tool.core.model import Evidence, FileType, FormatEvidence
from recover_tool.formats.jpeg.model import JpegSegment, JpegStructure
from recover_tool.formats.jpeg.parse import parse_jpeg


def _valid_dqt(segment: JpegSegment) -> bool:
    offset = 0
    payload = segment.payload
    tables = 0
    while offset < len(payload):
        selector = payload[offset]
        precision = selector >> 4
        table_id = selector & 0x0F
        if precision not in (0, 1) or table_id > 3:
            return False
        table_length = 64 * (precision + 1)
        offset += 1 + table_length
        tables += 1
    return tables > 0 and offset == len(payload)


def _valid_dht(segment: JpegSegment) -> bool:
    offset = 0
    payload = segment.payload
    tables = 0
    while offset < len(payload):
        if offset + 17 > len(payload):
            return False
        selector = payload[offset]
        if selector >> 4 > 1 or selector & 0x0F > 3:
            return False
        symbol_count = sum(payload[offset + 1 : offset + 17])
        if symbol_count == 0 or offset + 17 + symbol_count > len(payload):
            return False
        offset += 17 + symbol_count
        tables += 1
    return tables > 0 and offset == len(payload)


def _has_app_identifier(segment: JpegSegment) -> bool:
    return segment.marker in range(0xE0, 0xF0) and segment.payload.startswith(
        (b"JFIF\x00", b"Exif\x00\x00", b"ICC_PROFILE\x00")
    )


def detect_jpeg(data: bytes) -> FormatEvidence:
    """Score JPEG signatures solely from internally coherent byte structure."""
    structure = parse_jpeg(data)
    evidence: list[Evidence] = []
    conflicts: list[Evidence] = []
    segments = structure.segments

    def award(code: str, weight: float, offset: int | None, detail: str) -> None:
        evidence.append(Evidence(code, weight, offset, detail))

    def conflict(code: str, weight: float, offset: int | None, detail: str) -> None:
        conflicts.append(Evidence(code, weight, offset, detail))

    app_segment = next((segment for segment in segments if _has_app_identifier(segment)), None)
    if app_segment is not None:
        award("jpeg.app_identifier", 0.10, app_segment.offset, "recognized APP identifier")

    dqt_segment = next((segment for segment in segments if segment.marker == 0xDB and _valid_dqt(segment)), None)
    if dqt_segment is not None:
        award("jpeg.dqt", 0.20, dqt_segment.offset, "valid quantization table payload")

    valid_frame = next((frame for frame in structure.frames if frame.valid), None)
    if valid_frame is not None:
        award("jpeg.sof", 0.20, valid_frame.offset, "valid frame dimensions and components")
    invalid_frame = next((frame for frame in structure.frames if not frame.valid), None)
    if invalid_frame is not None:
        conflict("jpeg.invalid_sof", -0.25, invalid_frame.offset, "invalid frame dimensions or components")

    dht_segment = next((segment for segment in segments if segment.marker == 0xC4 and _valid_dht(segment)), None)
    if dht_segment is not None:
        award("jpeg.dht", 0.15, dht_segment.offset, "valid Huffman table payload")

    valid_scan = next((scan for scan in structure.scans if scan.valid), None)
    if valid_scan is not None:
        award("jpeg.sos", 0.20, valid_scan.offset, "valid scan component selectors")
    incoherent_scan = next(
        (
            scan
            for scan in structure.scans
            if scan.valid
            and scan.frame_marker is not None
            and set(scan.component_ids) - set(scan.frame_component_ids)
        ),
        None,
    )
    if incoherent_scan is not None:
        conflict(
            "jpeg.sos_missing_component",
            -0.20,
            incoherent_scan.offset,
            "scan references components absent from its frame",
        )

    entropy_pair = next(
        (
            (scan, event)
            for scan in structure.scans
            if scan.valid
            for event in structure.entropy_events
            if event.kind in {"stuffed", "restart", "end"}
            and scan.entropy_start <= event.offset <= scan.entropy_end
        ),
        None,
    )
    if entropy_pair is not None:
        _, entropy_event = entropy_pair
        award("jpeg.entropy", 0.20, entropy_event.offset, "coherent entropy escaping, restart, or end marker")

    eoi_segment = next((segment for segment in segments if segment.marker == 0xD9), None)
    if eoi_segment is not None:
        award("jpeg.eoi", 0.05, eoi_segment.offset, "end of image marker")

    marker_anchors = sum(
        item is not None
        for item in (app_segment, dqt_segment, dht_segment, valid_frame, valid_scan, eoi_segment)
    )
    if marker_anchors >= 3 and (dqt_segment is not None or dht_segment is not None):
        award(
            "jpeg.correlated_marker_topology",
            0.35,
            next(
                segment.offset
                for segment in segments
                if segment is dqt_segment or segment is dht_segment
            ),
            "multiple format-specific markers form a coherent JPEG topology",
        )

    invalid_length_issue = next(
        (issue for issue in structure.issues if issue.category == "invalid_segment_length"), None
    )
    if invalid_length_issue is not None:
        conflict(
            "jpeg.impossible_segment_length",
            -0.15,
            invalid_length_issue.offset,
            "segment length exceeds source bounds",
        )
    if app_segment is not None and all(item.code == "jpeg.app_identifier" for item in evidence):
        conflict("jpeg.identifier_only", -0.30, app_segment.offset, "no structural evidence beyond identifier")

    score = max(0.0, min(1.0, sum(item.weight for item in evidence) + sum(item.weight for item in conflicts)))
    covered = sum(segment.end_offset - segment.offset for segment in segments)
    coverage = min(1.0, covered / len(data)) if data else 0.0
    return FormatEvidence(FileType.JPEG, score, tuple(evidence), tuple(conflicts), coverage)
