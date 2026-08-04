from __future__ import annotations

from recover_tool.core.model import DamageIssue, DamagePrecision, Evidence, FileType
from recover_tool.formats.jpeg.entropy import iter_entropy_events
from recover_tool.formats.jpeg.model import (
    JpegEntropyRegion,
    JpegFrame,
    JpegFrameComponent,
    JpegScan,
    JpegScanComponent,
    JpegSegment,
    JpegStructure,
)

_STANDALONE_MARKERS = {0xD8, 0xD9, 0x01, *range(0xD0, 0xD8)}
_SOF_MARKERS = {
    0xC0,
    0xC1,
    0xC2,
    0xC3,
    0xC5,
    0xC6,
    0xC7,
    0xC9,
    0xCA,
    0xCB,
    0xCD,
    0xCE,
    0xCF,
}
_LENGTH_MARKERS = {*range(0xE0, 0xF0), 0xDB, 0xC4, 0xCC, 0xDC, 0xDD, 0xDE, 0xDF, 0xDA, 0xFE, *_SOF_MARKERS}
_LEGAL_MARKERS = _STANDALONE_MARKERS | _LENGTH_MARKERS
_MAX_ISSUES = 32
_MAX_ENTROPY_DIAGNOSTIC_SCAN_BYTES = 16 << 10
_MIN_ENTROPY_REGION_BYTES = 16


def _marker_at(data: bytes, offset: int) -> tuple[int, int] | None:
    if offset >= len(data) or data[offset] != 0xFF:
        return None
    marker_offset = offset
    while offset < len(data) and data[offset] == 0xFF:
        offset += 1
    if offset >= len(data) or data[offset] == 0x00:
        return None
    marker = data[offset]
    if marker not in _LEGAL_MARKERS:
        return None
    return marker_offset, marker


def _next_marker(data: bytes, start: int) -> int | None:
    offset = max(0, start)
    while offset < len(data):
        offset = data.find(b"\xff", offset)
        if offset < 0:
            return None
        code_offset = offset + 1
        while code_offset < len(data) and data[code_offset] == 0xFF:
            code_offset += 1
        if code_offset < len(data) and data[code_offset] in _LEGAL_MARKERS:
            return offset
        offset = code_offset + 1
    return None


def _issue(offset: int, end_offset: int, category: str) -> DamageIssue:
    return DamageIssue(
        file_type=FileType.JPEG,
        offset=offset,
        end_offset=end_offset,
        precision=DamagePrecision.BOUNDED,
        category=category,
        severity=2,
        evidence=(Evidence("jpeg.invalid_segment_length", -0.15, offset, "segment length is out of bounds"),),
        strategies=("resynchronize_at_next_marker",),
    )


def _unterminated_entropy_issue(offset: int, end_offset: int) -> DamageIssue:
    return DamageIssue(
        file_type=FileType.JPEG,
        offset=offset,
        end_offset=end_offset,
        precision=DamagePrecision.BOUNDED,
        category="unterminated_entropy",
        severity=2,
        evidence=(Evidence("jpeg.unterminated_entropy", 0.0, offset, "entropy-coded data reaches EOF"),),
        strategies=("append_eoi",),
    )


def _append_issue(issues: list[DamageIssue], issue: DamageIssue) -> None:
    # A fixed cap prevents hostile marker streams from exhausting diagnostic memory.
    if len(issues) < _MAX_ISSUES:
        issues.append(issue)


def _close_scan(scan: JpegScan, entropy_end: int) -> JpegScan:
    return JpegScan(
        scan.offset,
        scan.end_offset,
        scan.entropy_start,
        entropy_end,
        scan.components,
        scan.spectral_start,
        scan.spectral_end,
        scan.successive_high,
        scan.successive_low,
        scan.frame_marker,
        scan.frame_component_ids,
        scan.valid,
    )


def _parse_frame(segment: JpegSegment) -> JpegFrame:
    payload = segment.payload
    if len(payload) < 6:
        return JpegFrame(segment.marker, segment.offset, 0, 0, 0, (), False)
    precision = payload[0]
    height = int.from_bytes(payload[1:3], "big")
    width = int.from_bytes(payload[3:5], "big")
    count = payload[5]
    expected_length = 6 + 3 * count
    components = tuple(
        JpegFrameComponent(
            component_id=payload[index],
            horizontal_sampling=payload[index + 1] >> 4,
            vertical_sampling=payload[index + 1] & 0x0F,
            quantization_table_id=payload[index + 2],
        )
        for index in range(6, expected_length, 3)
        if index + 2 < len(payload)
    )
    valid = (
        (
            (segment.marker == 0xC0 and precision == 8)
            or (segment.marker in {0xC1, 0xC2} and precision in (8, 12))
            or (segment.marker not in {0xC0, 0xC1, 0xC2} and 2 <= precision <= 16)
        )
        and width > 0
        and height > 0
        and 1 <= count <= 4
        and len(payload) == expected_length
        and len(components) == count
        and len({component.component_id for component in components}) == count
        and all(
            1 <= component.horizontal_sampling <= 4
            and 1 <= component.vertical_sampling <= 4
            and component.quantization_table_id <= 3
            for component in components
        )
    )
    return JpegFrame(segment.marker, segment.offset, precision, width, height, components, valid)


def _parse_scan(segment: JpegSegment, frame: JpegFrame | None) -> JpegScan:
    frame_marker = frame.marker if frame is not None else None
    frame_components = frame.component_ids if frame is not None else ()
    payload = segment.payload
    if not payload:
        return JpegScan(
            segment.offset,
            segment.end_offset,
            segment.end_offset,
            segment.end_offset,
            (),
            0,
            0,
            0,
            0,
            frame_marker,
            frame_components,
            False,
        )
    count = payload[0]
    expected_length = 1 + 2 * count + 3
    components = tuple(
        JpegScanComponent(payload[index], payload[index + 1] >> 4, payload[index + 1] & 0x0F)
        for index in range(1, 1 + 2 * count, 2)
        if index + 1 < len(payload)
    )
    syntax_valid = (
        1 <= count <= 4
        and len(payload) == expected_length
        and len(components) == count
        and len({component.component_id for component in components}) == count
        and all(component.dc_table_id <= 3 and component.ac_table_id <= 3 for component in components)
        and payload[-3] <= payload[-2] <= 63
    )
    spectral_start = payload[-3] if len(payload) >= 3 else 0
    spectral_end = payload[-2] if len(payload) >= 2 else 0
    successive_high = payload[-1] >> 4 if payload else 0
    successive_low = payload[-1] & 0x0F if payload else 0
    sequential = spectral_start == 0 and spectral_end == 63 and successive_high == successive_low == 0
    progressive = (
        successive_high <= 13
        and successive_low <= 13
        and (successive_high == 0 or successive_high == successive_low + 1)
        and (
            (spectral_start == 0 and spectral_end == 0)
            or (1 <= spectral_start <= spectral_end <= 63 and count == 1)
        )
    )
    process_valid = (
        (frame_marker is None and (sequential or progressive))
        or (frame_marker in {0xC0, 0xC1} and sequential)
        or (frame_marker == 0xC2 and progressive)
    )
    return JpegScan(
        segment.offset,
        segment.end_offset,
        segment.end_offset,
        segment.end_offset,
        components,
        spectral_start,
        spectral_end,
        successive_high,
        successive_low,
        frame_marker,
        frame_components,
        syntax_valid and process_valid,
    )


def parse_jpeg(data: bytes) -> JpegStructure:
    """Parse recoverable JPEG structure without requiring an SOI marker."""
    segments: list[JpegSegment] = []
    frames: list[JpegFrame] = []
    scans: list[JpegScan] = []
    entropy_events = []
    issues: list[DamageIssue] = []
    active_frame: JpegFrame | None = None
    quantization_segments: list[JpegSegment] = []
    huffman_segments: list[JpegSegment] = []
    restart_interval: int | None = None
    offset = 0
    state = "HEADER"

    while offset < len(data):
        if state == "ENTROPY":
            terminal_event = None
            for event in iter_entropy_events(data, offset):
                entropy_events.append(event)
                if event.kind in {"end", "marker"}:
                    terminal_event = event
                    break
            if terminal_event is None:
                scans[-1] = _close_scan(scans[-1], len(data))
                _append_issue(issues, _unterminated_entropy_issue(scans[-1].entropy_start, len(data)))
                break
            if terminal_event.kind == "end":
                segments.append(JpegSegment(0xD9, terminal_event.offset, terminal_event.offset + 2, None, b""))
                scans[-1] = _close_scan(scans[-1], terminal_event.offset)
                break
            scans[-1] = _close_scan(scans[-1], terminal_event.offset)
            offset = terminal_event.offset
            state = "HEADER"
            continue

        marker_info = _marker_at(data, offset)
        if marker_info is None:
            next_offset = _next_marker(data, offset + 1)
            if next_offset is None:
                break
            offset = next_offset
            continue

        marker_offset, marker = marker_info
        code_offset = marker_offset
        while code_offset < len(data) and data[code_offset] == 0xFF:
            code_offset += 1
        after_marker = code_offset + 1
        if marker in _STANDALONE_MARKERS:
            segments.append(JpegSegment(marker, marker_offset, after_marker, None, b""))
            offset = after_marker
            continue

        if after_marker + 2 > len(data):
            _append_issue(issues, _issue(marker_offset, len(data), "invalid_segment_length"))
            break
        length = int.from_bytes(data[after_marker : after_marker + 2], "big")
        payload_start = after_marker + 2
        end_offset = payload_start + length - 2
        if length < 2 or end_offset > len(data):
            next_offset = _next_marker(data, after_marker + 2)
            _append_issue(issues, _issue(marker_offset, next_offset if next_offset is not None else len(data), "invalid_segment_length"))
            if next_offset is None:
                break
            offset = next_offset
            continue

        segment = JpegSegment(marker, marker_offset, end_offset, length, data[payload_start:end_offset])
        segments.append(segment)
        if marker in _SOF_MARKERS:
            frame = _parse_frame(segment)
            frames.append(frame)
            if frame.valid:
                active_frame = frame
            else:
                active_frame = None
        elif marker == 0xDB:
            quantization_segments.append(segment)
        elif marker == 0xC4:
            huffman_segments.append(segment)
        elif marker == 0xDD and len(segment.payload) == 2:
            restart_interval = int.from_bytes(segment.payload, "big")
        elif marker == 0xDA:
            scans.append(_parse_scan(segment, active_frame))
            offset = end_offset
            state = "ENTROPY"
            continue
        offset = end_offset

    return JpegStructure(
        source=data,
        data_length=len(data),
        segments=tuple(segments),
        frames=tuple(frames),
        scans=tuple(scans),
        entropy_events=tuple(entropy_events),
        issues=tuple(issues),
        quantization_segments=tuple(quantization_segments),
        huffman_segments=tuple(huffman_segments),
        restart_interval=restart_interval,
    )


def find_entropy_regions(data: bytes, start: int = 0, *, limit: int = 3) -> tuple[JpegEntropyRegion, ...]:
    """Find bounded runs that obey JPEG entropy byte-stuffing semantics."""
    maximum = min(max(0, limit), 3)
    if maximum == 0 or not data:
        return ()

    segment_spans = tuple(
        sorted((segment.offset, segment.end_offset) for segment in parse_jpeg(data).segments)
    )
    regions: list[JpegEntropyRegion] = []
    cursor = min(max(0, start), len(data))

    while cursor < len(data) and len(regions) < maximum:
        containing_span = next(
            ((span_start, span_end) for span_start, span_end in segment_spans if span_start <= cursor < span_end),
            None,
        )
        if containing_span is not None:
            cursor = containing_span[1]
            continue

        candidate_start = cursor
        scan_stop = min(len(data), candidate_start + _MAX_ENTROPY_DIAGNOSTIC_SCAN_BYTES)
        offset = candidate_start
        restart_markers: list[int] = []
        has_entropy_escape = False
        terminal_marker: int | None = None
        candidate_end = scan_stop
        next_cursor = scan_stop
        valid = True

        while offset < scan_stop:
            if data[offset] != 0xFF:
                offset += 1
                continue

            marker_prefix = offset
            code_offset = offset + 1
            while code_offset < scan_stop and data[code_offset] == 0xFF:
                code_offset += 1
            if code_offset >= scan_stop:
                valid = False
                next_cursor = scan_stop
                break

            marker = data[code_offset]
            has_fill = code_offset > marker_prefix + 1
            if marker == 0x00 and not has_fill:
                has_entropy_escape = True
                offset = code_offset + 1
                continue

            if 0xD0 <= marker <= 0xD7 and not has_fill:
                has_entropy_escape = True
                restart_markers.append(code_offset)
                offset = code_offset + 1
                continue

            if marker in _LEGAL_MARKERS:
                candidate_end = marker_prefix
                terminal_marker = marker
                next_cursor = code_offset + 1
                break

            valid = False
            next_cursor = code_offset + 1
            break

        terminated = terminal_marker is not None
        long_enough = candidate_end - candidate_start >= _MIN_ENTROPY_REGION_BYTES
        if valid and (long_enough or (has_entropy_escape and terminated)):
            regions.append(
                JpegEntropyRegion(
                    start=candidate_start,
                    end=candidate_end,
                    restart_markers=tuple(restart_markers),
                    terminal_marker=terminal_marker,
                )
            )

        if next_cursor <= cursor:
            next_cursor = cursor + 1
        cursor = next_cursor

    regions.sort(key=lambda region: (region.start, -(region.end - region.start)))
    return tuple(regions[:maximum])
