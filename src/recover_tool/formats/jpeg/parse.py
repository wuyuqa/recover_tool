from __future__ import annotations

from recover_tool.core.model import DamageIssue, DamagePrecision, Evidence, FileType
from recover_tool.formats.jpeg.entropy import iter_entropy_events
from recover_tool.formats.jpeg.model import (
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
_LENGTH_MARKERS = {*range(0xE0, 0xF0), 0xDB, 0xC4, 0xCC, 0xDC, 0xDD, 0xDA, 0xFE, *_SOF_MARKERS}
_LEGAL_MARKERS = _STANDALONE_MARKERS | _LENGTH_MARKERS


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
        if _marker_at(data, offset) is not None:
            return offset
        offset += 1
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
        precision in (8, 12)
        and width > 0
        and height > 0
        and 1 <= count <= 4
        and len(payload) == expected_length
        and len(components) == count
        and len({component.component_id for component in components}) == count
        and all(component.component_id != 0 for component in components)
        and all(
            component.horizontal_sampling > 0
            and component.vertical_sampling > 0
            and component.quantization_table_id <= 3
            for component in components
        )
    )
    return JpegFrame(segment.marker, segment.offset, precision, width, height, components, valid)


def _parse_scan(segment: JpegSegment, frame_components: tuple[int, ...]) -> JpegScan:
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
    valid = (
        1 <= count <= 4
        and len(payload) == expected_length
        and len(components) == count
        and len({component.component_id for component in components}) == count
        and all(component.component_id != 0 for component in components)
        and all(component.dc_table_id <= 3 and component.ac_table_id <= 3 for component in components)
        and payload[-3] <= payload[-2] <= 63
    )
    return JpegScan(
        segment.offset,
        segment.end_offset,
        segment.end_offset,
        segment.end_offset,
        components,
        payload[-3] if len(payload) >= 3 else 0,
        payload[-2] if len(payload) >= 2 else 0,
        payload[-1] >> 4 if payload else 0,
        payload[-1] & 0x0F if payload else 0,
        frame_components,
        valid,
    )


def parse_jpeg(data: bytes) -> JpegStructure:
    """Parse recoverable JPEG structure without requiring an SOI marker."""
    segments: list[JpegSegment] = []
    frames: list[JpegFrame] = []
    scans: list[JpegScan] = []
    entropy_events = []
    issues: list[DamageIssue] = []
    active_frame_components: tuple[int, ...] = ()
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
                break
            if terminal_event.kind == "end":
                segments.append(JpegSegment(0xD9, terminal_event.offset, terminal_event.offset + 2, None, b""))
                scans[-1] = JpegScan(
                    scans[-1].offset,
                    scans[-1].end_offset,
                    scans[-1].entropy_start,
                    terminal_event.offset,
                    scans[-1].components,
                    scans[-1].spectral_start,
                    scans[-1].spectral_end,
                    scans[-1].successive_high,
                    scans[-1].successive_low,
                    scans[-1].frame_component_ids,
                    scans[-1].valid,
                )
                break
            scans[-1] = JpegScan(
                scans[-1].offset,
                scans[-1].end_offset,
                scans[-1].entropy_start,
                terminal_event.offset,
                scans[-1].components,
                scans[-1].spectral_start,
                scans[-1].spectral_end,
                scans[-1].successive_high,
                scans[-1].successive_low,
                scans[-1].frame_component_ids,
                scans[-1].valid,
            )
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
            issues.append(_issue(marker_offset, len(data), "invalid_segment_length"))
            break
        length = int.from_bytes(data[after_marker : after_marker + 2], "big")
        payload_start = after_marker + 2
        end_offset = payload_start + length - 2
        if length < 2 or end_offset > len(data):
            next_offset = _next_marker(data, after_marker + 2)
            issues.append(_issue(marker_offset, next_offset if next_offset is not None else len(data), "invalid_segment_length"))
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
                active_frame_components = frame.component_ids
        elif marker == 0xDB:
            quantization_segments.append(segment)
        elif marker == 0xC4:
            huffman_segments.append(segment)
        elif marker == 0xDD and len(segment.payload) == 2:
            restart_interval = int.from_bytes(segment.payload, "big")
        elif marker == 0xDA:
            scans.append(_parse_scan(segment, active_frame_components))
            offset = end_offset
            state = "ENTROPY"
            continue
        offset = end_offset

    return JpegStructure(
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
