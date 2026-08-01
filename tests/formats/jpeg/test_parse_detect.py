from __future__ import annotations

from hypothesis import given, strategies as st

from recover_tool.core.model import FileType
from recover_tool.formats.jpeg.detect import detect_jpeg
from recover_tool.formats.jpeg.entropy import iter_entropy_events
from recover_tool.formats.jpeg.parse import parse_jpeg
from tests.builders.jpeg import baseline_jpeg


def _segment(marker: int, payload: bytes = b"") -> bytes:
    return b"\xff" + bytes([marker]) + (len(payload) + 2).to_bytes(2, "big") + payload


def _sof_payload(width: int = 16, height: int = 16, component_id: int = 1) -> bytes:
    return bytes([8]) + height.to_bytes(2, "big") + width.to_bytes(2, "big") + bytes(
        [1, component_id, 0x11, 0]
    )


def _sos_payload(component_id: int = 1) -> bytes:
    return bytes([1, component_id, 0, 0, 63, 0])


def test_headerless_jpeg_is_detected_from_independent_segments():
    clean = baseline_jpeg(size=(16, 16), color=(10, 20, 30))
    damaged = clean[2:]
    evidence = detect_jpeg(damaged)
    assert evidence.file_type is FileType.JPEG
    assert evidence.score >= 0.70
    assert {item.code for item in evidence.evidence} >= {"jpeg.dqt", "jpeg.sof", "jpeg.sos"}


def test_entropy_ff00_is_data_and_rst_is_marker():
    events = list(iter_entropy_events(b"\x11\xff\x00\x22\xff\xd0\x33\xff\xd9", 0))
    assert [(event.kind, event.marker) for event in events] == [
        ("stuffed", 0x00),
        ("restart", 0xD0),
        ("end", 0xD9),
    ]


def test_entropy_fill_is_followed_by_eoi_and_dangling_ff_is_ignored():
    assert [(event.kind, event.offset, event.marker) for event in iter_entropy_events(b"\xff\xff\xd9", 0)] == [
        ("fill", 0, 0xFF),
        ("end", 1, 0xD9),
    ]
    assert list(iter_entropy_events(b"\x11\xff", 0)) == []


def test_single_jfif_word_does_not_identify_random_data():
    assert detect_jpeg(b"random JFIF\x00 text").score < 0.35


def test_parser_resynchronizes_after_impossible_segment_length():
    data = b"\xff\xe0\x00\x01junk" + _segment(0xDB, b"\x00\x01")
    structure = parse_jpeg(data)
    assert any(issue.category == "invalid_segment_length" for issue in structure.issues)
    assert any(segment.marker == 0xDB for segment in structure.segments)


def test_detector_records_invalid_sof_dimensions_as_a_conflict():
    data = _segment(0xDB, b"\x00\x01") + _segment(0xC0, _sof_payload(width=0))
    evidence = detect_jpeg(data)
    assert any(item.code == "jpeg.invalid_sof" for item in evidence.conflicts)


def test_detector_does_not_hide_an_invalid_sof_behind_a_valid_frame():
    data = _segment(0xC0, _sof_payload()) + _segment(0xC0, _sof_payload(height=0))
    evidence = detect_jpeg(data)
    assert any(item.code == "jpeg.invalid_sof" for item in evidence.conflicts)


def test_detector_records_sos_component_reference_missing_from_frame():
    data = _segment(0xDB, b"\x00\x01") + _segment(0xC0, _sof_payload()) + _segment(
        0xDA, _sos_payload(component_id=2)
    )
    evidence = detect_jpeg(data)
    assert any(item.code == "jpeg.sos_missing_component" for item in evidence.conflicts)


@given(st.integers(min_value=0, max_value=31), st.integers(min_value=0, max_value=10))
def test_first_header_deletions_never_raise_or_escape_score_bounds(start: int, delete_count: int):
    clean = baseline_jpeg()
    damaged = clean[:start] + clean[start + delete_count :]
    evidence = detect_jpeg(damaged)
    assert 0.0 <= evidence.score <= 1.0


def test_removing_only_soi_preserves_high_confidence_detection():
    assert detect_jpeg(baseline_jpeg()[2:]).score >= 0.70


def test_progressive_scans_reenter_header_and_retain_entropy_bounds_and_selectors():
    structure = parse_jpeg(baseline_jpeg(size=(32, 32), progressive=True))
    assert any(frame.marker == 0xC2 for frame in structure.frames)
    assert len(structure.scans) >= 2
    assert all(scan.entropy_start < scan.entropy_end for scan in structure.scans)
    assert all(scan.components for scan in structure.scans)
    assert all(0 <= scan.successive_high <= 15 and 0 <= scan.successive_low <= 15 for scan in structure.scans)
    assert all(component.horizontal_sampling > 0 for frame in structure.frames for component in frame.components)


def test_segment_end_offset_includes_marker_and_declared_length():
    data = _segment(0xDB, bytes([0]) + bytes(range(64)))
    segment = parse_jpeg(data).segments[0]
    assert segment.end_offset == 2 + segment.length


def test_structure_exposes_restart_interval_and_table_segments_for_later_consumers():
    data = (
        _segment(0xDB, bytes([0]) + bytes(range(64)))
        + _segment(0xC4, bytes([0]) + bytes([1]) + bytes(15) + bytes([0]))
        + _segment(0xDD, (4).to_bytes(2, "big"))
    )
    structure = parse_jpeg(data)
    assert len(structure.quantization_segments) == 1
    assert len(structure.huffman_segments) == 1
    assert structure.restart_interval == 4
