from __future__ import annotations

from hypothesis import given, strategies as st
import pytest

from recover_tool.core.model import FileType
from recover_tool.formats.jpeg.detect import detect_jpeg
from recover_tool.formats.jpeg.entropy import iter_entropy_events
import recover_tool.formats.jpeg.parse as jpeg_parse
from recover_tool.formats.jpeg.model import JpegEntropyRegion
from recover_tool.formats.jpeg.parse import parse_jpeg
from tests.builders.jpeg import baseline_jpeg


def _segment(marker: int, payload: bytes = b"") -> bytes:
    return b"\xff" + bytes([marker]) + (len(payload) + 2).to_bytes(2, "big") + payload


def _sof_payload(
    width: int = 16,
    height: int = 16,
    component_id: int = 1,
    sampling: int = 0x11,
    precision: int = 8,
) -> bytes:
    return bytes([precision]) + height.to_bytes(2, "big") + width.to_bytes(2, "big") + bytes(
        [1, component_id, sampling, 0]
    )


def _sos_payload(component_id: int = 1, ss: int = 0, se: int = 63, approximation: int = 0) -> bytes:
    return bytes([1, component_id, 0, ss, se, approximation])


def _deleted_length_field_jpeg() -> bytes:
    """Delete four length fields while preserving every JPEG payload byte."""
    source = baseline_jpeg(size=(64, 48), color=(10, 20, 30))
    structure = parse_jpeg(source)
    relevant = [
        segment
        for segment in structure.segments
        if segment.marker in {0xDB, 0xC4, 0xDA}
    ]
    selected = (relevant[0], relevant[1], relevant[-2], relevant[-1])
    for segment in reversed(selected):
        source = source[: segment.offset + 2] + source[segment.offset + 4 :]
    return source


def test_deleted_length_fields_with_coherent_recovery_evidence_are_detected_as_jpeg():
    evidence = detect_jpeg(_deleted_length_field_jpeg())

    assert evidence.file_type is FileType.JPEG
    assert evidence.score >= 0.70
    assert any(item.code == "jpeg.deleted_length_fields_recovered" for item in evidence.evidence)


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


def test_find_entropy_regions_accepts_stuffing_rst_and_eoi_only() -> None:
    data = b"prefix\x11\xff\x00\x22\xff\xd0\x33\xff\xd9tail"

    regions = jpeg_parse.find_entropy_regions(data, start=6)

    assert regions == (JpegEntropyRegion(6, 13, (11,), 0xD9),)


def test_entropy_region_keeps_ff00_as_data_and_reports_restart_offsets() -> None:
    data = b"\xff\xd8\xff\x00\x7f\xff\xd3\x01\xff\xd9"
    region = jpeg_parse.find_entropy_regions(data, start=2)[0]
    assert region.restart_markers == (6,)
    assert region.end == 8
    assert region.terminal_marker == 0xD9


def test_entropy_region_stops_at_legal_nonrestart_marker_without_consuming_it() -> None:
    data = b"\x11\xff\x00\x22\xff\xdb\x00\x43"
    region = jpeg_parse.find_entropy_regions(data)[0]
    assert (region.end, region.terminal_marker) == (4, 0xDB)


def test_entropy_region_rejects_dangling_ff_after_a_long_run() -> None:
    assert jpeg_parse.find_entropy_regions(b"A" * 16 + b"\xff") == ()


def test_entropy_region_excludes_fill_bytes_before_terminal_marker() -> None:
    region = jpeg_parse.find_entropy_regions(b"A" * 16 + b"\xff\xff\xd9")[0]
    assert (region.end, region.terminal_marker) == (16, 0xD9)


def test_entropy_region_skips_known_parsed_segment_spans() -> None:
    app = _segment(0xE1, b"metadata-is-not-entropy")
    data = app + b"\x11\xff\x00\x22\xff\xd9"
    assert jpeg_parse.find_entropy_regions(data) == (
        JpegEntropyRegion(len(app), len(app) + 4, (), 0xD9),
    )


def test_entropy_region_limit_is_hard_capped_at_three() -> None:
    run = b"\x11\xff\x00\x22\xff\xd9"
    assert len(jpeg_parse.find_entropy_regions(run * 4, limit=99)) == 3
    assert jpeg_parse.find_entropy_regions(run, limit=0) == ()


@pytest.mark.parametrize("data", [b"\xff\x11random", b"\xff\xe1metadata", b"\xff\xc4table"])
def test_find_entropy_regions_rejects_arbitrary_ffxx_as_entropy(data: bytes) -> None:
    assert jpeg_parse.find_entropy_regions(data) == ()


def test_single_jfif_word_does_not_identify_random_data():
    evidence = detect_jpeg(b"random JFIF\x00 text")
    assert evidence.score < 0.35
    assert not any(item.code == "jpeg.identifier_only" for item in evidence.conflicts)


def test_ooxml_zip_with_embedded_jpegs_is_not_classified_as_one_jpeg() -> None:
    """Embedded spreadsheet media must not override a valid OOXML container chain."""
    image = baseline_jpeg(size=(16, 16), color=(10, 20, 30))

    def local_entry(name: bytes, payload: bytes) -> bytes:
        return (
            b"PK\x03\x04"
            + b"\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            + len(payload).to_bytes(4, "little")
            + len(payload).to_bytes(4, "little")
            + len(name).to_bytes(2, "little")
            + b"\x00\x00"
            + name
            + payload
        )

    source = (
        b"damaged-prefix"
        + local_entry(b"xl/media/image1.jpeg", image)
        + local_entry(b"xl/worksheets/sheet1.xml", b"<worksheet/>")
    )

    evidence = detect_jpeg(source)

    assert evidence.score < 0.35
    assert any(item.code == "jpeg.ooxml_zip_container" for item in evidence.conflicts)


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
    assert evidence.score < 0.70
    assert not any(item.code == "jpeg.correlated_marker_topology" for item in evidence.evidence)


@given(st.integers(min_value=0, max_value=31), st.integers(min_value=0, max_value=10))
def test_first_header_deletions_never_raise_or_escape_score_bounds(start: int, delete_count: int):
    clean = baseline_jpeg()
    damaged = clean[:start] + clean[start + delete_count :]
    evidence = detect_jpeg(damaged)
    assert 0.0 <= evidence.score <= 1.0


def test_removing_only_soi_preserves_high_confidence_detection():
    assert detect_jpeg(baseline_jpeg()[2:]).score >= 0.70


def test_marker_fragment_without_frame_and_scan_with_tables_remains_confident_jpeg():
    dqt = bytes([0]) + bytes(range(64))
    dht = bytes([0]) + bytes([1]) + bytes(15) + bytes([0])
    damaged = (
        b"\xff\xd8"
        + _segment(0xE1, b"Exif\x00\x00")
        + _segment(0xDB, dqt)
        + _segment(0xC4, dht)
        + b"\xff\xd9"
    )

    evidence = detect_jpeg(damaged)

    assert evidence.score >= 0.70
    assert any(item.code == "jpeg.correlated_marker_topology" for item in evidence.evidence)


def test_app_quantization_and_eoi_fragment_without_frame_and_scan_can_still_be_confident_jpeg():
    dqt = bytes([0]) + bytes(range(64))
    damaged = b"\xff\xd8" + _segment(0xE1, b"Exif\x00\x00") + _segment(0xDB, dqt) + b"\xff\xd9"

    evidence = detect_jpeg(damaged)

    assert evidence.score >= 0.70
    assert any(item.code == "jpeg.correlated_marker_topology" for item in evidence.evidence)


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


def test_truncated_entropy_preserves_source_range_through_eof():
    damaged = baseline_jpeg()[:-2]
    structure = parse_jpeg(damaged)
    evidence = detect_jpeg(damaged)
    scan = structure.scans[-1]
    assert scan.entropy_start < scan.entropy_end == len(damaged)
    assert structure.source[scan.entropy_start : scan.entropy_end] == damaged[scan.entropy_start :]
    assert any(issue.category == "unterminated_entropy" for issue in structure.issues)
    assert not any(item.code == "jpeg.impossible_segment_length" for item in evidence.conflicts)


def test_sos_without_surviving_frame_keeps_syntax_and_same_scan_entropy_evidence():
    data = _segment(0xDA, _sos_payload()) + b"\x11\xff\x00\x22\xff\xd9"
    evidence = detect_jpeg(data)
    assert {item.code for item in evidence.evidence} >= {"jpeg.sos", "jpeg.entropy", "jpeg.eoi"}
    assert evidence.score >= 0.45
    assert not any(item.code == "jpeg.sos_missing_component" for item in evidence.conflicts)


def test_unknown_frame_rejects_scan_incompatible_with_sequential_and_progressive_rules():
    data = _segment(0xDA, _sos_payload(ss=0, se=62)) + b"\x11\xff\x00\x22\xff\xd9"
    evidence = detect_jpeg(data)
    assert not any(item.code == "jpeg.sos" for item in evidence.evidence)
    assert not any(item.code == "jpeg.entropy" for item in evidence.evidence)


def test_ff_heavy_and_repeated_malformed_segments_have_bounded_work_and_issues():
    ff_heavy = b"\xff" * 4096
    malformed = b"\xff\xe0\xff\xff" * 100
    assert detect_jpeg(ff_heavy).score == 0.0
    structure = parse_jpeg(malformed)
    assert 0 < len(structure.issues) <= 32


def test_zero_component_id_is_legal_but_sampling_factor_five_is_not():
    valid = parse_jpeg(_segment(0xC0, _sof_payload(component_id=0)))
    invalid = parse_jpeg(_segment(0xC0, _sof_payload(sampling=0x51)))
    assert valid.frames[0].valid is True
    assert invalid.frames[0].valid is False


def test_baseline_precision_and_scan_parameters_must_be_exact():
    precision_twelve = detect_jpeg(_segment(0xC0, _sof_payload(precision=12)))
    invalid_scan = detect_jpeg(
        _segment(0xC0, _sof_payload()) + _segment(0xDA, _sos_payload(ss=0, se=62))
    )
    assert not any(item.code == "jpeg.sof" for item in precision_twelve.evidence)
    assert not any(item.code == "jpeg.sos" for item in invalid_scan.evidence)


def test_progressive_scan_rejects_dc_range_and_invalid_successive_approximation():
    invalid_dc_range = detect_jpeg(
        _segment(0xC2, _sof_payload()) + _segment(0xDA, _sos_payload(ss=0, se=1))
    )
    invalid_approximation = detect_jpeg(
        _segment(0xC2, _sof_payload()) + _segment(0xDA, _sos_payload(ss=1, se=5, approximation=0x31))
    )
    assert not any(item.code == "jpeg.sos" for item in invalid_dc_range.evidence)
    assert not any(item.code == "jpeg.sos" for item in invalid_approximation.evidence)


def test_sos_without_a_valid_frame_is_unknown_not_a_component_conflict():
    evidence = detect_jpeg(_segment(0xDA, _sos_payload()))
    assert not any(item.code == "jpeg.sos_missing_component" for item in evidence.conflicts)


def test_invalid_frame_clears_stale_component_context_for_later_scan():
    data = (
        _segment(0xC0, _sof_payload(component_id=1))
        + _segment(0xC0, _sof_payload(height=0, component_id=2))
        + _segment(0xDA, _sos_payload(component_id=1))
    )
    structure = parse_jpeg(data)
    evidence = detect_jpeg(data)
    assert structure.scans[0].frame_marker is None
    assert not any(item.code == "jpeg.sos_missing_component" for item in evidence.conflicts)


def test_entropy_evidence_requires_an_event_inside_the_same_valid_scan():
    data = (
        _segment(0xC0, _sof_payload())
        + _segment(0xDA, _sos_payload(ss=0, se=62))
        + b"\x11\xff\x00\x22"
        + _segment(0xDA, _sos_payload())
        + b"\x33"
    )
    evidence = detect_jpeg(data)
    assert any(scan.valid for scan in parse_jpeg(data).scans)
    assert not any(item.code == "jpeg.entropy" for item in evidence.evidence)


def test_dhp_and_exp_markers_are_retained_as_length_bearing_structure():
    structure = parse_jpeg(_segment(0xDE) + _segment(0xDF))
    assert [segment.marker for segment in structure.segments] == [0xDE, 0xDF]
