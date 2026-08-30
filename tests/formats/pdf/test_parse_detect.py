import zlib

from recover_tool.core.model import FileType
from recover_tool.formats.pdf.detect import detect_pdf
from recover_tool.formats.pdf.parse import parse_pdf
from recover_tool.formats.pdf.tokenize import _tokenize_pdf_window, tokenize_pdf, tokenize_pdf_relaxed
from tests.builders.pdf import minimal_pdf

import pytest
from hypothesis import given, strategies as st


def test_headerless_pdf_is_detected_from_object_graph():
    clean = minimal_pdf(text="hello")
    damaged = clean[len(b"%PDF-1.7\n") :]

    evidence = detect_pdf(damaged)

    assert evidence.file_type is FileType.PDF
    assert evidence.score >= 0.70


def test_correlated_object_graph_and_stream_identify_tail_damaged_pdf():
    damaged = (
        b"%PDF-1.7\n"
        b"1 0 obj << /A 2 0 R /B 3 0 R >> endobj\n"
        b"2 0 obj << /Payload 3 0 R >> endobj\n"
        b"3 0 obj << /Length 2 >>\nstream\nxx\nendstream\nendobj\n"
    )

    evidence = detect_pdf(damaged)

    assert evidence.score >= 0.70
    assert any(item.code == "pdf.correlated_object_graph" for item in evidence.evidence)


def test_obj_and_endstream_bytes_inside_stream_are_not_objects():
    data = minimal_pdf(stream_payload=b"fake 99 0 obj endobj endstream bytes")

    graph = parse_pdf(data)

    assert 99 not in {obj.number for obj in graph.objects}


def test_tokenizer_recognizes_nested_literal_hex_array_dictionary_and_reference():
    data = b"1 0 obj << /Name (a(b)\\)) /Hex <4142> /A [1 2 3] /Ref 2 0 R >> endobj"

    tokens = tokenize_pdf(data)

    assert [token.kind for token in tokens if token.kind != "COMMENT"] == [
        "INTEGER", "INTEGER", "KEYWORD", "DICT_START", "NAME", "STRING",
        "NAME", "HEX_STRING", "NAME", "ARRAY_START", "INTEGER", "INTEGER",
        "INTEGER", "ARRAY_END", "NAME", "INTEGER", "INTEGER", "KEYWORD",
        "DICT_END", "KEYWORD",
    ]


def test_window_tokenizer_rebases_offsets_without_scanning_outside_window() -> None:
    data = b"prefix 4 0 obj << /Type /X >> endobj suffix"

    tokens = _tokenize_pdf_window(data, 7, len(data) - 7)

    assert tokens[0].offset == 7
    assert all(7 <= token.offset < token.end_offset <= len(data) - 7 for token in tokens)


def test_direct_stream_length_preserves_payload_tokens_as_opaque():
    data = minimal_pdf(stream_payload=b"99 0 obj endobj endstream")

    graph = parse_pdf(data)

    assert len(graph.objects) == 4
    assert graph.objects[-1].stream is not None
    assert graph.objects[-1].stream.data_end_offset > graph.objects[-1].stream.data_offset


def test_invalid_direct_stream_length_uses_delimiter_aware_fallback():
    data = minimal_pdf(stream_payload=b"payload endstream fake 9 0 obj")
    data = data.replace(b"/Length 30", b"/Length -1")

    graph = parse_pdf(data)

    assert len(graph.objects) == 4
    assert graph.objects[-1].stream is not None and graph.objects[-1].stream.valid
    assert 9 not in {obj.number for obj in graph.objects}


def test_missing_length_does_not_accept_in_payload_endstream_endobj_as_boundary():
    data = (
        b"1 0 obj << /Other 1 >>\nstream\npayload\n"
        b"endstream\nendobj\n99 0 obj <<>> endobj\njunk\n"
        b"endstream\nendobj\n2 0 obj <<>> endobj"
    )

    graph = parse_pdf(data)

    assert 99 not in {obj.number for obj in graph.objects}
    assert {obj.number for obj in graph.objects} == {1, 2}
    assert graph.objects[0].stream is not None
    assert b"99 0 obj" in (graph.objects[0].stream.decoded or b"")


def test_missing_length_stream_followed_by_ordinary_object_is_recoverable():
    data = b"1 0 obj << /Other 1 >>\nstream\npayload\nendstream\nendobj\n2 0 obj <<>> endobj"

    graph = parse_pdf(data)

    assert {obj.number for obj in graph.objects} == {1, 2}
    assert graph.objects[0].stream is not None and graph.objects[0].stream.valid


def test_bad_stream_length_with_line_delimiter_keeps_partial_tail_for_resync() -> None:
    source = (
        b"1 0 obj << /Length 999 >>\nstream\npayload\nendstream\nendobj\n"
        b"2 0 obj << /Type /Font >> endobj\n"
        b"3 0 obj << /Type /Font >> endobj\n"
        b"4 0 obj << /Length 999 >>\nstream\nunterminated"
    )

    graph = parse_pdf(source)

    assert 1 not in {obj.number for obj in graph.objects}
    assert {obj.number for obj in graph.orphan_objects} >= {2, 3}


def test_bad_stream_length_accepts_joined_endstream_with_two_verified_objects() -> None:
    source = (
        b"1 0 obj << /Length 999 >>\nstream\npayloadendstream\nendobj\n"
        b"2 0 obj << /Type /Font >> endobj\n"
        b"3 0 obj << /Type /Font >> endobj\n"
        b"4 0 obj << /Length 999 >>\nstream\nunterminated"
    )

    graph = parse_pdf(source, tokenizer=tokenize_pdf_relaxed)

    first = next(obj for obj in graph.objects if obj.number == 1)
    assert first.stream is not None
    assert first.stream.decoded == b"payload"
    assert {obj.number for obj in graph.objects} >= {1, 2, 3}


def test_default_tokenizer_keeps_joined_endstream_for_orphan_resync() -> None:
    source = (
        b"1 0 obj << /Length 999 >>\nstream\npayloadendstream\nendobj\n"
        b"2 0 obj << /Type /Font >> endobj\n"
        b"3 0 obj << /Type /Font >> endobj\n"
        b"4 0 obj << /Length 999 >>\nstream\nunterminated"
    )

    graph = parse_pdf(source)

    assert 1 not in {obj.number for obj in graph.objects}
    assert {obj.number for obj in graph.orphan_objects} >= {2, 3}


@pytest.mark.parametrize(
    "length_entry",
    [b"/Other 1", b"/Length 9 0 R"],
    ids=["missing-length", "unresolved-indirect-length"],
)
def test_fallback_bounded_stream_resyncs_later_object_whose_endstream_was_swallowed(
    length_entry: bytes,
) -> None:
    source = (
        b"1 0 obj << "
        + length_entry
        + b" >>\nstream\nunterminated\n"
        b"4 0 obj << /Length 5 >>\nstream\nhello\nendstream\nendobj\n"
    )

    graph = parse_pdf(source)

    recovered = next(obj for obj in graph.orphan_objects if obj.number == 4)
    assert recovered.stream is not None and recovered.stream.valid


def test_orphan_resync_uses_unique_stream_boundary_when_damaged_tail_blocks_tokenizer() -> None:
    cmap = b"compressed-cmap"
    compressed = zlib.compress(cmap)
    source = (
        b"1 0 obj << /Length 999 >>\nstream\nunterminated\n"
        b"4 0 obj << /Filter /FlateDecode /Length 999 >>\n"
        b"stream\n"
        + compressed
        + b"endstream\nendobj\n"
        b"5 0 obj << /Length 999 >>\nstream\nunterminated"
    )

    graph = parse_pdf(source)

    recovered = next(obj for obj in graph.orphan_objects if obj.number == 4)
    assert recovered.stream is not None
    assert recovered.stream.valid
    assert recovered.stream.decoded == cmap
    assert source[recovered.stream.data_offset : recovered.stream.data_end_offset] == compressed


def test_parse_resynchronizes_contents_after_bad_preceding_stream() -> None:
    source = (
        b"%PDF-1.7\n1 0 obj\n<< /Type /Page /MediaBox [0 0 72 72] /Contents 4 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Length 999 >>\nstream\nunterminated\n"
        b"4 0 obj\n<< /Length 28 >>\nstream\nBT /F1 12 Tf (Recovered) Tj ET\nendstream\nendobj\n"
    )

    graph = parse_pdf(source)

    content = next(obj for obj in graph.objects if (obj.number, obj.generation) == (4, 0))
    assert content.orphan
    assert content.stream is not None and content.stream.valid
    assert content in graph.orphan_objects


def _valid_pdf_with_literal_or_stream(insert: bytes) -> bytes:
    if insert.startswith(b"stream"):
        return minimal_pdf(stream_payload=insert)
    return (
        b"%PDF-1.7\n1 0 obj\n<< /Literal "
        + insert
        + b" /Hex <39392030206f626a3e> >>\nendobj\n"
    )


@pytest.mark.parametrize(
    "insert",
    [b"(99 0 obj)", b"<39392030206f626a3e>", b"stream\n99 0 obj\nendstream"],
)
def test_resync_rejects_object_headers_inside_confirmed_lexical_regions(insert: bytes) -> None:
    graph = parse_pdf(_valid_pdf_with_literal_or_stream(insert))

    assert not any(obj.orphan and obj.number == 99 for obj in graph.objects)


@pytest.mark.parametrize(
    ("damage_prefix", "false_anchor"),
    [
        (b"1 0 obj << /Other 1 >>\n", b"% 99 0 obj << /Type /Page >> endobj\n"),
        (
            b"1 0 obj << /Length 999 >>\nstream\nunterminated\n",
            b"/99 0 obj << /Type /Page >> endobj\n",
        ),
    ],
    ids=["comment", "name-prefix"],
)
def test_resync_rejects_comment_and_name_prefixed_object_anchors(
    damage_prefix: bytes,
    false_anchor: bytes,
) -> None:
    source = damage_prefix + false_anchor + b"4 0 obj << /Type /Page >> endobj\n"

    graph = parse_pdf(source)

    assert not any(obj.orphan and obj.number == 99 for obj in graph.objects)
    assert any(obj.orphan and obj.number == 4 for obj in graph.objects)


def test_resync_candidate_bound_is_reported_after_more_than_512_anchors() -> None:
    anchors = b"".join(
        f"{number} 0 obj invalid\n".encode("ascii")
        for number in range(4, 517)
    )
    source = b"1 0 obj << /Length 999 >>\nstream\nunterminated\n" + anchors

    graph = parse_pdf(source)

    assert any(issue.category == "orphan_candidate_bound" for issue in graph.issues)


def test_resync_object_bound_stops_before_candidate_bound() -> None:
    anchors = b"".join(
        f"{number} 0 obj << /Type /X >> endobj\n".encode("ascii")
        for number in range(4, 517)
    )
    source = b"1 0 obj << /Length 999 >>\nstream\nunterminated\n" + anchors

    graph = parse_pdf(source)

    assert len(graph.orphan_objects) == 256
    assert any(issue.category == "orphan_object_bound" for issue in graph.issues)
    assert not any(issue.category == "orphan_candidate_bound" for issue in graph.issues)


def test_accepted_orphan_stream_payload_anchors_do_not_consume_candidate_budget() -> None:
    payload = b"99 0 obj " * 512
    source = (
        b"1 0 obj << /Length 999 >>\nstream\nunterminated\n"
        b"4 0 obj << /Length "
        + str(len(payload)).encode("ascii")
        + b" >>\nstream\n"
        + payload
        + b"\nendstream\nendobj\n"
        b"junk\n5 0 obj << /Type /Page >> endobj\n"
    )

    graph = parse_pdf(source)

    assert {obj.number for obj in graph.orphan_objects} >= {4, 5}
    assert not any(issue.category == "orphan_candidate_bound" for issue in graph.issues)


def test_resync_rejects_candidate_larger_than_two_mib() -> None:
    source = (
        b"1 0 obj << /Length 999 >>\nstream\nunterminated\n"
        b"4 0 obj << /Payload ("
        + b"A" * (2 * 1024 * 1024)
        + b") >> endobj\n"
    )

    graph = parse_pdf(source)

    assert not any(obj.orphan and obj.number == 4 for obj in graph.objects)


@pytest.mark.parametrize(
    "suffix",
    [b"4 0 obj << /Type /Page", b"4 0 obj << /Length 5 >>\nstream\nabcde"],
)
def test_resync_rejects_unclosed_or_uncertain_candidates(suffix: bytes) -> None:
    graph = parse_pdf(b"1 0 obj << /Length 999 >>\nstream\nunterminated\n" + suffix)

    assert not any(obj.orphan and obj.number == 4 for obj in graph.objects)


def test_resync_recovers_object_after_interrupted_unclosed_object() -> None:
    source = b"1 0 obj << /A 1 >>\n4 0 obj << /Type /Page >> endobj\n"

    graph = parse_pdf(source)

    recovered = next(obj for obj in graph.orphan_objects if obj.number == 4)
    assert recovered.orphan
    assert not any(obj.number == 1 for obj in graph.objects)


def test_resync_uses_unmatched_stream_marker_without_stream_data_token() -> None:
    source = b"1 0 obj << /A 1 >> stream 4 0 obj << /Type /Page >> endobj\n"

    graph = parse_pdf(source)

    assert any(obj.orphan and obj.number == 4 for obj in graph.objects)
    assert any(issue.category == "unmatched_stream" for issue in graph.issues)


@pytest.mark.parametrize("broken_prefix", [b"(broken\n", b"<not-hex\n"])
def test_resync_does_not_exclude_unconfirmed_string_or_hex_tail(broken_prefix: bytes) -> None:
    source = b"1 0 obj << /A " + broken_prefix + b"4 0 obj << /Type /Page >> endobj\n"

    graph = parse_pdf(source)

    assert any(obj.orphan and obj.number == 4 for obj in graph.objects)


def test_resync_scans_from_earliest_mixed_damage_trigger() -> None:
    source = b"1 0 obj <<>>\n4 0 obj << /Type /Page >> endobj\nstream "

    graph = parse_pdf(source)

    assert any(obj.orphan and obj.number == 4 for obj in graph.objects)


def test_unmatched_stream_uses_tail_marker_not_file_start_for_scan_cap() -> None:
    prefix = b"%" + b"A" * (17 * 1024 * 1024) + b"\n"
    source = prefix + b"1 0 obj <<>> stream 4 0 obj << /Type /Page >> endobj\n"

    graph = parse_pdf(source)

    assert any(obj.orphan and obj.number == 4 for obj in graph.objects)


def test_resync_rejects_invalid_hex_scalar_object() -> None:
    source = b"1 0 obj << /Length 999 >>\nstream\nunterminated\n4 0 obj <nothex> endobj\n"

    graph = parse_pdf(source)

    assert not any(obj.orphan and obj.number == 4 for obj in graph.objects)


def test_literal_closing_exactly_at_scan_cap_remains_a_normal_object() -> None:
    literal = b"(" + b"A" * (1_048_576 - 2) + b")"

    graph = parse_pdf(b"1 0 obj " + literal + b" endobj")

    assert len(graph.objects) == 1
    assert graph.objects[0].number == 1 and not graph.objects[0].orphan


def test_stream_fallback_candidate_bound_exhaustion_keeps_payload_opaque():
    rejected_candidates = b"\nendstreamX" * 127
    data = (
        b"1 0 obj << /Other 1 >>\nstream\npayload\n"
        b"endstream\nendobj\nxref\n99 0 obj <<>> endobj\n"
        + rejected_candidates
        + b"\nendstream\nendobj"
    )

    graph = parse_pdf(data)

    assert 99 not in {obj.number for obj in graph.objects}
    assert any(issue.category == "unmatched_stream" for issue in graph.issues)


def test_stream_fallback_scan_range_exhaustion_keeps_payload_opaque():
    data = (
        b"1 0 obj << /Other 1 >>\nstream\npayload\n"
        b"endstream\nendobj\nxref\n99 0 obj <<>> endobj\n"
        + b"A" * 16_777_216
        + b"\nendstream\nendobj"
    )

    graph = parse_pdf(data)

    assert 99 not in {obj.number for obj in graph.objects}
    assert any(issue.category == "unmatched_stream" for issue in graph.issues)


def test_nested_dictionary_length_is_not_used_as_stream_length():
    data = b"1 0 obj << /Nested << /Length 3 >> >>\nstream\nabcdef\nendstream\nendobj"

    graph = parse_pdf(data)

    stream = graph.objects[0].stream
    assert stream is not None and stream.data_end_offset - stream.data_offset == 6


def test_top_level_length_after_nested_dictionary_keeps_fake_boundary_opaque():
    payload = b"abc\nendstream\nendobj\n99 0 obj <<>> endobj"
    data = (
        b"1 0 obj << /Nested << /Length 3 >> /Length "
        + str(len(payload)).encode()
        + b" >>\nstream\n"
        + payload
        + b"\nendstream\nendobj"
    )

    graph = parse_pdf(data)

    assert 99 not in {obj.number for obj in graph.objects}


def test_indirect_length_cannot_select_a_fake_stream_boundary():
    payload = b"123456789\nendstream\nendobj\n99 0 obj <<>> endobj\nmore"
    data = (
        b"1 0 obj << /Length 9 0 R >>\nstream\n"
        + payload
        + b"\nendstream\nendobj"
    )

    graph = parse_pdf(data)

    assert 99 not in {obj.number for obj in graph.objects}
    assert graph.objects[0].stream is not None
    assert graph.objects[0].stream.decoded == payload


def test_comment_separated_indirect_length_cannot_select_a_fake_boundary():
    payload = b"123456789\nendstream\nendobj\n99 0 obj <<>> endobj\nmore"
    data = (
        b"1 0 obj << /Length 9 % generation follows\n0 % reference marker follows\nR >>\nstream\n"
        + payload
        + b"\nendstream\nendobj"
    )

    graph = parse_pdf(data)

    assert 99 not in {obj.number for obj in graph.objects}
    assert graph.objects[0].stream is not None
    assert graph.objects[0].stream.decoded == payload


def test_missing_stream_length_and_crlf_stream_eol_are_bounded_and_valid():
    data = minimal_pdf(stream_payload=b"BT (x) Tj ET", eol=b"\r\n").replace(b"/Length 13", b"/Other 1")

    graph = parse_pdf(data)

    assert len(graph.objects) == 4
    assert graph.objects[-1].stream is not None and graph.objects[-1].stream.valid


def test_literal_only_pdf_header_is_penalized():
    evidence = detect_pdf(b"%PDF-1.7\njust text\n%%EOF\n")

    assert evidence.file_type is FileType.PDF
    assert evidence.score == 0.0
    assert any(item.code == "pdf.literal_header_only" for item in evidence.conflicts)


def test_classic_xref_and_startxref_are_validated_against_object_offsets():
    data = minimal_pdf()
    graph = parse_pdf(data)

    assert graph.startxref_valid
    assert graph.xref_entries
    assert all(entry.matches_object is True for entry in graph.xref_entries if entry.in_use)

    damaged = data.replace(b"0000000009 00000 n", b"0000000008 00000 n", 1)
    damaged_graph = parse_pdf(damaged)
    assert any(issue.category == "xref_mismatch" for issue in damaged_graph.issues)
    assert not any(item.code == "pdf.xref" for item in detect_pdf(damaged).evidence)


def test_cr_only_line_endings_keep_classic_xref_and_startxref_diagnostics():
    data = minimal_pdf(eol=b"\r")

    graph = parse_pdf(data)

    assert graph.startxref_valid and graph.xref_entries and graph.trailer


def test_valid_xref_and_trailer_are_scored_as_one_combined_evidence():
    evidence = detect_pdf(minimal_pdf())

    assert any(item.code == "pdf.xref" and item.weight == 0.20 for item in evidence.evidence)


def test_unmatched_stream_and_impossible_object_syntax_are_diagnosed():
    graph = parse_pdf(b"1 0 obj << /Length 3 >>\nstream\nabc")

    assert any(issue.category == "unmatched_stream" for issue in graph.issues)
    assert any(issue.category == "impossible_object" for issue in graph.issues)


def test_xref_stream_entries_are_parsed_and_startxref_validated():
    # Object 1 is a /Type /XRef stream. Entry format W=[1,4,2]: type 1, offset, generation.
    payload = bytes([1]) + (9).to_bytes(4, "big") + (0).to_bytes(2, "big")
    data = (
        b"%PDF-1.7\n1 0 obj << /Type /XRef /Size 2 /W [1 4 2] /Index [0 1] /Length "
        + str(len(payload)).encode()
        + b" >>\nstream\n"
        + payload
        + b"\nendstream\nendobj\nstartxref\n9\n%%EOF"
    )

    graph = parse_pdf(data)

    assert graph.startxref_valid
    assert graph.xref_entries and graph.xref_entries[0].number == 0
    assert any(issue.category == "xref_mismatch" for issue in graph.issues)


def test_xref_stream_w_zero_defaults_to_in_use_type_one():
    payload = (9).to_bytes(4, "big") + (0).to_bytes(2, "big")
    data = (
        b"1 0 obj << /Type /XRef /Size 2 /W [0 4 2] /Length 6 >>\nstream\n"
        + payload
        + b"\nendstream\nendobj\nstartxref\n0\n%%EOF"
    )

    graph = parse_pdf(data)

    assert graph.xref_entries and graph.xref_entries[0].in_use


def test_xref_stream_type_two_links_to_object_stream_member():
    object_stream = b"10 0 obj << /Type /ObjStm /N 1 /First 4 /Length 8 >>\nstream\n5 0 <<>>\nendstream\nendobj\n"
    xref_offset = len(object_stream)
    payload = bytes([2]) + (10).to_bytes(4, "big") + (0).to_bytes(2, "big")
    data = (
        object_stream
        + b"20 0 obj << /Type /XRef /Size 21 /W [1 4 2] /Index [5 1] /Length 7 >>\nstream\n"
        + payload
        + b"\nendstream\nendobj\nstartxref\n"
        + str(xref_offset).encode()
        + b"\n%%EOF"
    )

    graph = parse_pdf(data)

    entry = next(entry for entry in graph.xref_entries if entry.number == 5)
    assert entry.compressed and entry.object_stream_number == 10 and entry.matches_object is True
    assert any(item.code == "pdf.xref" for item in detect_pdf(data).evidence)


def test_xref_stream_type_two_missing_linkage_cannot_earn_xref_evidence():
    object_stream = b"10 0 obj << /Type /ObjStm /N 1 /First 4 /Length 8 >>\nstream\n5 0 <<>>\nendstream\nendobj\n"
    xref_offset = len(object_stream)
    payload = bytes([2]) + (11).to_bytes(4, "big") + (0).to_bytes(2, "big")
    data = (
        object_stream
        + b"20 0 obj << /Type /XRef /Size 21 /W [1 4 2] /Index [5 1] /Length 7 >>\nstream\n"
        + payload
        + b"\nendstream\nendobj\nstartxref\n"
        + str(xref_offset).encode()
        + b"\n%%EOF"
    )

    graph = parse_pdf(data)

    entry = next(entry for entry in graph.xref_entries if entry.number == 5)
    assert entry.compressed and entry.matches_object is False
    assert not any(item.code == "pdf.xref" for item in detect_pdf(data).evidence)


def test_xref_stream_index_expansion_has_one_global_budget():
    pairs = b" ".join(b"0 4096" for _ in range(4))
    data = (
        b"20 0 obj << /Type /XRef /Size 1 /W [0 0 0] /Index ["
        + pairs
        + b"] /Length 0 >>\nstream\n\nendstream\nendobj\nstartxref\n0\n%%EOF"
    )

    graph = parse_pdf(data)

    assert len(graph.xref_entries) <= 4096
    assert len(graph.issues) <= 64
    assert any(issue.category == "xref_entry_bound" for issue in graph.issues)
    assert not graph.startxref_valid
    assert not any(item.code == "pdf.xref" for item in detect_pdf(data).evidence)


def test_xref_stream_zero_count_index_pairs_share_the_work_budget():
    pairs = b" ".join(b"0 0" for _ in range(5000))
    data = (
        b"20 0 obj << /Type /XRef /Size 1 /W [0 0 0] /Index ["
        + pairs
        + b"] /Length 0 >>\nstream\n\nendstream\nendobj\nstartxref\n0\n%%EOF"
    )

    graph = parse_pdf(data)

    assert not graph.xref_entries
    assert any(issue.category == "xref_entry_bound" for issue in graph.issues)


def test_duplicate_object_declarations_and_dangling_references_are_recorded():
    data = b"%PDF-1.7\n1 0 obj << /Ref 9 0 R /A 1 /A 2 >> endobj\n1 0 obj <<>> endobj\n%%EOF"

    graph = parse_pdf(data)

    assert (1, 0) in graph.duplicate_object_keys
    assert graph.dangling_references and graph.dangling_references[0].number == 9
    assert any(issue.category == "duplicate_key" for issue in graph.issues)


def test_object_stream_members_are_graph_visible_but_not_standalone():
    payload = b"5 0 << /Type /Page >>"
    import zlib
    compressed = zlib.compress(payload)
    data = (
        b"%PDF-1.7\n10 0 obj << /Type /ObjStm /N 1 /First 4 /Length "
        + str(len(compressed)).encode()
        + b" /Filter /FlateDecode >>\nstream\n"
        + compressed
        + b"\nendstream\nendobj\n%%EOF"
    )

    graph = parse_pdf(data)

    embedded = [obj for obj in graph.objects if obj.number == 5]
    assert embedded and embedded[0].container_number == 10 and not embedded[0].standalone
    assert embedded[0].decoded_offset == 4


def test_embedded_reference_keeps_physical_container_and_decoded_coordinates_separate():
    payload = b"5 0 << /Ref 6 0 R >>"
    data = (
        b"10 0 obj << /Type /ObjStm /N 1 /First 4 /Length "
        + str(len(payload)).encode()
        + b" >>\nstream\n"
        + payload
        + b"\nendstream\nendobj"
    )

    graph = parse_pdf(data)

    container = next(obj for obj in graph.objects if obj.number == 10)
    embedded = next(obj for obj in graph.objects if obj.number == 5)
    reference = embedded.references[0]
    assert (embedded.offset, embedded.end_offset) == (container.offset, container.end_offset)
    assert (reference.offset, reference.end_offset) == (container.offset, container.end_offset)
    assert reference.container_number == 10
    assert reference.decoded_offset is not None and reference.decoded_end_offset is not None


def test_duplicate_object_keys_are_recomputed_after_object_stream_expansion():
    payload = b"5 0 <<>>"
    data = (
        b"5 0 obj <<>> endobj\n"
        b"10 0 obj << /Type /ObjStm /N 1 /First 4 /Length 8 >>\nstream\n"
        + payload
        + b"\nendstream\nendobj"
    )

    graph = parse_pdf(data)

    assert (5, 0) in graph.duplicate_object_keys


def test_classic_xref_entries_retain_individual_source_offsets():
    data = minimal_pdf()

    entries = parse_pdf(data).xref_entries

    assert len({entry.source_offset for entry in entries}) == len(entries)
    assert all(data[entry.source_offset : entry.source_offset + 10].isdigit() for entry in entries)


def test_xref_mismatch_issue_range_is_bounded_to_source():
    data = minimal_pdf().replace(b"0000000009 00000 n", b"9999999999 00000 n", 1)

    mismatch = next(issue for issue in parse_pdf(data).issues if issue.category == "xref_mismatch")

    assert 0 <= mismatch.offset <= mismatch.end_offset <= len(data)


def test_only_resolved_references_count_as_graph_edges():
    data = b"1 0 obj << /A 90 0 R /B 91 0 R >> endobj"

    evidence = detect_pdf(data)

    assert not any(item.code == "pdf.references" for item in evidence.evidence)
    assert any(item.code == "pdf.no_graph_edges" for item in evidence.conflicts)


@given(st.binary(max_size=4096))
def test_arbitrary_bytes_terminate_and_score_is_bounded(data: bytes):
    graph = parse_pdf(data)
    evidence = detect_pdf(data)

    assert len(graph.tokens) <= 65_536
    assert len(graph.orphan_objects) <= 256
    assert all(0 <= obj.offset < obj.end_offset <= len(data) for obj in graph.orphan_objects)
    assert 0.0 <= evidence.score <= 1.0


def test_hostile_nesting_and_compressed_expansion_report_bounded_issues():
    nested = b"[" * 10000 + b"]" * 10000
    graph = parse_pdf(nested)
    assert len(graph.tokens) <= 65_536

    deep_object = b"1 0 obj << /A " + b"[" * 2000 + b"0" + b"]" * 2000 + b" >> endobj"
    deep_graph = parse_pdf(deep_object)
    assert len(deep_graph.objects) == 1
    assert any(issue.category == "nesting_bound" for issue in deep_graph.issues)

    token_graph = parse_pdf(b"0 " * 70000)
    assert any(issue.category == "token_bound" for issue in token_graph.issues)

    import zlib
    payload = zlib.compress(b"A" * (17 * 1024 * 1024))
    data = b"1 0 obj << /Length " + str(len(payload)).encode() + b" /Filter /FlateDecode >>\nstream\n" + payload + b"\nendstream\nendobj"
    bounded = parse_pdf(data)
    assert any(issue.category == "flate_expansion_bound" for issue in bounded.issues)


def test_five_thousand_digit_startxref_is_bounded_not_an_exception():
    graph = parse_pdf(b"%PDF-1.7\nstartxref\n" + b"9" * 5000)

    assert graph.startxref is None
    assert any(issue.category == "numeric_lexeme_bound" for issue in graph.issues)


def test_long_object_and_classic_xref_decimals_are_bounded_not_exceptions():
    long_decimal = b"9" * 5000
    data = (
        long_decimal
        + b" 0 obj <<>> endobj\nxref\n"
        + long_decimal
        + b" 1\n0000000000 00000 n\ntrailer\n<< /Size 1 >>\nstartxref\n"
        + str(5000 + len(b" 0 obj <<>> endobj\n")).encode()
    )

    graph = parse_pdf(data)

    assert any(issue.category == "numeric_lexeme_bound" for issue in graph.issues)


def test_long_object_stream_header_decimal_is_bounded_not_an_exception():
    import zlib

    embedded = b"9" * 5000 + b" 0 <<>>"
    compressed = zlib.compress(embedded)
    data = (
        b"10 0 obj << /Type /ObjStm /N 1 /First 5004 /Length "
        + str(len(compressed)).encode()
        + b" /Filter /FlateDecode >>\nstream\n"
        + compressed
        + b"\nendstream\nendobj"
    )

    graph = parse_pdf(data)

    assert not any(obj.container_number == 10 for obj in graph.objects)
    assert any(issue.category == "numeric_lexeme_bound" for issue in graph.issues)
    assert all(0 <= issue.offset <= issue.end_offset <= len(data) for issue in graph.issues)
