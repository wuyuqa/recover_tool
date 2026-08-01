from recover_tool.core.model import FileType
from recover_tool.formats.pdf.detect import detect_pdf
from recover_tool.formats.pdf.parse import parse_pdf
from recover_tool.formats.pdf.tokenize import tokenize_pdf
from tests.builders.pdf import minimal_pdf

from hypothesis import given, strategies as st


def test_headerless_pdf_is_detected_from_object_graph():
    clean = minimal_pdf(text="hello")
    damaged = clean[len(b"%PDF-1.7\n") :]

    evidence = detect_pdf(damaged)

    assert evidence.file_type is FileType.PDF
    assert evidence.score >= 0.70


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
        b"%PDF-1.7\n1 0 obj << /Type /XRef /Size 2 /W [1 4 2] /Length "
        + str(len(payload)).encode()
        + b" >>\nstream\n"
        + payload
        + b"\nendstream\nendobj\nstartxref\n9\n%%EOF"
    )

    graph = parse_pdf(data)

    assert graph.startxref_valid
    assert graph.xref_entries and graph.xref_entries[0].number == 0
    assert any(issue.category == "xref_mismatch" for issue in graph.issues)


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


@given(st.binary(max_size=4096))
def test_arbitrary_bytes_terminate_and_score_is_bounded(data: bytes):
    graph = parse_pdf(data)
    evidence = detect_pdf(data)

    assert len(graph.tokens) <= 65_536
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
