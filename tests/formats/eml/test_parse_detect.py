from __future__ import annotations

from hypothesis import given, strategies as st
import pytest

from recover_tool.core.model import FileType
from recover_tool.formats.eml import parse as eml_parse
from recover_tool.formats.eml.detect import detect_eml
from recover_tool.formats.eml.analysis import analyze_eml_bytes
from recover_tool.formats.eml.parse import header_interpretations, parse_eml
from tests.builders.eml import multipart_eml


def test_eml_without_mime_version_remains_detectable():
    data = multipart_eml().replace(b"MIME-Version: 1.0\r\n", b"")

    evidence = detect_eml(data)

    assert evidence.file_type is FileType.EML
    assert evidence.score >= 0.70


def test_identity_header_cluster_identifies_missing_separator_eml():
    damaged = (
        b"From: sender@example.test\r\n"
        b"To: recipient@example.test\r\n"
        b"Date: Tue, 01 Jan 2024 00:00:00 +0000\r\n"
        b"Subject: damaged message\r\n"
        b"Message-ID: <example@test>\r\n"
        b"body without a header separator\r\n"
    )

    evidence = detect_eml(damaged)

    assert evidence.score >= 0.70
    assert any(item.code == "eml.identity_header_cluster" for item in evidence.evidence)


def test_body_only_eml_with_rtf_like_payload_remains_detectable():
    data = (
        b"   NR   +/-  \r\n"
        b"\\par E165   Grants Receivable  1539 12   NR   +    \r\n"
        b"\\par E166   Receivables Due from Officers  1551 12   NR   +    \r\n"
    )

    evidence = detect_eml(data)

    assert evidence.score >= 0.70
    assert any(item.code == "eml.body_text_bytes" for item in evidence.evidence)


@pytest.mark.parametrize(
    "data",
    [
        b"   NR   +/-  \r\n"
        + b"\\par E165   Grants Receivable  1539 12   NR   +    \r\n" * 40,
        b"f1\\adeflang1025\\ansi\\ansicpg1252\\uc1\\adeff31507\\deff0\\stshfdbch31506\\stshfloch31506\r\n"
        + b"\\par body record\r\n" * 111,
    ],
)
def test_long_body_only_record_payloads_stay_below_confident_eml(data: bytes):
    evidence = detect_eml(data)

    assert evidence.score < 0.35
    assert not any(item.code == "eml.body_text_bytes" for item in evidence.evidence)


def test_generic_long_plain_text_does_not_become_confident_eml():
    evidence = detect_eml(
        b"This is ordinary prose with enough words to exceed the decoded text threshold, "
        b"but it has no surviving mail structure or RTF-like records."
    )

    assert evidence.score < 0.70
    assert not any(item.code == "eml.body_text_bytes" for item in evidence.evidence)


def test_single_subject_header_with_plain_prose_does_not_become_confident_eml():
    data = b"Subject: personal notes\n\n" + b"Ordinary prose without MIME semantics. " * 4

    evidence = detect_eml(data)

    assert evidence.score < 0.70
    assert not any(item.code == "eml.body_text_bytes" for item in evidence.evidence)


def test_multiple_generic_headers_with_plain_prose_do_not_become_confident_eml():
    data = (
        b"Title: weekly notes\n"
        b"Author: someone\n\n"
        b"Ordinary prose without mail semantics. " * 4
    )

    evidence = detect_eml(data)

    assert evidence.score < 0.70
    assert not any(item.code == "eml.body_text_bytes" for item in evidence.evidence)


def test_mime_labeled_plain_prose_does_not_become_confident_eml():
    data = b"Content-Type: text/plain\n\n" + b"ordinary prose " * 5

    evidence = detect_eml(data)

    assert evidence.score < 0.70
    assert not any(item.code == "eml.body_text_bytes" for item in evidence.evidence)


def test_structured_mime_identity_header_with_96_byte_body_restores_confidence():
    body = b"Ordinary message body. " * 4 + b"Text"
    data = (
        b"From: sender@example.test\n"
        b"Content-Type: text/plain\n"
        b"\n"
        + body
    )

    evidence = detect_eml(data)

    assert evidence.score >= 0.70
    assert any(item.code == "eml.body_text_bytes" for item in evidence.evidence)
    assert any(item.code == "eml.roundtrip_integrity" for item in evidence.evidence)


def test_missing_header_body_separator_is_diagnosed():
    data = multipart_eml().replace(b"\r\n\r\n", b"", 1)

    structure = parse_eml(data)

    assert "eml.missing_header_body_separator" in {issue.category for issue in structure.issues}


def test_hyphenated_boundary_token_is_not_mistaken_for_a_merged_delimiter():
    source = (
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=----=_Part_test\r\n\r\n"
        b"------=_Part_test\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
        b"------=_Part_test--\r\n"
    )

    structure = parse_eml(source)

    assert not any(issue.category == "eml.missing_header_body_separator" for issue in structure.issues)


def test_boundary_delimiter_merged_after_a_quoted_boundary_is_diagnosed():
    source = (
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=\"----=_Part_test\"------=_Part_test\r\n"
        b"Content-Type: text/plain\r\n\r\nbody\r\n"
        b"------=_Part_test--\r\n"
    )

    structure = parse_eml(source)

    assert any(issue.category == "eml.missing_header_body_separator" for issue in structure.issues)


def test_virtual_header_interpretation_detects_premature_separator() -> None:
    source = b"From: a@test\r\n\r\nReceived: by relay\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n"

    interpretations = header_interpretations(source)

    assert len(interpretations) == 2
    assert interpretations[1].body_offset > interpretations[0].body_offset
    assert b"content-type" in {field.name.lower() for field in interpretations[1].headers}
    assert "header_run_after_separator" in analyze_eml_bytes(source).warnings


def test_virtual_header_interpretation_rejects_colon_in_normal_body() -> None:
    source = b"From: a@test\r\n\r\nNote: a heading in ordinary prose\r\nstill ordinary prose\r\n"

    assert len(header_interpretations(source)) == 1


def test_header_offsets_and_source_bytes_are_preserved():
    data = b"Subject: first\r\n\tcontinued\r\n\r\nbody"

    structure = parse_eml(data)

    header = structure.headers[0]
    assert data[header.offset : header.end_offset] == b"Subject: first\r\n\tcontinued\r\n"
    assert header.name == b"Subject"
    assert header.value == b"first\r\n\tcontinued"


def test_plain_text_and_json_literals_are_not_confident_eml():
    assert detect_eml(b"From: example\nplain text\n").score < 0.35
    assert detect_eml(b'{"Content-Type": "application/json", "value": 1}').score < 0.35


def test_empty_multipart_sections_do_not_earn_coherent_parts_weight():
    data = (
        b"From: sender@example.test\nContent-Type: multipart/mixed; boundary=x\n\n"
        b"--x\nnot a part header\n--x\nstill not a header\n--x--\n"
    )

    evidence = detect_eml(data)

    assert not any(item.code == "eml.multipart_parts" for item in evidence.evidence)


def test_valid_multipart_body_lines_do_not_count_as_invalid_headers():
    evidence = detect_eml(multipart_eml())

    assert not any(item.code == "eml.invalid_header_names" for item in evidence.conflicts)


def test_isolated_from_literal_receives_exact_conflict():
    evidence = detect_eml(b"From: example\nplain text\n")

    assert any(item.code == "eml.isolated_from_literal" and item.weight == -0.25 for item in evidence.conflicts)


def test_nested_multipart_builds_children_and_malformed_order_is_conflict():
    nested = (
        b"From: sender@example.test\nContent-Type: multipart/mixed; boundary=outer\n\n"
        b"--outer\nContent-Type: multipart/alternative; boundary=inner\n\n"
        b"--inner\nContent-Type: text/plain\n\nfirst\n--inner\nContent-Type: text/html\n\nsecond\n--inner--\n"
        b"--outer--\n"
    )
    structure = parse_eml(nested)

    assert len(structure.parts[0].children) == 1
    assert len(structure.parts[0].children[0].children) == 2

    malformed = b"Content-Type: multipart/mixed; boundary=x\n\n--x--\n--x\nContent-Type: text/plain\n\nbody\n"
    malformed_structure = parse_eml(malformed)
    assert "eml.impossible_boundary_nesting" in {issue.category for issue in malformed_structure.issues}
    assert any(item.code == "eml.impossible_boundary_nesting" for item in detect_eml(malformed).conflicts)


def test_undeclared_boundary_and_invalid_base64_are_handled_conservatively():
    undeclared = b"From: sender@example.test\nSubject: test\n\n--x\nContent-Type: text/plain\n\nbody\n--x--\n"
    undeclared_structure = parse_eml(undeclared)
    assert b"x" in undeclared_structure.closed_boundaries
    assert len(undeclared_structure.parts[0].children) == 1
    assert any(item.code == "eml.multipart_boundary" for item in detect_eml(undeclared).evidence)

    invalid = b"From: sender@example.test\nContent-Transfer-Encoding: base64\n\nQU JD\n"
    assert not any(item.code == "eml.transfer_encoding" for item in detect_eml(invalid).evidence)


def test_declared_charset_failure_is_diagnosed_after_fallback():
    data = b"Content-Type: text/plain; charset=does-not-exist\n\nhello\n"
    part = parse_eml(data).parts[0]

    assert part.decoded_text == "hello\n"
    assert any(issue.category == "eml.display_decode" for issue in parse_eml(data).issues)
def test_boundary_markers_are_indexed_once_for_many_parts(monkeypatch):
    data = (
        b"Content-Type: multipart/mixed; boundary=x\n\n"
        + b"".join(b"--x\nContent-Type: text/plain\n\nbody\n" for _ in range(128))
        + b"--x--\n"
    )
    calls = 0
    original = eml_parse._discover_boundaries

    def counted(source, *args):
        nonlocal calls
        calls += 1
        return original(source, *args)

    monkeypatch.setattr(eml_parse, "_discover_boundaries", counted)

    structure = parse_eml(data)

    assert len(structure.parts[0].children) == 128
    assert calls == 1


def test_nested_coherent_leaf_parts_earn_transfer_and_parts_evidence():
    data = (
        b"From: sender@example.test\nContent-Type: multipart/mixed; boundary=outer\n\n"
        b"--outer\nContent-Type: multipart/alternative; boundary=inner\n\n"
        b"--inner\nContent-Type: text/plain\n\nplain\n"
        b"--inner\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\nQUJD\n"
        b"--inner--\n--outer--\n"
    )

    evidence = detect_eml(data)

    assert any(item.code == "eml.transfer_encoding" and item.weight == 0.15 for item in evidence.evidence)
    assert any(item.code == "eml.multipart_parts" and item.weight == 0.10 for item in evidence.evidence)


@given(st.binary(max_size=4096))
def test_arbitrary_bytes_terminate(data: bytes):
    structure = parse_eml(data)
    evidence = detect_eml(data)

    assert structure.source == data
    assert 0.0 <= evidence.score <= 1.0
