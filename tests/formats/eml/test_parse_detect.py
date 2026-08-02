from __future__ import annotations

from hypothesis import given, strategies as st

from recover_tool.core.model import FileType
from recover_tool.formats.eml.detect import detect_eml
from recover_tool.formats.eml.parse import parse_eml
from tests.builders.eml import multipart_eml


def test_eml_without_mime_version_remains_detectable():
    data = multipart_eml().replace(b"MIME-Version: 1.0\r\n", b"")

    evidence = detect_eml(data)

    assert evidence.file_type is FileType.EML
    assert evidence.score >= 0.70


def test_missing_header_body_separator_is_diagnosed():
    data = multipart_eml().replace(b"\r\n\r\n", b"", 1)

    structure = parse_eml(data)

    assert "eml.missing_header_body_separator" in {issue.category for issue in structure.issues}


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


@given(st.binary(max_size=4096))
def test_arbitrary_bytes_terminate(data: bytes):
    structure = parse_eml(data)
    evidence = detect_eml(data)

    assert structure.source == data
    assert 0.0 <= evidence.score <= 1.0
