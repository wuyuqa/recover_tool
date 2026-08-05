from __future__ import annotations

from recover_tool.formats.eml.parse import _decode_display


def test_display_decode_rejects_text_with_surrogates_before_audit_serialization():
    decoded, error = _decode_display(b"\\ud800", "unicode_escape")

    assert decoded is None
    assert error == "unicode_escape: UnicodeEncodeError"
