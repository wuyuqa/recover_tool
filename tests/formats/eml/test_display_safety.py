from __future__ import annotations

from email import policy
from email.parser import BytesParser
from io import BytesIO

from PIL import Image

from recover_tool.core.model import RecoveredArtifact, RecoveredArtifacts, RecoveredText
from recover_tool.formats.eml.canonicalize import canonical_message, validate_canonical_message
from recover_tool.formats.eml.parse import _decode_display


def test_display_decode_rejects_text_with_surrogates_before_audit_serialization():
    decoded, error = _decode_display(b"\\ud800", "unicode_escape")

    assert decoded is None
    assert error == "unicode_escape: UnicodeEncodeError"


def _jpeg_bytes() -> bytes:
    output = BytesIO()
    Image.new("RGB", (2, 1), "white").save(output, format="JPEG")
    return output.getvalue()


def test_canonical_message_is_rfc5322_utf8_base64_crlf() -> None:
    artifacts = RecoveredArtifacts(
        "你好\n正文",
        (),
        (),
        ((100, 180),),
        (RecoveredText("你好\n正文", ((100, 180),)),),
    )

    candidate = canonical_message(b"From: damaged@example.test\n\nraw", artifacts)

    assert candidate is not None
    assert b"\n" not in candidate.replace(b"\r\n", b"")
    message = BytesParser(policy=policy.default).parsebytes(candidate)
    assert message.get_content_charset() == "utf-8"
    assert message.get_payload(decode=True).decode("utf-8").replace("\r\n", "\n") == "你好\n正文\n"
    assert validate_canonical_message(candidate, artifacts)


def test_canonical_message_round_trips_source_supported_jpeg_attachment() -> None:
    jpeg = _jpeg_bytes()
    image = RecoveredArtifact("image", jpeg, "image/jpeg", ((200, 900),))
    artifacts = RecoveredArtifacts(
        "正文",
        (image,),
        (),
        ((100, 150),),
        (RecoveredText("正文", ((100, 150),)),),
    )

    candidate = canonical_message(b"Subject: damaged\n\nraw", artifacts)

    assert candidate is not None
    message = BytesParser(policy=policy.default).parsebytes(candidate)
    attachments = tuple(message.iter_attachments())
    assert len(attachments) == 1
    assert attachments[0].get_content_type() == "image/jpeg"
    assert attachments[0].get_payload(decode=True) == jpeg
    assert validate_canonical_message(candidate, artifacts)
