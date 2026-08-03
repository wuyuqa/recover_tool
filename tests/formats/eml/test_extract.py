from __future__ import annotations

from io import BytesIO

from PIL import Image

from recover_tool.formats.eml.analysis import analyze_eml_bytes
from recover_tool.formats.eml.extract import extract_eml_artifacts
from recover_tool.formats.eml.parse import parse_eml


def _jpeg_bytes() -> bytes:
    output = BytesIO()
    Image.new("RGB", (1, 1), "white").save(output, format="JPEG")
    return output.getvalue()


def _multipart_with_jpeg() -> tuple[bytes, bytes]:
    jpeg = _jpeg_bytes()
    compact = __import__("base64").b64encode(jpeg)
    encoded = b"\r\n".join(compact[index : index + 76] for index in range(0, len(compact), 76))
    return (
        b"From: sender@example.test\r\n"
        b"Content-Type: multipart/mixed; boundary=outer\r\n\r\n"
        b"--outer\r\nContent-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: quoted-printable\r\n\r\nHello=20world\r\n"
        b"--outer\r\nContent-Type: image/jpeg\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        + encoded
        + b"\r\n--outer--\r\n",
        jpeg,
    )


def test_extract_eml_artifacts_keeps_text_and_jpeg_attachment_without_container_repair() -> None:
    source, jpeg = _multipart_with_jpeg()

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert "Hello world" in artifacts.text
    assert [image.data for image in artifacts.images] == [jpeg]
    assert all(image.source_ranges for image in artifacts.images)


def test_extract_eml_artifacts_skips_invalid_transfer_payload() -> None:
    source = (
        b"Content-Type: image/jpeg\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        b"not valid base64!\r\n"
    )

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.images == ()
    assert "skipped_uncertain_transfer" in artifacts.warnings


def test_extract_eml_artifacts_skips_unknown_transfer_encoding() -> None:
    source = (
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: x-unknown\r\n\r\n"
        b"must not be exposed\r\n"
    )

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text == ""
    assert "skipped_uncertain_transfer" in artifacts.warnings


def test_extract_eml_artifacts_accepts_explicit_identity_transfer_encodings() -> None:
    for encoding in (b"7bit", b"8bit", b"binary"):
        source = (
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"Content-Transfer-Encoding: " + encoding + b"\r\n\r\n"
            b"source body\r\n"
        )

        artifacts = extract_eml_artifacts(source, parse_eml(source))

        assert artifacts.text == "source body\r\n"
        assert "skipped_uncertain_transfer" not in artifacts.warnings


def test_extract_eml_artifacts_falls_back_to_utf8_for_unknown_declared_charset() -> None:
    source = b"Content-Type: text/plain; charset=not-a-real-charset\r\n\r\nHello \xe2\x9c\x93\r\n"

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text == "Hello \u2713\r\n"
    assert "unknown_charset_utf8_fallback" in artifacts.warnings


def test_virtual_header_interpretation_counts_received_as_structural() -> None:
    source = b"From: a@test\r\n\r\nReceived: by relay\r\nX-Trace: 1\r\n\r\nhello\r\n"

    assert "header_run_after_separator" in analyze_eml_bytes(source).warnings


def test_extract_eml_artifacts_limits_text_to_four_mib() -> None:
    body = b"a" * (4 * 1024 * 1024 + 1)
    source = b"Content-Type: text/plain; charset=utf-8\r\n\r\n" + body

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert len(artifacts.text.encode("utf-8")) == 4 * 1024 * 1024
    assert "text_limit" in artifacts.warnings


def test_extract_eml_artifacts_limits_images_to_sixteen() -> None:
    jpeg = _jpeg_bytes()
    compact = __import__("base64").b64encode(jpeg)
    encoded = b"\r\n".join(compact[index : index + 76] for index in range(0, len(compact), 76))
    source = b"Content-Type: multipart/mixed; boundary=x\r\n\r\n" + b"".join(
        b"--x\r\nContent-Type: image/jpeg\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        + encoded
        + b"\r\n"
        for _ in range(17)
    ) + b"--x--\r\n"

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert len(artifacts.images) == 16
    assert "image_limit" in artifacts.warnings
