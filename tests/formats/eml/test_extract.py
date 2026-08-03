from __future__ import annotations

from io import BytesIO

from PIL import Image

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
