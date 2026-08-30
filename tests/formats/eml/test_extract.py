from __future__ import annotations

from io import BytesIO
from pathlib import Path

import pytest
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


def test_extract_eml_artifacts_recovers_verified_base64_runs_from_a_multipart_without_boundary() -> None:
    jpeg = _jpeg_bytes()
    text = b"Recovered multipart text.\r\n" * 8
    text_base64 = __import__("base64").b64encode(text)
    jpeg_base64 = __import__("base64").b64encode(jpeg)
    source = (
        b"From: sender@example.test\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: multipart/related;\r\n \r\n\r\n"
        + b"\r\n".join(text_base64[index : index + 76] for index in range(0, len(text_base64), 76))
        + b"\r\nContent-Disposition: inline; filename=photo.jpg\r\n\r\n"
        + b"\r\n".join(jpeg_base64[index : index + 76] for index in range(0, len(jpeg_base64), 76))
        + b"\r\n"
    )

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text == text.decode("utf-8")
    assert [image.data for image in artifacts.images] == [jpeg]
    assert "recovered_multipart_base64_run" in artifacts.warnings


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


def test_extract_eml_artifacts_treats_a_non_mime_root_body_as_plain_text() -> None:
    source = (
        b"From: sender@example.test\r\n"
        b"To: recipient@example.test\r\n"
        b"Subject: Traditional message\r\n\r\n"
        b"The complete body is source-visible plain text.\r\n"
    )

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text == "The complete body is source-visible plain text.\r\n"
    assert artifacts.text_source_ranges


def test_extract_eml_artifacts_recovers_strict_unlabelled_base64_text() -> None:
    encoded = __import__("base64").b64encode((b"verified encoded text\r\n" * 8))
    body = b"\r\n".join(encoded[index : index + 76] for index in range(0, len(encoded), 76))
    source = b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n" + body + b"\r\n"

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text == "verified encoded text\r\n" * 8
    assert artifacts.text_source_ranges


def test_extract_eml_artifacts_preserves_a_verified_base64_prefix_before_a_gap() -> None:
    plain = (b"verified prefix line\r\n" * 40) + (b"unrecoverable suffix\r\n" * 20)
    encoded = __import__("base64").b64encode(plain)
    lines = [encoded[index : index + 76] for index in range(0, len(encoded), 76)]
    damaged_lines = [*lines]
    damaged_lines[8] = damaged_lines[8][14:]
    source = (
        b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n"
        + b"\r\n".join(damaged_lines)
        + b"\r\n"
    )

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text.startswith("verified prefix line\r\n")
    assert "partial_base64_prefix" in artifacts.warnings
    assert "partial_base64_suffix" in artifacts.warnings
    assert artifacts.text_source_ranges


def test_extract_eml_artifacts_recovers_utf8_from_both_sides_of_a_short_base64_record() -> None:
    damaged_line_text = "甲乙丙丁戊己庚辛壬癸子丑寅卯辰巳午未申"
    plain = b"A" * (57 * 5) + damaged_line_text.encode("utf-8") + b"B" * 500
    encoded = __import__("base64").b64encode(plain)
    lines = [encoded[index : index + 76] for index in range(0, len(encoded), 76)]
    lines[5] = lines[5][:28] + lines[5][34:]
    source = (
        b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n"
        + b"\r\n".join(lines)
        + b"\r\n"
    )

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert "甲乙丙丁戊己庚" in artifacts.text
    assert "癸子丑寅卯辰巳午未申" in artifacts.text
    assert artifacts.text.index("甲乙丙丁戊己庚") < artifacts.text.index("癸子丑寅卯辰巳午未申")
    middle_ranges = [
        chunk.source_ranges
        for chunk in artifacts.text_chunks
        if "partial_base64_damaged_record" in chunk.warnings
    ]
    assert middle_ranges[0] != middle_ranges[1]
    assert "\ufffd" not in artifacts.text
    assert "partial_base64_damaged_record" in artifacts.warnings


@pytest.mark.integration
@pytest.mark.parametrize(
    ("sample_name", "expected_fragments"),
    [
        ("04_12", ("我的手机相册变得更努", "和多元。它们")),
        ("81_20", ("更多喜欢的作品。因为当我", "自由地去观察和")),
        ("86_12", ("诱人的甜点、冒着热气的咖啡，",)),
    ],
)
def test_preliminary_eml_recovers_text_inside_abnormal_base64_record(
    sample_name: str,
    expected_fragments: tuple[str, ...],
) -> None:
    sample = Path("初赛数据集/damaged") / sample_name
    if not sample.exists():
        pytest.skip("preliminary sample is unavailable")

    source = sample.read_bytes()
    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert all(fragment in artifacts.text for fragment in expected_fragments)
    assert "\ufffd" not in artifacts.text
    assert "partial_base64_damaged_record" in artifacts.warnings


def test_extract_eml_artifacts_preserves_a_verified_base64_prefix_before_a_long_damaged_record() -> None:
    plain = (b"verified prefix line\r\n" * 40) + (b"unrecoverable suffix\r\n" * 20)
    encoded = __import__("base64").b64encode(plain)
    lines = [encoded[index : index + 76] for index in range(0, len(encoded), 76)]
    damaged_lines = [*lines]
    damaged_lines[8] = damaged_lines[8] + damaged_lines[9][12:]
    del damaged_lines[9]
    source = (
        b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n"
        + b"\r\n".join(damaged_lines)
        + b"\r\n"
    )

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text.startswith("verified prefix line\r\n")
    assert "partial_base64_prefix" in artifacts.warnings
    assert "partial_base64_suffix" in artifacts.warnings


def test_extract_eml_artifacts_preserves_utf8_base64_prefix_before_an_aligned_data_gap() -> None:
    plain = (b"verified prefix line\r\n" * 40) + b"x" + ("\u4e2d\u6587\u53e5\u5b50\r\n".encode("utf-8") * 300)
    encoded = __import__("base64").b64encode(plain)
    gap_start = 1172
    damaged = encoded[:gap_start] + encoded[gap_start + 4 :]
    body = b"\r\n".join(damaged[index : index + 76] for index in range(0, len(damaged), 76))
    source = b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n" + body + b"\r\n"

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text.startswith("verified prefix line\r\n")
    assert "partial_base64_prefix" in artifacts.warnings


def test_extract_eml_artifacts_decodes_complete_unlabelled_base64_with_a_malformed_content_type() -> None:
    plain = b"verified encoded text\r\n" * 8
    encoded = __import__("base64").b64encode(plain)
    body = b"\r\n".join(encoded[index : index + 76] for index in range(0, len(encoded), 76))
    source = (
        b"From: sender@example.test\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: text/plaiharset=\"utf-8\"\r\n\r\n"
        + body
        + b"\r\n"
    )

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text == plain.decode("utf-8")


def test_extract_eml_artifacts_decodes_verified_unlabelled_quoted_printable_text() -> None:
    source = (
        b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n"
        b"A sufficiently long line is wrapped =\r\n"
        b"using quoted-printable transfer syntax =\r\n"
        b"with repeated soft breaks for verification =\r\n"
        b"before the final line.\r\n"
    )

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text == (
        "A sufficiently long line is wrapped using quoted-printable transfer syntax "
        "with repeated soft breaks for verification before the final line.\r\n"
    )
    assert "inferred_quoted_printable" in artifacts.warnings


def test_extract_eml_artifacts_recovers_qp_after_a_truncated_content_type_line() -> None:
    source = (
        b"From: sender@example.test\r\nMIME-Version: 1.0\r\n"
        b"Content-Typ=\"utf-8\"\r\n\r\n"
        b"verified quoted-printable text =\r\n"
        b"continues across repeated soft breaks =\r\n"
        b"with enough syntax evidence to prove it =\r\n"
        b"without guessing the damaged header.\r\n"
    )

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text == (
        "verified quoted-printable text continues across repeated soft breaks with enough syntax evidence to prove it "
        "without guessing the damaged header.\r\n"
    )
    assert artifacts.text_source_ranges
    assert "inferred_quoted_printable" in artifacts.warnings


def test_extract_eml_artifacts_preserves_qp_text_on_both_sides_of_one_bad_escape() -> None:
    prefix = "这是损坏转义之前可以严格验证的中文正文。" * 12
    suffix = "这是损坏转义之后可以严格验证的中文正文。" * 12
    encoded = __import__("quopri").encodestring((prefix + "罕见损坏点" + suffix).encode("utf-8"), quotetabs=True)
    damaged_offset = encoded.index(b"=E7=BD=95")
    damaged = encoded[:damaged_offset] + b"=E" + encoded[damaged_offset + 3 :]
    source = b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n" + damaged

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert prefix in artifacts.text
    assert suffix in artifacts.text
    assert "partial_quoted_printable_prefix" in artifacts.warnings
    assert "partial_quoted_printable_suffix" in artifacts.warnings
    assert len(artifacts.text_source_ranges) == 2


def test_extract_eml_artifacts_prefers_qp_segments_over_a_late_blank_line() -> None:
    prefix = "损坏前正文必须保留。" * 18
    suffix = "损坏后正文必须保留。" * 18
    encoded = __import__("quopri").encodestring((prefix + "罕见损坏点\r\n\r\n" + suffix).encode("utf-8"), quotetabs=True)
    damaged_offset = encoded.index(b"=E7=BD=95")
    damaged = encoded[:damaged_offset] + b"=E" + encoded[damaged_offset + 3 :]
    source = b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n" + damaged

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert prefix in artifacts.text
    assert suffix in artifacts.text
    assert len(artifacts.text_source_ranges) == 2


def test_extract_eml_artifacts_recovers_multiple_qp_segments_without_crossing_gaps() -> None:
    runs = (
        "前缀有效内容。" * 20,
        "中间有效内容。" * 20,
        "后缀有效内容。" * 20,
    )
    encoded = [__import__("quopri").encodestring(run.encode("utf-8"), quotetabs=True) for run in runs]
    damaged = encoded[0] + b"=Q" + encoded[1] + b"=Z" + encoded[2]
    source = b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n" + damaged

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert all(run in artifacts.text for run in runs)
    assert "\ufffd" not in artifacts.text
    assert len(artifacts.text_source_ranges) == 3
    assert "partial_quoted_printable_segment" in artifacts.warnings


def test_extract_eml_artifacts_does_not_publish_incomplete_utf8_qp_run() -> None:
    prefix = "完整前缀。" * 20
    suffix = "完整后缀。" * 20
    encoded = __import__("quopri").encodestring((prefix + "损坏点。" + suffix).encode("utf-8"), quotetabs=True)
    damaged_offset = encoded.index(b"=E6=8D=9F")
    damaged = encoded[:damaged_offset] + b"=E6=8" + encoded[damaged_offset + 9 :]
    source = b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n" + damaged

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert prefix in artifacts.text
    assert suffix in artifacts.text
    assert "\ufffd" not in artifacts.text


def test_extract_eml_artifacts_recovers_qp_body_after_a_malformed_content_header() -> None:
    body = "损坏头后的完整正文。" * 30
    encoded = __import__("quopri").encodestring(body.encode("utf-8"), quotetabs=True)
    source = (
        b"From: sender@example.test\r\nMIME-Version: 1.0\r\n"
        b"Content-Typ=\"utf-8\"\r\n\r\n\r\n"
        + encoded
    )

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text == body
    assert artifacts.text_source_ranges[0][0] > source.index(b"\r\n\r\n")


def test_extract_eml_artifacts_trims_two_incomplete_qp_tokens_before_a_gap() -> None:
    prefix = "完整前缀。" * 30
    suffix = "完整后缀。" * 30
    encoded = __import__("quopri").encodestring((prefix + "损坏" + suffix).encode("utf-8"), quotetabs=True)
    damaged_offset = encoded.index(b"=E6=8D=9F")
    damaged = encoded[:damaged_offset] + b"=E6=B4=B" + encoded[damaged_offset + 9 :]
    source = b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n" + damaged

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert prefix in artifacts.text
    assert suffix in artifacts.text


def test_extract_eml_artifacts_resynchronizes_qp_after_a_syntactically_valid_utf8_break() -> None:
    prefix = "完整前缀正文。" * 30
    suffix = "完整后缀正文。" * 30
    prefix_encoded = __import__("quopri").encodestring(prefix.encode("utf-8"), quotetabs=True)
    suffix_encoded = __import__("quopri").encodestring(suffix.encode("utf-8"), quotetabs=True)
    source = b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n" + prefix_encoded + b"=E7=9A=89C=AF" + suffix_encoded

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert prefix in artifacts.text
    assert suffix in artifacts.text
    assert "\ufffd" not in artifacts.text
    assert len(artifacts.text_source_ranges) == 2


def test_extract_eml_artifacts_trims_an_incomplete_utf8_qp_prefix_character() -> None:
    prefix = "前缀中的完整中文正文必须保留。" * 14
    suffix = "后缀中的完整中文正文必须保留。" * 14
    encoded = __import__("quopri").encodestring((prefix + "某" + suffix).encode("utf-8"), quotetabs=True)
    damaged_offset = encoded.index(b"=E6=9F=90")
    damaged = encoded[:damaged_offset] + b"=E6=7=90" + encoded[damaged_offset + 9 :]
    source = b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n" + damaged

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert prefix in artifacts.text
    assert suffix in artifacts.text
    assert len(artifacts.text_source_ranges) == 2


def test_extract_eml_artifacts_does_not_infer_quoted_printable_for_an_ordinary_text_body() -> None:
    source = (
        b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n"
        b"A = B is ordinary text, not a transfer encoding.\r\n"
    )

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text == ""


def test_extract_eml_artifacts_falls_back_to_utf8_for_unknown_declared_charset() -> None:
    source = b"Content-Type: text/plain; charset=not-a-real-charset\r\n\r\nHello \xe2\x9c\x93\r\n"

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text == "Hello \u2713\r\n"
    assert "unknown_charset_utf8_fallback" in artifacts.warnings


def test_declared_utf8_text_skips_invalid_bytes_without_publishing_replacement_characters() -> None:
    source = b"Content-Type: text/plain; charset=utf-8\r\n\r\nok\xfftail"

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert artifacts.text == "oktail"
    assert "\ufffd" not in artifacts.text
    assert "invalid_charset_bytes_skipped" in artifacts.warnings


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
def test_extract_eml_artifacts_splits_embedded_jpeg_from_unframed_run():
    import base64
    from tests.builders.jpeg import baseline_jpeg
    jpeg = baseline_jpeg(color=(20, 30, 40))
    raw = b"notes before\r\n" + jpeg
    encoded = base64.b64encode(raw)
    source = b"MIME-Version: 1.0\r\nContent-Type: multipart/related;\r\n\r\n" + b"\r\n".join(encoded[i:i+76] for i in range(0, len(encoded), 76))
    artifacts = extract_eml_artifacts(source, parse_eml(source))
    assert len(artifacts.images) == 1


def test_extract_eml_artifacts_recovers_unframed_jpeg_when_outer_content_type_is_lost():
    import base64

    jpeg = _jpeg_bytes()
    encoded = base64.b64encode(jpeg)
    lines = b"\r\n".join(encoded[index : index + 76] for index in range(0, len(encoded), 76))
    source = (
        b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"partial text transfer\r\n\r\n"
        b"Content-Disposition: inline; filename=photo.jpg\r\n"
        b"Content-ID: <photo@example.test>\r\n\r\n"
        + lines
        + b"\r\n"
    )

    artifacts = extract_eml_artifacts(source, parse_eml(source))

    assert [image.data for image in artifacts.images] == [jpeg]
    assert "recovered_unframed_base64_run" in artifacts.warnings
