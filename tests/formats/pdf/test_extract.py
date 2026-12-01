from __future__ import annotations

import zlib
import base64
from io import BytesIO
from pathlib import Path

import pytest
from PIL import Image
from recover_tool.formats.pdf.extract import extract_pdf_artifacts
from recover_tool.formats.pdf.extract import _decode_pdf_image


def test_decode_pdf_image_flate_rgb_returns_png():
    import zlib

    raw = bytes((255, 0, 0, 0, 255, 0))
    payload = zlib.compress(raw)
    decoded, media_type = _decode_pdf_image(payload, width=2, height=1, bits=8, colorspace=b"DeviceRGB", filters=(b"FlateDecode",))
    assert media_type == "image/png"
    assert decoded.startswith(b"\x89PNG\r\n\x1a\n")
from recover_tool.formats.pdf.parse import parse_pdf
from tests.builders.jpeg import baseline_jpeg


def _pdf_with_resources(
    content: bytes,
    resources: bytes,
    *extra_objects: bytes,
) -> bytes:
    objects = (
        b"1 0 obj << /Type /Page /MediaBox [0 0 72 72] /Contents 2 0 R "
        b"/Resources "
        + resources
        + b" >> endobj\n",
        b"2 0 obj << /Length "
        + str(len(content)).encode("ascii")
        + b" >>\nstream\n"
        + content
        + b"\nendstream\nendobj\n",
        *extra_objects,
    )
    return b"%PDF-1.7\n" + b"".join(objects)


def _pdf_with_image(jpeg: bytes, image_filter: bytes | None) -> bytes:
    filter_entry = b"" if image_filter is None else b" /Filter " + image_filter
    image = (
        b"3 0 obj << /Type /XObject /Subtype /Image /Width 16 /Height 16 "
        b"/ColorSpace /DeviceRGB /BitsPerComponent 8"
        + filter_entry
        + b" /Length "
        + str(len(jpeg)).encode("ascii")
        + b" >>\nstream\n"
        + jpeg
        + b"\nendstream\nendobj\n"
    )
    return _pdf_with_resources(
        b"/Im0 Do",
        b"<< /XObject << /Im0 3 0 R >> >>",
        image,
    )


def test_extract_pdf_text_from_verified_page_content() -> None:
    content = b"BT /F1 12 Tf (Hello\\040) Tj [<576f> 20 (rld)] TJ ET"
    source = _pdf_with_resources(
        content,
        b"<< /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>",
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert "Hello" in artifacts.text
    assert "World" in artifacts.text
    assert artifacts.text_source_ranges
    assert all(source[start:end] == content for start, end in artifacts.text_source_ranges)


def test_pdf_text_preserves_line_feed_operators() -> None:
    content = b"BT /F1 12 Tf 10 20 Tm (first) Tj T* (second) Tj T* ET"
    source = _pdf_with_resources(
        content,
        b"<< /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>",
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.text == "first\nsecond\n"


def test_pdf_text_preserves_page_boundaries_without_header_exclusions() -> None:
    import pikepdf

    buffer = BytesIO()
    with pikepdf.Pdf.new() as pdf:
        font = pdf.make_indirect(
            pikepdf.Dictionary(Type=pikepdf.Name.Font, Subtype=pikepdf.Name.Type1, BaseFont=pikepdf.Name.Helvetica)
        )
        for value in (b"first", b"second"):
            page = pdf.add_blank_page(page_size=(72, 72))
            page.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=font))
            page.Contents = pdf.make_stream(b"BT /F1 12 Tf (" + value + b") Tj ET")
        pdf.save(buffer)

    artifacts = extract_pdf_artifacts(buffer.getvalue(), parse_pdf(buffer.getvalue()))

    assert artifacts.text == "first\nsecond"


def test_extract_pdf_jpeg_xobject_without_publishable_container() -> None:
    jpeg = baseline_jpeg()
    source = _pdf_with_image(jpeg, b"/DCTDecode")

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert len(artifacts.images) == 1
    assert artifacts.images[0].data == jpeg
    assert artifacts.images[0].data.startswith(b"\xff\xd8")
    assert artifacts.images[0].data.endswith(b"\xff\xd9")
    assert artifacts.images[0].source_ranges
    start, end = artifacts.images[0].source_ranges[0]
    assert source[start:end] == jpeg


def test_unfiltered_verified_jpeg_xobject_is_losslessly_passed_through() -> None:
    jpeg = baseline_jpeg(color=(60, 70, 80))
    source = _pdf_with_image(jpeg, None)

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert [image.data for image in artifacts.images] == [jpeg]


def test_unknown_filter_or_ambiguous_stream_is_skipped_not_guessed() -> None:
    source = _pdf_with_image(baseline_jpeg(), b"/UnknownDecode")

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.images == ()
    assert any("unsupported_image_filter" in warning for warning in artifacts.warnings)


def test_ambiguous_jpeg_xobject_rejected_by_page_eligibility_warns() -> None:
    jpeg = baseline_jpeg()
    image = (
        b"3 0 obj << /Type /XObject /Subtype /Image /Width 16 /Height 16 "
        b"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length "
        + str(len(jpeg)).encode("ascii")
        + b" >>\nstream\n"
        + jpeg
        + b"\nendstream\nendobj\n"
    )
    source = _pdf_with_resources(
        b"/Im0 Do",
        b"<< /XObject << /Im0 3 0 R >> >>",
        image,
        image,
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.images == ()
    assert "ambiguous_image_stream" in artifacts.warnings


def test_undecodable_content_rejected_by_page_eligibility_warns() -> None:
    source = _pdf_with_resources(b"not-flate-data", b"<<>>").replace(
        b"2 0 obj << /Length ",
        b"2 0 obj << /Filter /FlateDecode /Length ",
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.text == ""
    assert artifacts.images == ()
    assert "undecodable_content_stream" in artifacts.warnings


def _pdf_with_nested_image(
    jpeg: bytes,
    *,
    image_filter: bytes,
    duplicate_image: bool = False,
) -> bytes:
    form_payload = b"/Im0 Do"
    form = (
        b"3 0 obj << /Type /XObject /Subtype /Form "
        b"/Resources << /XObject << /Self 3 0 R /Im0 4 0 R >> >> /Length "
        + str(len(form_payload)).encode("ascii")
        + b" >>\nstream\n"
        + form_payload
        + b"\nendstream\nendobj\n"
    )
    image = (
        b"4 0 obj << /Type /XObject /Subtype /Image /Width 16 /Height 16 "
        b"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter "
        + image_filter
        + b" /Length "
        + str(len(jpeg)).encode("ascii")
        + b" >>\nstream\n"
        + jpeg
        + b"\nendstream\nendobj\n"
    )
    images = (image, image) if duplicate_image else (image,)
    return _pdf_with_resources(
        b"/Fm0 Do",
        b"<< /XObject << /Fm0 3 0 R >> >>",
        form,
        *images,
    )


def test_ambiguous_jpeg_nested_under_form_warns_without_artifact() -> None:
    source = _pdf_with_nested_image(
        baseline_jpeg(),
        image_filter=b"/DCTDecode",
        duplicate_image=True,
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.images == ()
    assert "ambiguous_image_stream" in artifacts.warnings


def test_unsupported_jpeg_nested_under_ineligible_form_warns() -> None:
    source = _pdf_with_nested_image(
        baseline_jpeg(),
        image_filter=b"/UnknownDecode",
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.images == ()
    assert "unsupported_image_filter" in artifacts.warnings


def test_invalid_form_stream_warns_before_nested_traversal_stops() -> None:
    form = b"3 0 obj << /Type /XObject /Subtype /Form /BBox [0 0 10 10] >> endobj\n"
    source = _pdf_with_resources(
        b"/Fm0 Do",
        b"<< /XObject << /Fm0 3 0 R >> >>",
        form,
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.images == ()
    assert artifacts.warnings == ("ambiguous_form_stream",)


def test_unsupported_form_filter_warns_before_nested_traversal_stops() -> None:
    payload = b"/Im0 Do"
    form = (
        b"3 0 obj << /Type /XObject /Subtype /Form /BBox [0 0 10 10] "
        b"/Filter /UnknownDecode /Length "
        + str(len(payload)).encode("ascii")
        + b" >>\nstream\n"
        + payload
        + b"\nendstream\nendobj\n"
    )
    source = _pdf_with_resources(
        b"/Fm0 Do",
        b"<< /XObject << /Fm0 3 0 R >> >>",
        form,
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.images == ()
    assert artifacts.warnings == ("unsupported_form_filter",)


def _pdf_with_invalid_form_and_nested_image(
    form_payload: bytes,
    *,
    form_filter: bytes = b"",
) -> bytes:
    jpeg = baseline_jpeg()
    form = (
        b"3 0 obj << /Type /XObject /Subtype /Form /BBox [0 0 10 10] "
        b"/Resources << /XObject << /Im0 4 0 R >> >>"
        + form_filter
        + b" /Length "
        + str(len(form_payload)).encode("ascii")
        + b" >>\nstream\n"
        + form_payload
        + b"\nendstream\nendobj\n"
    )
    image = (
        b"4 0 obj << /Type /XObject /Subtype /Image /Width 16 /Height 16 "
        b"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length "
        + str(len(jpeg)).encode("ascii")
        + b" >>\nstream\n"
        + jpeg
        + b"\nendstream\nendobj\n"
    )
    return _pdf_with_resources(
        b"/Fm0 Do",
        b"<< /XObject << /Fm0 3 0 R >> >>",
        form,
        image,
    )


def test_corrupt_supported_flate_form_warns_without_promoting_nested_image() -> None:
    source = _pdf_with_invalid_form_and_nested_image(
        b"not-flate-data",
        form_filter=b" /Filter /FlateDecode",
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.images == ()
    assert artifacts.warnings == ("undecodable_form_stream",)


def test_truncated_flate_form_warns_without_promoting_nested_image() -> None:
    truncated = zlib.compress(b"/Im0 Do")[:-1]
    source = _pdf_with_invalid_form_and_nested_image(
        truncated,
        form_filter=b" /Filter /FlateDecode",
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.images == ()
    assert artifacts.warnings == ("undecodable_form_stream",)


def test_flate_form_with_trailing_data_warns_without_promoting_nested_image() -> None:
    payload = zlib.compress(b"/Im0 Do") + b"trailing"
    source = _pdf_with_invalid_form_and_nested_image(
        payload,
        form_filter=b" /Filter /FlateDecode",
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.images == ()
    assert artifacts.warnings == ("undecodable_form_stream",)


def test_invalid_decoded_form_warns_without_promoting_nested_image() -> None:
    invalid_content = zlib.compress(b"(")
    source = _pdf_with_invalid_form_and_nested_image(
        invalid_content,
        form_filter=b" /Filter /FlateDecode",
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.images == ()
    assert artifacts.warnings == ("invalid_form_stream",)


def test_unbalanced_array_form_warns_without_promoting_nested_image() -> None:
    source = _pdf_with_invalid_form_and_nested_image(
        zlib.compress(b"["),
        form_filter=b" /Filter /FlateDecode",
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.images == ()
    assert artifacts.warnings == ("invalid_form_stream",)


def test_dct_stream_with_trailing_bytes_extracts_the_decodable_source_payload() -> None:
    jpeg = baseline_jpeg()
    source = _pdf_with_image(jpeg + b"trailing", b"/DCTDecode")

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert [artifact.data for artifact in artifacts.images] == [jpeg]
    start, end = artifacts.images[0].source_ranges[0]
    assert source[start:end] == jpeg
    assert end - start == len(jpeg)


def test_extract_ascii85_dct_jpeg_with_missing_eoi_repairs_only_container_tail() -> None:
    jpeg = baseline_jpeg()[:-2]
    encoded = base64.a85encode(jpeg, adobe=True)
    source = _pdf_with_image(encoded, b"[/ASCII85Decode /DCTDecode]")

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert len(artifacts.images) == 1
    assert artifacts.images[0].data == jpeg + b"\xff\xd9"
    assert artifacts.images[0].source_ranges
    start, end = artifacts.images[0].source_ranges[0]
    assert source[start:end] == encoded
    assert "jpeg.eoi_repaired" in artifacts.warnings


def test_extracts_substantial_ascii85_dct_prefix_up_to_first_corrupt_group() -> None:
    buffer = BytesIO()
    Image.effect_noise((256, 256), 80).convert("RGB").save(buffer, format="JPEG", quality=90)
    jpeg = buffer.getvalue()
    encoded = bytearray(base64.a85encode(jpeg, adobe=True))
    # A five-character group whose base-85 value exceeds uint32 is a proven
    # corruption point. All preceding bytes remain source-derived.
    groups: list[int] = []
    cursor = 2  # Adobe ASCII85 opening delimiter.
    pending = 0
    while cursor < len(encoded) - 2:
        if encoded[cursor] == ord("z"):
            cursor += 1
            continue
        if pending == 0:
            groups.append(cursor)
        pending = (pending + 1) % 5
        cursor += 1
    offset = groups[len(groups) // 2]
    encoded[offset : offset + 5] = b"sT!tS"
    source = _pdf_with_image(bytes(encoded), b"[/ASCII85Decode /DCTDecode]").replace(
        b"/Width 16 /Height 16", b"/Width 256 /Height 256"
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert len(artifacts.images) == 1
    assert artifacts.images[0].data.startswith(b"\xff\xd8")
    assert artifacts.images[0].data.endswith(b"\xff\xd9")
    assert len(artifacts.images[0].data) < len(jpeg)
    start, end = artifacts.images[0].source_ranges[0]
    assert source[start:end] == bytes(encoded[: end - start])
    assert "jpeg.partial_ascii85_prefix" in artifacts.warnings


@pytest.mark.parametrize("orphan", [False, True])
def test_reserved_jpeg_marker_before_ascii85_failure_keeps_source_pixels(orphan: bool) -> None:
    from random import Random

    buffer = BytesIO()
    Image.frombytes("RGB", (96, 96), Random(17).randbytes(96 * 96 * 3)).save(buffer, "JPEG")
    original = buffer.getvalue()
    cut = (len(original) // 8) * 4
    assert original[cut - 1] != 0xFF
    encoded_prefix = base64.a85encode(original[:cut])
    # A syntactically valid ASCII85 group puts a reserved marker in the JPEG
    # scan. The next group is invalid even at the ASCII85 layer.
    stream = b"<~" + encoded_prefix + base64.a85encode(b"\xff\x5e\x4a\x7e") + b"v!!!!~>"
    source = _pdf_with_image(stream, b"[/ASCII85Decode /DCTDecode]").replace(
        b"/Width 16 /Height 16", b"/Width 96 /Height 96"
    )
    if orphan:
        source = source.replace(b"3 0 obj << /Type /XObject", b"broken << /Type /XObject")

    result = extract_pdf_artifacts(source, parse_pdf(source))

    assert len(result.images) == 1
    image = result.images[0]
    assert image.data == original[:cut] + b"\xff\xd9"
    start, end = image.source_ranges[0]
    assert source[start:end] == b"<~" + encoded_prefix
    assert "jpeg.partial_ascii85_prefix" in result.warnings
    with Image.open(BytesIO(original)) as expected, Image.open(BytesIO(image.data)) as recovered:
        assert recovered.size == expected.size
        assert recovered.crop((0, 0, 96, 16)).tobytes() == expected.crop((0, 0, 96, 16)).tobytes()


@pytest.mark.integration
def test_preliminary_03_recovers_dct_without_gray_tail_or_color_band() -> None:
    import re

    from recover_tool.formats.pdf.extract import (
        _ORPHAN_ASCII85_DCT_STREAM,
        _jpeg_row_discontinuity,
        _validated_ascii85_jpeg_prefix,
    )

    sample = Path("初赛数据集/damaged/03_20")
    if not sample.is_file():
        pytest.skip("preliminary competition dataset is unavailable")
    source = sample.read_bytes()
    match = next(
        match for match in _ORPHAN_ASCII85_DCT_STREAM.finditer(source)
        if match.end() == 13056415
    )
    length = int(re.search(rb"/Length\s+(\d+)\b", match.group("dictionary")).group(1))
    result = _validated_ascii85_jpeg_prefix(source[match.end():match.end() + length])
    assert result is not None

    with Image.open(BytesIO(result[0])) as image:
        image.load()
        tail = image.convert("RGB").crop((0, image.height // 2, image.width, image.height))
        assert tail.getextrema() != ((128, 128), (128, 128), (128, 128))
        assert _jpeg_row_discontinuity(result[0])[0] < 30.0


@pytest.mark.parametrize("damaged_object_header", [False, True])
def test_extracts_ascii85_dct_after_unique_single_symbol_resync(
    damaged_object_header: bool,
) -> None:
    buffer = BytesIO()
    Image.effect_noise((256, 256), 80).convert("RGB").save(
        buffer,
        format="JPEG",
        quality=90,
    )
    jpeg = buffer.getvalue()
    encoded = base64.a85encode(jpeg, adobe=False)
    insertion = None
    group_starts = []
    pending = 0
    for offset, byte in enumerate(encoded):
        if byte == ord("z") and pending == 0:
            continue
        if pending == 0:
            group_starts.append(offset)
        pending = (pending + 1) % 5
    for offset in group_starts[len(group_starts) // 3 :]:
        group = b"s" + encoded[offset : offset + 4]
        value = 0
        for byte in group:
            value = value * 85 + byte - 33
        if value > 0xFFFFFFFF:
            insertion = offset
            break
    assert insertion is not None
    damaged = encoded[:insertion] + b"s" + encoded[insertion:] + b"~>"
    source = _pdf_with_image(damaged, b"[/ASCII85Decode /DCTDecode]").replace(
        b"/Width 16 /Height 16",
        b"/Width 256 /Height 256",
    )
    if damaged_object_header:
        source = source.replace(b"3 0 obj ", b"corrupted-object-prefix ")

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert [artifact.data for artifact in artifacts.images] == [jpeg]
    stream_start = source.index(damaged)
    assert artifacts.images[0].source_ranges == (
        (stream_start, stream_start + insertion),
        (stream_start + insertion + 1, stream_start + len(damaged)),
    )
    assert "pdf.ascii85_single_symbol_resync" in artifacts.warnings


def test_extract_pdf_text_uses_tounicode_cmap_for_custom_font_codes() -> None:
    cmap = (
        b"/CIDInit /ProcSet findresource begin\n"
        b"12 dict begin begincmap\n"
        b"/CMapName /Test def\n"
        b"/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n"
        b"1 begincodespacerange <00> <FF> endcodespacerange\n"
        b"2 beginbfchar <01> <4F60> <02> <597D> endbfchar\n"
        b"endcmap end end\n"
    )
    content = b"BT /F1 12 Tf (\001\002) Tj ET"
    cmap_object = (
        b"4 0 obj << /Length "
        + str(len(cmap)).encode("ascii")
        + b" >>\nstream\n"
        + cmap
        + b"\nendstream\nendobj\n"
    )
    source = _pdf_with_resources(
        content,
        b"<< /Font << /F1 << /Type /Font /Subtype /TrueType "
        b"/BaseFont /Test /ToUnicode 4 0 R >> >> >>",
        cmap_object,
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.text == "\u4f60\u597d"


def test_extract_pdf_text_repairs_strict_utf8_read_as_latin1() -> None:
    expected = "\u4e5f\u8bb8\u8fd9\u5c31\u662f\u5927\u81ea\u7136\u7684\u9b54\u529b"
    content = b"BT /F1 12 Tf (" + expected.encode("utf-8") + b") Tj ET"
    source = _pdf_with_resources(
        content,
        b"<< /Font << /F1 << /Type /Font /Subtype /TrueType /BaseFont /SimHei >> >> >>",
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.text == expected


@pytest.mark.integration
def test_preliminary_03_recovers_missing_tounicode_from_embedded_font() -> None:
    sample = Path("初赛数据集/damaged/03_20")
    system_font = Path(r"C:\Windows\Fonts\simhei.ttf")
    if not sample.exists() or not system_font.exists():
        pytest.skip("preliminary sample or matching system font is unavailable")

    source = sample.read_bytes()
    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.text
    assert not any(0x7F <= ord(character) <= 0x9F for character in artifacts.text)
    assert "也许这就是大自然的魔力" in artifacts.text


def _pdf_with_unlinked_valid_and_truncated_dct() -> bytes:
    valid_jpeg = baseline_jpeg(color=(15, 25, 35))
    valid_image_payload = b"parser-boundary" + valid_jpeg + b"residue"
    truncated_image_payload = baseline_jpeg(color=(45, 55, 65))[:-2]

    def image_object(number: int, payload: bytes) -> bytes:
        return (
            str(number).encode("ascii")
            + b" 0 obj << /Type /XObject /Subtype /Image /Width 16 /Height 16 "
            b"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length "
            + str(len(payload)).encode("ascii")
            + b" >>\nstream\n"
            + payload
            + b"\nendstream\nendobj\n"
        )

    return _pdf_with_resources(
        b"BT /F1 12 Tf (page) Tj ET",
        b"<< /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>",
        image_object(3, valid_image_payload),
        image_object(4, truncated_image_payload),
    )


def test_extracts_valid_unlinked_dct_stream_without_publishing_invalid_payload() -> None:
    source = _pdf_with_unlinked_valid_and_truncated_dct()

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert len(artifacts.images) == 2
    assert artifacts.images[0].data.startswith(b"\xff\xd8")
    start, end = artifacts.images[0].source_ranges[0]
    assert source[start:end] == artifacts.images[0].data
    assert end - start == len(artifacts.images[0].data)
    assert "jpeg.eoi_repaired" in artifacts.warnings


def test_dct_image_with_unsupported_metadata_has_an_object_qualified_warning() -> None:
    source = _pdf_with_image(baseline_jpeg(), b"/DCTDecode").replace(
        b"/BitsPerComponent 8",
        b"/BitsPerComponent 16",
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.images == ()
    assert artifacts.warnings == ("invalid_image_stream:3 0",)


def test_text_without_active_usable_font_is_not_extracted() -> None:
    source = _pdf_with_resources(b"BT (untrusted) Tj ET", b"<<>>")

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.text == ""


def test_out_of_range_octal_escape_is_skipped_not_raised() -> None:
    source = _pdf_with_resources(
        b"BT /F1 12 Tf (bad\\777escape) Tj ET",
        b"<< /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>",
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert artifacts.text == ""
    assert "invalid_content_stream" in artifacts.warnings


def test_extracts_complete_unlinked_image_xobject_with_provenance() -> None:
    jpeg = baseline_jpeg(color=(15, 25, 35))
    image = (
        b"3 0 obj << /Type /XObject /Subtype /Image /Width 16 /Height 16 "
        b"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length "
        + str(len(jpeg)).encode("ascii")
        + b" >>\nstream\n"
        + jpeg
        + b"\nendstream\nendobj\n"
    )
    source = _pdf_with_resources(b"BT /F1 12 Tf (page) Tj ET", b"<< /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>", image)

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert [artifact.data for artifact in artifacts.images] == [jpeg]
    assert artifacts.images[0].source_ranges
    assert "unlinked_image_xobject:3 0" in artifacts.warnings


def test_extracts_complete_ascii85_dct_image_when_object_header_is_damaged() -> None:
    jpeg = baseline_jpeg(color=(105, 115, 125))
    encoded = base64.a85encode(jpeg, adobe=True)
    # The image dictionary and bounded stream survive, but its ``N 0 obj``
    # prefix is gone, so the regular object graph cannot own this image.
    source = (
        b"%PDF-1.7\n"
        b"corrupted-object-prefix << /Type /XObject /Subtype /Image "
        b"/Width 16 /Height 16 /ColorSpace /DeviceRGB /BitsPerComponent 8 "
        b"/Filter [/ASCII85Decode /DCTDecode] /Length "
        + str(len(encoded)).encode("ascii")
        + b" >>\nstream\n"
        + encoded
        + b"\nendstream\n"
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert [artifact.data for artifact in artifacts.images] == [jpeg]
    start, end = artifacts.images[0].source_ranges[0]
    assert source[start:end] == encoded
    assert "orphan_ascii85_dct_image" in artifacts.warnings


def test_extracts_ascii85_dct_image_using_unique_terminator_when_length_is_wrong() -> None:
    jpeg = baseline_jpeg(color=(125, 135, 145))
    encoded = base64.a85encode(jpeg, adobe=True)
    source = (
        b"%PDF-1.7\ncorrupted-object-prefix << /Type /XObject /Subtype /Image "
        b"/Width 16 /Height 16 /ColorSpace /DeviceRGB /BitsPerComponent 8 "
        b"/Filter [/ASCII85Decode /DCTDecode] /Length "
        + str(len(encoded) + 105).encode("ascii")
        + b" >>\nstream\n"
        + encoded
        + b"endstream\nendobj\n"
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert [artifact.data for artifact in artifacts.images] == [jpeg]
    start, end = artifacts.images[0].source_ranges[0]
    assert source[start:end] == encoded
    assert "pdf.stream_length_recovered" in artifacts.warnings


def test_extracts_headerless_ascii85_dct_prefix_up_to_first_corrupt_group() -> None:
    buffer = BytesIO()
    Image.effect_noise((256, 256), 80).convert("RGB").save(buffer, format="JPEG", quality=90)
    jpeg = buffer.getvalue()
    encoded = bytearray(base64.a85encode(jpeg, adobe=True))
    groups: list[int] = []
    cursor = 2
    pending = 0
    while cursor < len(encoded) - 2:
        if encoded[cursor] == ord("z"):
            cursor += 1
            continue
        if pending == 0:
            groups.append(cursor)
        pending = (pending + 1) % 5
        cursor += 1
    offset = groups[len(groups) // 2]
    encoded[offset : offset + 5] = b"sT!tS"
    source = (
        b"%PDF-1.7\ncorrupted-object-prefix << /Type /XObject /Subtype /Image "
        b"/Width 256 /Height 256 /ColorSpace /DeviceRGB /BitsPerComponent 8 "
        b"/Filter [/ASCII85Decode /DCTDecode] /Length "
        + str(len(encoded)).encode("ascii")
        + b" >>\nstream\n"
        + encoded
        + b"\nendstream\n"
    )

    artifacts = extract_pdf_artifacts(source, parse_pdf(source))

    assert len(artifacts.images) == 1
    assert artifacts.images[0].data.startswith(b"\xff\xd8")
    assert artifacts.images[0].data.endswith(b"\xff\xd9")
    assert len(artifacts.images[0].data) < len(jpeg)
    assert "jpeg.partial_ascii85_prefix" in artifacts.warnings
