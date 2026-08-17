from __future__ import annotations

import zlib
import base64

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
