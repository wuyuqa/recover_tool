import base64
from io import BytesIO
import re
import zlib

import pikepdf
import pytest
from pypdf import PdfReader

from recover_tool.core.model import RecoveredArtifact, RecoveredArtifacts
from recover_tool.formats.pdf.page_layout import _cover_title, _page_program, recover_page_layout
from recover_tool.formats.pdf.parse import parse_pdf
from tests.builders.jpeg import baseline_jpeg


def broken_page_tree():
    """Drop the middle page dictionary while retaining all three drawing programs."""
    raw = bytearray(b"%PDF-1.4\n% ReportLab Generated PDF document\n")

    def obj(number, body):
        raw.extend(b"%d 0 obj\n" % number + body + b"\nendobj\n")

    obj(1, b"<< /F1 2 0 R >>")
    obj(2, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    page = b"<< /Type /Page /Parent 10 0 R /MediaBox [0 0 360 480] /Resources << /Font 1 0 R >> /Contents %d 0 R >>"
    obj(3, page % 11)
    jpeg = baseline_jpeg()
    obj(4, b"<< /Type /XObject /Subtype /Image /Width 16 /Height 16 /Length %d >>\nstream\n" % len(jpeg)
        + jpeg + b"\nendstream")
    obj(7, page % 13)
    obj(10, b"<< /Type /Pages /Count 3 /Kids [3 0 R 5 0 R 7 0 R] >>")
    for i in range(3):
        drawing = b"BT /F1 12 Tf 20 240 Td (Page %d) Tj ET\n" % (i + 1)
        if i == 1:
            drawing += b"q\n64 0 0 32 20 40 cm\n/Photo Do\nQ\n"
        stream = base64.a85encode(zlib.compress(drawing), adobe=True)
        obj(11 + i, b"<< /Filter [ /ASCII85Decode /FlateDecode ] /Length %d >>\nstream\n" % len(stream)
            + stream + b"\nendstream")
    start = raw.index(jpeg)
    return bytes(raw), RecoveredArtifacts("", (
        RecoveredArtifact("image", jpeg, "image/jpeg", ((start, start + len(jpeg)),)),
    ))


def test_missing_page_retains_text_image_transform_and_page_order():
    data, artifacts = broken_page_tree()
    plan = recover_page_layout(data, parse_pdf(data), artifacts)
    assert plan is not None
    output = plan.operations[0].data
    assert [p.extract_text().strip() for p in PdfReader(BytesIO(output)).pages] == ["Page 1", "Page 2", "Page 3"]
    with pikepdf.open(BytesIO(output)) as pdf:
        middle = pdf.pages[1]
        assert list(middle.MediaBox) == [0, 0, 360, 480]
        assert b"64 0 0 32 20 40 cm\n/Photo Do" in middle.Contents.read_bytes()
        assert middle.Resources.XObject.Photo.read_raw_bytes() == artifacts.images[0].data


@pytest.mark.parametrize("old,new", [
    (b"/Contents 13 0 R", b"/Contents 21 0 R"),
    (b"/Kids [3 0 R 5 0 R 7 0 R]", b"/Kids [7 0 R 5 0 R 3 0 R]"),
])
def test_conflicting_page_order_declines_candidate(old, new):
    data, artifacts = broken_page_tree()
    data = data.replace(old, new)
    assert recover_page_layout(data, parse_pdf(data), artifacts) is None


def test_damaged_page_program_keeps_whole_lines_and_discards_open_graphics_group():
    compressor = zlib.compressobj()
    safe = b"BT /F1 12 Tf (retained) Tj ET\n"
    prefix = compressor.compress(safe + b"q\n1 0 0 1 20 40 cm\nBT (torn") + compressor.flush(zlib.Z_SYNC_FLUSH)
    encoded = base64.a85encode(prefix, adobe=True)
    source = b"12 0 obj\n<< /Filter [ /ASCII85Decode /FlateDecode ] /Length %d >>\nstream\n" % len(encoded)
    assert _page_program(source + encoded + b"\nendstream\nendobj", 12) == (safe, False)


def test_torn_text_object_keeps_complete_showing_operators():
    data, artifacts = broken_page_tree()
    drawing = (
        b"BT /F1 12 Tf 20 240 Td (Page 2) Tj ET\n"
        b"q\n64 0 0 32 20 40 cm\n/Photo Do\nQ\n"
        b"BT /F1 12 Tf (complete prefix) Tj (torn"
    )
    compressor = zlib.compressobj()
    encoded = base64.a85encode(
        compressor.compress(drawing) + compressor.flush(zlib.Z_SYNC_FLUSH), adobe=True
    )
    start = data.index(b"12 0 obj")
    stream_start = data.index(b"stream\n", start) + len(b"stream\n")
    stream_end = data.index(b"\nendstream", stream_start)
    header = re.sub(
        rb"/Length \d+", b"/Length " + str(len(encoded)).encode("ascii"), data[start:stream_start]
    )
    data = data[:start] + header + encoded + data[stream_end:]

    plan = recover_page_layout(data, parse_pdf(data), artifacts)

    assert plan is not None
    page_text = PdfReader(BytesIO(plan.operations[0].data)).pages[1].extract_text()
    assert "complete prefix" in page_text
    assert "torn" not in page_text
    assert "partial_page_programs=1" in plan.assumptions


def test_cover_title_uses_surviving_glyph_codes_and_declines_unmapped_characters():
    with pikepdf.Pdf.new() as source:
        source.docinfo.Producer = "Example"
        source.docinfo.Title = "图"
        font = pikepdf.Dictionary(ToUnicode=source.make_stream(b"1 beginbfchar <03> <56FE> endbfchar"))
        fonts = pikepdf.Dictionary(F1=font)
        assert b"/F1 18.000 Tf <03> Tj" in _cover_title(source, fonts, [0, 0, 360, 480])
        source.docinfo.Title = "图片"
        assert _cover_title(source, fonts, [0, 0, 360, 480]) == b""
