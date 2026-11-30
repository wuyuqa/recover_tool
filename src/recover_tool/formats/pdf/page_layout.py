"""Recover a damaged flat ReportLab page tree using its original drawing streams."""

import base64
from io import BytesIO
from pathlib import Path
import re
import zlib

import pikepdf
from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.ttLib.tables._c_m_a_p import CmapSubtable
from PIL import Image

from recover_tool.core.model import PatchOp, PatchOpKind, PatchPlan, RecoveredArtifacts
from recover_tool.formats.pdf.extract import (
    _WINDOWS_FONT_ALIASES, _ascii85_prefix_before_corruption, _font_program_unicode_map,
    _parse_tounicode_cmap, _validated_dct_payload,
)
from recover_tool.formats.pdf.model import PdfGraph
from recover_tool.formats.pdf.repair import _entry, _physical_objects, _reference, _tokenize_content


_IMAGE_HEADER = re.compile(rb"(?m)^(\d+) 0 obj\s*<<([^<>]{1,4096})>>\s*stream\r?\n\Z")
_DRAW_IMAGE = re.compile(rb"(?m)^/([\w.+-]+)[ \t]+Do[ \t]*\r?$")
_MAX_PAGE_STREAM = 2_000_000
_TORN_TEXT_OPERATOR = re.compile(rb"(?<![A-Za-z0-9])(?:Tj|T\*)(?=\s|$)")


def _torn_text_prefix(line: bytes) -> bytes:
    matches = list(_TORN_TEXT_OPERATOR.finditer(line))
    for match in reversed(matches[-32:]):
        candidate = line[: match.end()].rstrip() + b" ET"
        tokens = _tokenize_content(candidate)
        if tokens is not None and any(token.value == b"Tj" for token in tokens):
            return candidate
    return b""


def _page_program(data: bytes, number: int) -> tuple[bytes, bool]:
    """Decode a bounded page stream, retaining complete drawing lines after truncation."""
    pattern = rb"(?m)^%d 0 obj\s*<<\s*/Filter\s*\[\s*/ASCII85Decode\s*/FlateDecode\s*\]\s*/Length\s+\d+\s*>>\s*stream\r?\n" % number
    matches = list(re.finditer(pattern, data))
    if len(matches) != 1:
        return b"", False
    start = matches[0].end()
    end = data.find(b"endstream", start, start + _MAX_PAGE_STREAM)
    if end < 0:
        return b"", False
    encoded = data[start:end].rstrip()
    try:
        compressed = base64.a85decode(encoded, adobe=True)
    except ValueError:
        prefix = _ascii85_prefix_before_corruption(encoded)
        compressed = prefix[0] if prefix else b""
    decoder = zlib.decompressobj()
    try:
        program = decoder.decompress(compressed, _MAX_PAGE_STREAM)
        if decoder.eof:
            return program, True
        if len(program) == _MAX_PAGE_STREAM:
            return b"", False
    except zlib.error:
        decoder = zlib.decompressobj()
        recovered = bytearray()
        for byte in compressed:
            try:
                recovered.extend(decoder.decompress(bytes([byte]), _MAX_PAGE_STREAM - len(recovered)))
            except zlib.error:
                break
            if len(recovered) >= _MAX_PAGE_STREAM:
                return b"", False
        program = bytes(recovered)
    # ReportLab emits whole text objects on individual lines. Retain only
    # complete operators and balanced graphics-state groups from a torn tail.
    lines = program.split(b"\n")
    depth = safe = 0
    for i, line in enumerate(lines):
        line = line.strip()
        if line.startswith(b"BT ") and not line.endswith(b" ET"):
            prefix = _torn_text_prefix(line)
            if prefix:
                return b"\n".join([*lines[:safe], prefix]) + b"\n", False
            break
        depth += (line == b"q") - (line == b"Q")
        if depth < 0:
            break
        if depth == 0:
            safe = i + 1
    return b"\n".join(lines[:safe]) + b"\n", False


def _source_images(data, artifacts):
    images = {}
    for image in artifacts.images:
        if image.media_type != "image/jpeg" or not image.source_ranges:
            continue
        start = image.source_ranges[0][0]
        match = _IMAGE_HEADER.search(data[max(0, start - 8192):start])
        if match and re.search(rb"/Subtype\s*/Image\b", match[2]):
            images[int(match[1])] = image.data
    return images


def _embed_image(pdf, payload):
    with Image.open(BytesIO(payload)) as image:
        colors = {"RGB": "/DeviceRGB", "L": "/DeviceGray", "CMYK": "/DeviceCMYK"}
        stream = pdf.make_stream(payload)
        stream.Type = pikepdf.Name.XObject
        stream.Subtype = pikepdf.Name.Image
        stream.Width, stream.Height = image.size
        stream.ColorSpace = pikepdf.Name(colors[image.mode])
        stream.BitsPerComponent = 8
        stream.Filter = pikepdf.Name.DCTDecode
        return stream


def _restore_unicode(output, fonts, source_fonts, graph):
    """Replace unusable single-byte ToUnicode maps from matching embedded glyphs."""
    physical = _physical_objects(graph)
    for key, source_font in source_fonts.items():
        obj = physical.get(source_font.objgen)
        if obj is None or _entry(obj, b"Subtype") != b"TrueType":
            continue
        cmap = physical.get(_reference(_entry(obj, b"ToUnicode")))
        if cmap and cmap.stream and cmap.stream.decoded:
            mapping = _parse_tounicode_cmap(cmap.stream.decoded)
            if mapping:
                descriptor = fonts[key].get("/FontDescriptor")
                if descriptor is not None and "/FontFile2" in descriptor:
                    try:
                        descriptor.FontFile2.read_bytes()
                    except (pikepdf.DataDecodingError, pikepdf.PdfError):
                        _replace_damaged_subset(output, fonts[key], mapping)
                continue
        mapping = _font_program_unicode_map(obj.dictionary, physical)
        if not mapping:
            continue
        pairs = [b"<%s> <%s>" % (code.hex().encode(), char.encode("utf-16be").hex().encode())
                 for code, char in sorted(mapping.items())]
        lines = [b"/CIDInit /ProcSet findresource begin 12 dict begin begincmap",
                 b"/CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def",
                 b"/CMapName /Recovered def /CMapType 2 def",
                 b"1 begincodespacerange <00> <FF> endcodespacerange"]
        for start in range(0, len(pairs), 100):
            group = pairs[start:start + 100]
            lines.extend([b"%d beginbfchar" % len(group), *group, b"endbfchar"])
        lines.append(b"endcmap CMapName currentdict /CMap defineresource pop end end")
        fonts[key].ToUnicode = output.make_stream(b"\n".join(lines))


def _replace_damaged_subset(output, font, mapping):
    """Rebuild a symbolic TrueType subset using its surviving code-to-Unicode map."""
    if "/Encoding" in font or not int(font.FontDescriptor.Flags) & 4:
        return
    family = re.sub(r"^/[A-Z]{6}\+", "", str(font.BaseFont)).lower()
    filename = _WINDOWS_FONT_ALIASES.get(family)
    if not filename or not (path := Path("C:/Windows/Fonts") / filename).is_file():
        return
    with TTFont(path, fontNumber=0) as replacement:
        if replacement["OS/2"].fsType & (0x0002 | 0x0100 | 0x0200):
            return
        unicode_map = replacement.getBestCmap() or {}
        codes = {code[0]: unicode_map[ord(char)] for code, char in mapping.items()
                 if len(code) == len(char) == 1 and ord(char) in unicode_map}
        if not codes:
            return
        selector = subset.Subsetter()
        selector.populate(glyphs=set(codes.values()))
        selector.subset(replacement)
        table = CmapSubtable.newSubtable(6)
        table.platformID, table.platEncID, table.language, table.cmap = 1, 0, 0, codes
        replacement["cmap"].tables = [table]
        buf = BytesIO()
        replacement.save(buf)
        program = output.make_stream(buf.getvalue())
        program.Length1 = buf.tell()
        font.FontDescriptor.FontFile2 = program


def _cover_title(source, fonts, box):
    """Typeset the unique surviving document title using the source's character codes."""
    titles = {str(o.Title) for o in source.objects if isinstance(o, pikepdf.Dictionary)
              and "/Producer" in o and "/Title" in o}
    if len(titles) != 1:
        return b""
    title = titles.pop()
    if not 1 <= len(title) <= 140:
        return b""
    glyphs = {}
    for name, font in fonts.items():
        if "/ToUnicode" in font:
            for code, char in _parse_tounicode_cmap(font.ToUnicode.read_bytes()).items():
                glyphs.setdefault(char, (name.encode("ascii"), code.hex().encode()))
    if any(char not in glyphs for char in title):
        return b""
    size = min(18.0, box[2] * 0.76 / len(title))
    lines = [b"BT 0 g 1 0 0 1 %.3f %.3f Tm" % (box[2] * 0.13, box[3] * 0.92)]
    for char in title:
        name, code = glyphs[char]
        lines.append(b"%s %.3f Tf <%s> Tj" % (name, size, code))
    return b"\n".join([*lines, b"ET\n"])


def recover_page_layout(data: bytes, graph: PdfGraph, artifacts: RecoveredArtifacts) -> PatchPlan | None:
    """Offer a layout candidate only when surviving siblings corroborate the page program order."""
    if graph.startxref_valid or b"ReportLab Generated PDF" not in data[:256]:
        return None
    roots = [o for o in graph.objects if _entry(o, b"Type") == b"Pages"]
    if len(roots) != 1:
        return None
    tree = roots[0]
    if _entry(tree, b"Rotate") not in (None, 0) or _entry(tree, b"CropBox") is not None:
        return None
    kids = [_reference(ref) for ref in (_entry(tree, b"Kids") or ())]
    if not 2 <= len(kids) <= 256 or any(not key or key[1] for key in kids):
        return None
    numbers = [key[0] for key in kids]
    if numbers != sorted(set(numbers)) or len(numbers) != _entry(tree, b"Count"):
        return None
    siblings = [o for o in graph.objects if o.number in numbers and _entry(o, b"Type") == b"Page"]
    if not 2 <= len(siblings) < len(numbers):
        return None
    offsets, boxes, font_refs = set(), set(), set()
    for page in siblings:
        contents = _reference(_entry(page, b"Contents"))
        resources = _entry(page, b"Resources")
        if not contents or contents[1] or not isinstance(resources, tuple) or _entry(page, b"Rotate") not in (None, 0):
            return None
        if _entry(page, b"CropBox") is not None or set(dict(resources)) - {b"ProcSet", b"Font", b"XObject"}:
            return None
        if _reference(_entry(page, b"Parent")) != (tree.number, tree.generation):
            return None
        offsets.add(contents[0] - numbers.index(page.number))
        boxes.add(_entry(page, b"MediaBox"))
        font_refs.add(_reference(dict(resources).get(b"Font")))
    if len(offsets) != 1 or len(boxes) != 1 or len(font_refs) != 1 or None in boxes or None in font_refs:
        return None
    box = [float(getattr(x, "lexeme", x)) for x in boxes.pop()]
    if len(box) != 4 or box[:2] != [0, 0] or min(box[2:]) <= 0:
        return None
    first = offsets.pop()
    images = _source_images(data, artifacts)
    # Supply a temporary catalog to read surviving embedded fonts from a PDF
    # whose trailer was lost. Only the fonts are copied into the fresh document.
    catalog = max(o.number for o in graph.objects) + 1
    trailer = b"\n%d 0 obj\n<< /Type /Catalog /Pages %d %d R >>\nendobj\ntrailer\n<< /Size %d /Root %d 0 R >>\n%%%%EOF\n" % (
        catalog, tree.number, tree.generation, catalog + 1, catalog)
    with pikepdf.open(BytesIO(data + trailer)) as source, pikepdf.Pdf.new() as output:
        fonts = source.get_object(*font_refs.pop())
        if not isinstance(fonts, pikepdf.Dictionary):
            return None
        shared_fonts = output.copy_foreign(fonts)
        _restore_unicode(output, shared_fonts, fonts, graph)
        previous = 0
        incomplete = 0
        fitted_images = 0
        used_metadata_title = False
        for index, number in enumerate(numbers):
            program, complete = _page_program(data, first + index)
            if not program.strip():
                return None
            page = output.add_blank_page(page_size=tuple(box[2:]))
            page.Resources = pikepdf.Dictionary(Font=shared_fonts)
            names = set(_DRAW_IMAGE.findall(program))
            nearby = [key for key in images if previous < key < number]
            previous = number
            known = source.get_object(number, 0)
            bindings = known.get("/Resources", {}).get("/XObject", {}) if isinstance(known, pikepdf.Dictionary) else {}
            # If the drawing tail is lost and no text survives, a single
            # page-bound photo can be displayed without obscuring text.
            # Its original transform is unknown; record this substitution.
            fit = not complete and not names and b"BT" not in program and len(bindings) == 1
            if fit:
                key = next(iter(bindings.keys()))
                if bindings[key].get("/Subtype") != pikepdf.Name.Image:
                    return None
                names = {key[1:].encode("ascii")}
            if len(names) > 1:
                return None
            for name in names:
                key = "/" + name.decode("ascii")
                binding = bindings.get(key)
                image_number = binding.objgen[0] if binding is not None else (nearby[0] if len(nearby) == 1 else None)
                payload = images.get(image_number)
                if payload is None and isinstance(binding, pikepdf.Stream) and list(binding.get("/Filter", [])) == [
                    pikepdf.Name.ASCII85Decode, pikepdf.Name.DCTDecode
                ]:
                    payload = _validated_dct_payload(base64.a85decode(binding.read_raw_bytes().strip(), adobe=True))
                if payload is None:
                    return None
                picture = _embed_image(output, payload)
                page.Resources.XObject = pikepdf.Dictionary({key: picture})
                if fit:
                    scale = 0.8 * min(box[2] / picture.Width, box[3] / picture.Height)
                    w, h = picture.Width * scale, picture.Height * scale
                    placement = (w, h, (box[2] - w) / 2, (box[3] - h) / 2, key.encode("ascii"))
                    program += b"\nq %.4f 0 0 %.4f %.4f %.4f cm %s Do Q\n" % placement
                    fitted_images += 1
                    if index == 0:
                        title = _cover_title(source, shared_fonts, box)
                        program += title
                        used_metadata_title = bool(title)
            incomplete += not complete
            page.Contents = output.make_stream(program)
        buffer = BytesIO()
        output.save(buffer)
    return PatchPlan("pdf.source_page_layout", (
        PatchOp(PatchOpKind.REPLACE, 0, len(data), buffer.getvalue(), "restore ordered pages and original drawing programs"),
    ), ("page sequence anchored by surviving sibling content references", f"partial_page_programs={incomplete}",
        f"images_with_estimated_placement={fitted_images}", f"cover_title_from_metadata={used_metadata_title}"),
        estimated_cost=1.0, source_preservation=0.0)
