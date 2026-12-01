from __future__ import annotations

from collections import deque
from collections.abc import Iterator
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import zlib
import base64
import re

from fontTools.pens.recordingPen import RecordingPen
from fontTools.ttLib import TTFont
from PIL import Image, ImageChops, ImageStat

from recover_tool.core.model import RecoveredArtifact, RecoveredArtifacts, RecoveredText
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.pdf.model import PdfGraph, PdfObject, PdfToken, PdfValue
from recover_tool.formats.pdf.text_select import select_pdf_body
from recover_tool.formats.pdf.repair import (
    _as_dictionary,
    _entry,
    _inherited,
    _page_candidate,
    _physical_objects,
    _reference,
    _references,
    _tokenize_content,
    _usable_resource_names,
)

_MAX_IMAGES = 16
_MAX_IMAGE_BYTES = 64 * 1024 * 1024
_MAX_TEXT_BYTES = 4 * 1024 * 1024
_MAX_CONTENT_NESTING = 64
_MAX_WARNING_XOBJECTS = 4096
_SUPPORTED_CONTENT_FILTERS = frozenset({b"ASCII85Decode", b"FlateDecode"})
_RESERVED_JPEG_MARKER = re.compile(rb"\xff+[\x02-\xbf]")
_ASCII85_INSERT_LOOKBACK = 100
_WINDOWS_FONT_ALIASES = {
    "simhei": "simhei.ttf",
    "fangsong": "simfang.ttf",
    "kaiti": "simkai.ttf",
    "simsun": "simsun.ttc",
}


def _jpeg_decodes(payload: bytes) -> bool:
    """Strictly load a JPEG artifact without running recovery-only metrics."""
    try:
        with Image.open(BytesIO(payload)) as image:
            image.verify()
        with Image.open(BytesIO(payload)) as image:
            image.load()
        return True
    except (OSError, SyntaxError, ValueError):
        return False


def _validated_dct_payload(stream_data: bytes) -> bytes | None:
    start = stream_data.find(b"\xff\xd8")
    end = stream_data.rfind(b"\xff\xd9")
    if start < 0:
        return None
    if end > start:
        candidate = stream_data[start : end + 2]
        return candidate if _jpeg_decodes(candidate) else None
    # PDF DCT streams are occasionally truncated only at the container tail.
    # Appending EOI is accepted only when the resulting JPEG passes strict
    # structural and Pillow validation; no entropy bytes are invented.
    candidate = stream_data[start:] + b"\xff\xd9"
    return candidate if _jpeg_decodes(candidate) else None


def _ascii85_prefix_before_corruption(
    encoded: bytes, *, byte_limit: int | None = None
) -> tuple[bytes, int] | None:
    """Decode source ASCII85 only through its first objectively invalid group.

    The returned offset excludes the corrupt group.  This preserves a valid
    JPEG prefix without treating an unknown ASCII85 value as recoverable data.
    """
    output = bytearray()
    group = bytearray()
    group_start = 0
    cursor = 0
    if encoded.startswith(b"<~"):
        cursor = 2
    while cursor < len(encoded):
        if byte_limit is not None and len(output) >= byte_limit:
            # A group can encode up to four bytes. Its entire encoded range
            # is needed even when the last retained byte falls inside it.
            return bytes(output[:byte_limit]), cursor
        byte = encoded[cursor]
        if byte in b"\x00\x09\x0a\x0b\x0c\x0d\x20":
            cursor += 1
            continue
        if byte == ord("~") and encoded[cursor + 1 : cursor + 2] == b">":
            return None
        if byte == ord("z"):
            if group:
                return bytes(output), group_start
            output.extend(b"\x00\x00\x00\x00")
            cursor += 1
            continue
        if not 33 <= byte <= 117:
            return bytes(output), group_start if group else cursor
        if not group:
            group_start = cursor
        group.append(byte)
        cursor += 1
        if len(group) != 5:
            continue
        value = 0
        for digit in group:
            value = value * 85 + digit - 33
        if value > 0xFFFFFFFF:
            return bytes(output), group_start
        output.extend(value.to_bytes(4, "big"))
        group.clear()
    return None


def _ascii85_groups(encoded: bytes) -> Iterator[tuple[int, int, bytes | None]]:
    cursor = 2 if encoded.startswith(b"<~") else 0
    output_offset = 0
    group: list[int] = []
    group_start = 0
    while cursor < len(encoded):
        byte = encoded[cursor]
        if byte in b"\x00\x09\x0a\x0b\x0c\x0d\x20":
            cursor += 1
            continue
        if byte == ord("~") and encoded[cursor + 1 : cursor + 2] == b">":
            return
        if byte == ord("z"):
            if group:
                return
            yield cursor, output_offset, None
            output_offset += 4
            cursor += 1
            continue
        if not 33 <= byte <= 117:
            return
        if not group:
            group_start = cursor
        group.append(byte)
        cursor += 1
        if len(group) != 5:
            continue
        value = 0
        for digit in group:
            value = value * 85 + digit - 33
        if value > 0xFFFFFFFF:
            return
        yield group_start, output_offset, bytes(group)
        output_offset += 4
        group.clear()


def _ascii85_group_start_for_offset(encoded: bytes, offset: int) -> int | None:
    for group_start, output_offset, _ in _ascii85_groups(encoded):
        if output_offset + 4 > offset:
            return group_start
    return None


def _ascii85_group_for_position(encoded: bytes, position: int) -> tuple[int, int] | None:
    for group_start, output_offset, group in _ascii85_groups(encoded):
        if group is not None and group_start <= position < group_start + 5:
            return group_start, output_offset
    return None


def _jpeg_row_discontinuity(payload: bytes) -> tuple[float, float]:
    with Image.open(BytesIO(payload)) as image:
        image.draft("RGB", (1024, 768))
        image.load()
        width, height = image.size
        first_row = height // 3
        last_row = max(first_row + 1, height * 11 // 24)
        previous = image.crop((0, first_row, width, first_row + 1))
        maximum = 0.0
        total = 0.0
        for row in range(first_row + 1, last_row + 1):
            current = image.crop((0, row, width, row + 1))
            difference = sum(ImageStat.Stat(ImageChops.difference(previous, current)).mean) / 3
            maximum = max(maximum, difference)
            total += difference
            previous = current
    return maximum, total


def _ascii85_single_symbol_insert(
    encoded: bytes, group_start: int
) -> tuple[bytes, int, int] | None:
    candidates = []
    anchor = max(0, group_start - _ASCII85_INSERT_LOOKBACK)
    for position in range(anchor - 5, min(len(encoded), anchor + 10)):
        group_location = _ascii85_group_for_position(encoded, position)
        if group_location is None:
            continue
        original_group_start, decoded_offset = group_location
        inserted = encoded[:position] + b"!" + encoded[position:]
        try:
            decoded = _decode_complete_ascii85(inserted)
        except (ValueError, base64.binascii.Error):
            continue
        start = decoded.find(b"\xff\xd8")
        end = decoded.rfind(b"\xff\xd9")
        relative_offset = decoded_offset - start
        if start < 0 or end <= start or relative_offset < 0 or relative_offset + 4 > end + 2 - start:
            continue
        base_jpeg = decoded[start : end + 2]
        for value in range(33, 118):
            group = encoded[original_group_start:position] + bytes((value,)) + encoded[position : original_group_start + 4]
            if len(group) != 5:
                continue
            group_value = 0
            for digit in group:
                group_value = group_value * 85 + digit - 33
            if group_value > 0xFFFFFFFF:
                continue
            jpeg = bytearray(base_jpeg)
            jpeg[relative_offset : relative_offset + 4] = group_value.to_bytes(4, "big")
            try:
                maximum, total = _jpeg_row_discontinuity(jpeg)
            except (OSError, SyntaxError, ValueError):
                continue
            candidate = (maximum, total, position, value, bytes(jpeg))
            if len(candidates) < 4 or candidate[:4] < candidates[-1][:4]:
                candidates.append(candidate)
                candidates.sort(key=lambda item: item[:4])
                del candidates[4:]
    if not candidates or (len(candidates) > 1 and candidates[0][:2] == candidates[1][:2]):
        return None
    for _, _, position, value, jpeg in candidates:
        validated = _validated_dct_payload(jpeg)
        if validated is not None:
            return validated, position, value
    return None


def _validated_ascii85_jpeg_prefix(encoded: bytes) -> tuple[bytes, int, tuple[int, int] | None] | None:
    """Return a source-derived JPEG and any inserted ASCII85 position and value."""
    prefix = _ascii85_prefix_before_corruption(encoded)
    if prefix is None:
        return None
    data, consumed = prefix
    start = data.find(b"\xff\xd8")
    if start < 0:
        return None
    jpeg = data[start:]
    candidate = jpeg + b"\xff\xd9"
    if _jpeg_decodes(candidate):
        return candidate, consumed, None

    structure = parse_jpeg(jpeg)
    if len(structure.frames) != 1 or structure.frames[0].marker != 0xC0 or len(structure.scans) != 1:
        return None
    scan = structure.scans[0]
    end = scan.entropy_end
    if not scan.valid or end <= scan.entropy_start or not _RESERVED_JPEG_MARKER.match(jpeg, end):
        return None

    partial = jpeg[:end] + b"\xff\xd9"
    if not _jpeg_decodes(partial):
        return None
    group_start = _ascii85_group_start_for_offset(encoded, start + end)
    if group_start is not None:
        inserted = _ascii85_single_symbol_insert(encoded, group_start)
        if inserted is not None:
            payload, position, value = inserted
            if len(payload) > len(partial) and _jpeg_row_discontinuity(payload) < _jpeg_row_discontinuity(partial):
                consumed = encoded.find(b"~>")
                return payload, consumed + 2 if consumed >= 0 else len(encoded), (position, value)

    bounded = _ascii85_prefix_before_corruption(encoded, byte_limit=start + end)
    return (partial, bounded[1], None) if bounded is not None else None


def _decode_complete_ascii85(encoded: bytes) -> bytes:
    stripped = encoded.strip()
    if stripped.startswith(b"<~"):
        terminator = stripped.find(b"~>", 2)
        if terminator >= 0:
            stripped = stripped[: terminator + 2]
        return base64.a85decode(stripped, adobe=True)
    terminator = stripped.find(b"~>")
    if terminator >= 0:
        stripped = stripped[:terminator]
    return base64.a85decode(stripped, adobe=False)


def _ascii85_single_symbol_resync(encoded: bytes) -> tuple[bytes, int, int] | None:
    """Remove one uniquely proven extra symbol from the first overflow group."""
    group_positions: list[int] = []
    cursor = 2 if encoded.startswith(b"<~") else 0
    while cursor < len(encoded):
        byte = encoded[cursor]
        if byte in b"\x00\x09\x0a\x0b\x0c\x0d\x20":
            cursor += 1
            continue
        if byte == ord("~") and encoded[cursor + 1 : cursor + 2] == b">":
            return None
        if byte == ord("z"):
            if group_positions:
                return None
            cursor += 1
            continue
        if not 33 <= byte <= 117:
            return None
        group_positions.append(cursor)
        cursor += 1
        if len(group_positions) != 5:
            continue
        value = 0
        for position in group_positions:
            value = value * 85 + encoded[position] - 33
        if value <= 0xFFFFFFFF:
            group_positions.clear()
            continue

        valid: list[tuple[bytes, int, int]] = []
        terminator = encoded.find(b"~>")
        consumed = terminator + 2 if terminator >= 0 else len(encoded)
        for position in group_positions:
            candidate = encoded[:position] + encoded[position + 1 :]
            try:
                decoded = _decode_complete_ascii85(candidate)
            except (ValueError, base64.binascii.Error):
                continue
            jpeg = _validated_dct_payload(decoded)
            if jpeg is not None:
                valid.append((jpeg, position, consumed))
        unique = {(payload, position, end) for payload, position, end in valid}
        return next(iter(unique)) if len(unique) == 1 else None
    return None


def _object_identity(image: PdfObject) -> str:
    return f"{image.number} {image.generation}"


def _decode_pdf_image(
    payload: bytes,
    *,
    width: int,
    height: int,
    bits: int,
    colorspace: bytes | None,
    filters: tuple[bytes, ...],
) -> tuple[bytes, str] | None:
    """Decode a bounded PDF image stream into a portable PNG/JPEG payload."""
    if width <= 0 or height <= 0 or width * height > 32_000_000 or bits != 8:
        return None
    if (not filters or filters[-1:] == (b"DCTDecode",)) and payload.startswith(b"\xff\xd8") and payload.endswith(b"\xff\xd9"):
        return (payload, "image/jpeg") if payload.startswith(b"\xff\xd8") else None
    if filters not in {(), (b"FlateDecode",)}:
        return None
    try:
        raw = zlib.decompress(payload) if filters == (b"FlateDecode",) else payload
    except zlib.error:
        return None
    mode = {b"DeviceRGB": "RGB", b"DeviceGray": "L", b"DeviceCMYK": "CMYK"}.get(colorspace)
    if mode is None:
        return None
    channels = len(mode)
    if len(raw) != width * height * channels:
        return None
    try:
        image = Image.frombytes(mode, (width, height), raw)
        if mode == "CMYK":
            image = image.convert("RGB")
        output = BytesIO()
        image.save(output, format="PNG")
        return output.getvalue(), "image/png"
    except (OSError, ValueError):
        return None


def _eligible_pages(
    graph: PdfGraph,
    physical: dict[tuple[int, int], PdfObject],
) -> tuple[tuple[PdfObject, PdfValue | None, tuple[PdfObject, ...]], ...]:
    pages: list[tuple[PdfObject, PdfValue | None, tuple[PdfObject, ...]]] = []
    for page in sorted(physical.values(), key=lambda item: (item.number, item.generation)):
        if _entry(page, b"Type") != b"Page":
            continue
        candidate = _page_candidate(graph, page, physical)
        if candidate is not None:
            _, resources, dependencies = candidate
            pages.append((page, resources, dependencies))
    return tuple(pages)


def _inspect_content_warning(
    reference: tuple[int, int],
    duplicate_keys: frozenset[tuple[int, int]],
    physical: dict[tuple[int, int], PdfObject],
    warnings: list[str],
) -> None:
    if reference in duplicate_keys:
        warnings.append("ambiguous_content_stream")
        return
    content = physical.get(reference)
    stream = content.stream if content is not None else None
    if stream is None or not stream.valid:
        warnings.append("ambiguous_content_stream")
        return
    if stream.decoded is None:
        if stream.filters and all(item in _SUPPORTED_CONTENT_FILTERS for item in stream.filters):
            warnings.append("undecodable_content_stream")
        else:
            warnings.append("unsupported_content_filter")
        return
    if _tokenize_content(stream.decoded) is None:
        warnings.append("invalid_content_stream")


def _inspect_image_warning(
    reference: tuple[int, int],
    duplicate_keys: frozenset[tuple[int, int]],
    image_keys: frozenset[tuple[int, int]],
    physical: dict[tuple[int, int], PdfObject],
    warnings: list[str],
) -> bool:
    if reference not in image_keys:
        return False
    if reference in duplicate_keys:
        warnings.append("ambiguous_image_stream")
        return False
    image = physical.get(reference)
    stream = image.stream if image is not None else None
    if stream is None or not stream.valid:
        warnings.append("ambiguous_image_stream")
        return False
    elif not (
        stream.filters in {(), (b"FlateDecode",)}
        or stream.filters[-1:] == (b"DCTDecode",)
    ):
        warnings.append("unsupported_image_filter")
        return False
    return True


def _verified_dictionary(
    value: PdfValue | None,
    duplicate_keys: frozenset[tuple[int, int]],
    physical: dict[tuple[int, int], PdfObject],
) -> tuple[tuple[bytes, PdfValue], ...] | None:
    reference = _reference(value)
    if reference is not None:
        if reference in duplicate_keys:
            return None
        obj = physical.get(reference)
        return obj.dictionary if obj is not None and obj.dictionary else None
    return _as_dictionary(value, physical)


def _xobject_references(
    resources_value: PdfValue | None,
    duplicate_keys: frozenset[tuple[int, int]],
    physical: dict[tuple[int, int], PdfObject],
) -> tuple[tuple[int, int], ...]:
    resources = _verified_dictionary(resources_value, duplicate_keys, physical)
    if resources is None:
        return ()
    xobject_value = next((value for name, value in resources if name == b"XObject"), None)
    xobjects = _verified_dictionary(xobject_value, duplicate_keys, physical)
    if xobjects is None:
        return ()
    return tuple(
        reference
        for _, value in xobjects
        if (reference := _reference(value)) is not None
    )


def _inspect_xobject_warnings(
    initial: tuple[tuple[int, int], ...],
    duplicate_keys: frozenset[tuple[int, int]],
    image_keys: frozenset[tuple[int, int]],
    form_keys: frozenset[tuple[int, int]],
    physical: dict[tuple[int, int], PdfObject],
    warnings: list[str],
) -> frozenset[tuple[int, int]]:
    pending = deque(initial)
    visited: set[tuple[int, int]] = set()
    extractable_images: set[tuple[int, int]] = set()
    while pending:
        reference = pending.popleft()
        if reference in visited:
            continue
        if len(visited) >= _MAX_WARNING_XOBJECTS:
            warnings.append("xobject_warning_limit")
            break
        visited.add(reference)
        if _inspect_image_warning(reference, duplicate_keys, image_keys, physical, warnings):
            extractable_images.add(reference)
        if reference not in form_keys:
            continue
        if reference in duplicate_keys:
            warnings.append("ambiguous_form_stream")
            continue
        resource = physical.get(reference)
        if (
            resource is None
            or _entry(resource, b"Type") != b"XObject"
            or _entry(resource, b"Subtype") != b"Form"
            or resource.stream is None
            or not resource.stream.valid
        ):
            warnings.append("ambiguous_form_stream")
            continue
        if resource.stream.filters and not all(
            item in _SUPPORTED_CONTENT_FILTERS for item in resource.stream.filters
        ):
            warnings.append("unsupported_form_filter")
            continue
        if resource.stream.decoded is None:
            warnings.append("undecodable_form_stream")
            continue
        if _tokenize_content(resource.stream.decoded) is None:
            warnings.append("invalid_form_stream")
            continue
        pending.extend(
            _xobject_references(_entry(resource, b"Resources"), duplicate_keys, physical)
        )
    return frozenset(extractable_images)


def _inspect_page_stream_warnings(
    graph: PdfGraph,
    physical: dict[tuple[int, int], PdfObject],
    warnings: list[str],
) -> frozenset[tuple[int, int]]:
    duplicate_keys = frozenset(graph.duplicate_object_keys)
    image_keys = frozenset(
        (obj.number, obj.generation)
        for obj in graph.objects
        if _entry(obj, b"Subtype") == b"Image"
    )
    form_keys = frozenset(
        (obj.number, obj.generation)
        for obj in graph.objects
        if _entry(obj, b"Subtype") == b"Form"
    )
    extractable_images: set[tuple[int, int]] = set()
    for page in sorted(physical.values(), key=lambda item: (item.number, item.generation)):
        if _entry(page, b"Type") != b"Page":
            continue
        for reference in _references(_entry(page, b"Contents")):
            _inspect_content_warning(reference, duplicate_keys, physical, warnings)
        initial = _xobject_references(
            _inherited(page, b"Resources", physical), duplicate_keys, physical
        )
        extractable_images.update(
            _inspect_xobject_warnings(
                initial, duplicate_keys, image_keys, form_keys, physical, warnings
            )
        )
    return frozenset(extractable_images)


def _decode_literal(value: bytes) -> bytes | None:
    if len(value) < 2 or value[:1] != b"(" or value[-1:] != b")":
        return None
    decoded = bytearray()
    cursor = 1
    stop = len(value) - 1
    while cursor < stop:
        byte = value[cursor]
        if byte != 0x5C:
            decoded.append(byte)
            cursor += 1
            continue
        cursor += 1
        if cursor >= stop:
            return None
        escaped = value[cursor]
        replacements = {
            ord("n"): 0x0A,
            ord("r"): 0x0D,
            ord("t"): 0x09,
            ord("b"): 0x08,
            ord("f"): 0x0C,
        }
        if escaped in replacements:
            decoded.append(replacements[escaped])
            cursor += 1
        elif escaped in b"()\\":
            decoded.append(escaped)
            cursor += 1
        elif escaped == 0x0D:
            cursor += 2 if cursor + 1 < stop and value[cursor + 1] == 0x0A else 1
        elif escaped == 0x0A:
            cursor += 1
        elif escaped in b"01234567":
            end = cursor + 1
            while end < min(cursor + 3, stop) and value[end] in b"01234567":
                end += 1
            octet = int(value[cursor:end], 8)
            if octet > 0xFF:
                return None
            decoded.append(octet)
            cursor = end
        else:
            decoded.append(escaped)
            cursor += 1
    return bytes(decoded)


def _decode_hex(value: bytes) -> bytes | None:
    if len(value) < 2 or value[:1] != b"<" or value[-1:] != b">":
        return None
    digits = bytes(byte for byte in value[1:-1] if byte not in b"\x00\x09\x0a\x0c\x0d\x20")
    if len(digits) % 2:
        digits += b"0"
    try:
        return bytes.fromhex(digits.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        return None


def _decode_text_token(token: PdfToken) -> bytes | None:
    if token.kind == "STRING":
        return _decode_literal(token.value)
    if token.kind == "HEX_STRING":
        return _decode_hex(token.value)
    return None


def _cmap_unicode(value: bytes) -> str:
    if not value:
        return ""
    try:
        return value.decode("utf-16-be") if len(value) % 2 == 0 else value.decode("latin-1")
    except UnicodeDecodeError:
        return value.decode("utf-16-be", errors="replace")


def _parse_tounicode_cmap(stream: bytes) -> dict[bytes, str]:
    """Parse the bfchar/bfrange subset used by embedded PDF fonts."""
    cmap: dict[bytes, str] = {}
    token = rb"<([0-9A-Fa-f]+)>"
    for block in re.findall(rb"beginbfchar(.*?)endbfchar", stream, flags=re.S):
        values = re.findall(token, block)
        for index in range(0, len(values) - 1, 2):
            try:
                code = bytes.fromhex(values[index].decode("ascii"))
                cmap[code] = _cmap_unicode(bytes.fromhex(values[index + 1].decode("ascii")))
            except (ValueError, UnicodeDecodeError):
                continue
    for block in re.findall(rb"beginbfrange(.*?)endbfrange", stream, flags=re.S):
        for line in block.splitlines():
            values = re.findall(token, line)
            if len(values) < 3:
                continue
            try:
                first = bytes.fromhex(values[0].decode("ascii"))
                last = bytes.fromhex(values[1].decode("ascii"))
                first_code = int.from_bytes(first, "big")
                last_code = int.from_bytes(last, "big")
                if last_code < first_code or last_code - first_code > 4096:
                    continue
                if b"[" in line:
                    destinations = re.findall(token, line[line.find(b"[") :])
                    for offset, destination in enumerate(destinations[: last_code - first_code + 1]):
                        code = (first_code + offset).to_bytes(len(first), "big")
                        cmap[code] = _cmap_unicode(bytes.fromhex(destination.decode("ascii")))
                else:
                    base = bytes.fromhex(values[2].decode("ascii"))
                    base_value = int.from_bytes(base, "big")
                    for offset in range(last_code - first_code + 1):
                        code = (first_code + offset).to_bytes(len(first), "big")
                        destination = (base_value + offset).to_bytes(len(base), "big")
                        cmap[code] = _cmap_unicode(destination)
            except (ValueError, OverflowError, UnicodeDecodeError):
                continue
    return cmap


def _glyph_signature(font: TTFont, glyph_name: str) -> bytes:
    pen = RecordingPen()
    font.getGlyphSet()[glyph_name].draw(pen)
    return sha256(repr(pen.value).encode("utf-8")).digest()


@lru_cache(maxsize=16)
def _system_font_unicode_signatures(base_font: str) -> dict[bytes, str]:
    normalized = re.sub(r"^[A-Z]{6}\+", "", base_font).lower().replace(" ", "")
    filename = _WINDOWS_FONT_ALIASES.get(normalized)
    if filename is None:
        return {}
    path = Path("C:/Windows/Fonts") / filename
    if not path.is_file():
        return {}
    try:
        font = TTFont(path, lazy=True)
        matches: dict[bytes, set[str]] = {}
        for codepoint, glyph_name in (font.getBestCmap() or {}).items():
            matches.setdefault(_glyph_signature(font, glyph_name), set()).add(chr(codepoint))
        return {signature: next(iter(values)) for signature, values in matches.items() if len(values) == 1}
    except (OSError, ValueError, KeyError):
        return {}


def _font_program_unicode_map(
    font_dictionary: tuple[tuple[bytes, PdfValue], ...],
    physical: dict[tuple[int, int], PdfObject],
) -> dict[bytes, str]:
    entries = dict(font_dictionary)
    base_font = entries.get(b"BaseFont")
    descriptor_reference = _reference(entries.get(b"FontDescriptor"))
    descriptor = physical.get(descriptor_reference) if descriptor_reference is not None else None
    font_file_reference = _reference(_entry(descriptor, b"FontFile2")) if descriptor is not None else None
    font_file = physical.get(font_file_reference) if font_file_reference is not None else None
    payload = font_file.stream.decoded if font_file is not None and font_file.stream is not None else None
    if not isinstance(base_font, bytes) or not payload:
        return {}
    try:
        base_name = base_font.decode("ascii")
    except UnicodeDecodeError:
        return {}
    signatures = _system_font_unicode_signatures(base_name)
    if not signatures:
        return {}
    try:
        subset = TTFont(BytesIO(payload), lazy=True)
        code_to_glyph: dict[int, str] = {}
        for table in subset["cmap"].tables:
            code_to_glyph.update(table.cmap)
        recovered: dict[bytes, str] = {}
        for code, glyph_name in code_to_glyph.items():
            if not 0 <= code <= 255:
                continue
            character = signatures.get(_glyph_signature(subset, glyph_name))
            if character is not None:
                recovered[bytes((code,))] = character
        return recovered
    except (OSError, ValueError, KeyError):
        return {}


def _font_to_unicode_maps(
    resources: PdfValue | None,
    physical: dict[tuple[int, int], PdfObject],
) -> dict[bytes, dict[bytes, str]]:
    resources_dictionary = _as_dictionary(resources, physical)
    if resources_dictionary is None:
        return {}
    fonts_value = next((value for name, value in resources_dictionary if name == b"Font"), None)
    fonts_dictionary = _as_dictionary(fonts_value, physical)
    if fonts_dictionary is None:
        return {}
    result: dict[bytes, dict[bytes, str]] = {}
    for name, value in fonts_dictionary:
        font_reference = _reference(value)
        font_object = physical.get(font_reference) if font_reference is not None else None
        font_dictionary = font_object.dictionary if font_object is not None else _as_dictionary(value, physical)
        if font_dictionary is None:
            continue
        entries = dict(font_dictionary)
        cmap_reference = _reference(entries.get(b"ToUnicode"))
        cmap_object = physical.get(cmap_reference) if cmap_reference is not None else None
        cmap_stream = cmap_object.stream.decoded if cmap_object is not None and cmap_object.stream is not None else None
        if cmap_stream:
            parsed = _parse_tounicode_cmap(cmap_stream)
            if parsed:
                result[name] = parsed
                continue
        inferred = _font_program_unicode_map(font_dictionary, physical)
        if inferred:
            result[name] = inferred
            continue
        # Type0 fonts may carry the mapping on a descendant font.
        descendants = entries.get(b"DescendantFonts")
        if isinstance(descendants, tuple):
            for descendant in descendants:
                descendant_dictionary = _as_dictionary(descendant, physical)
                if descendant_dictionary is None:
                    continue
                descendant_cmap = _reference(dict(descendant_dictionary).get(b"ToUnicode"))
                descendant_object = physical.get(descendant_cmap) if descendant_cmap is not None else None
                descendant_stream = descendant_object.stream.decoded if descendant_object is not None and descendant_object.stream is not None else None
                if descendant_stream:
                    parsed = _parse_tounicode_cmap(descendant_stream)
                    if parsed:
                        result[name] = parsed
                        break
    return result


def _decode_text_with_cmap(payload: bytes, cmap: dict[bytes, str] | None) -> str:
    if not cmap:
        return _text_to_string(payload)
    result: list[str] = []
    max_code = max((len(code) for code in cmap), default=1)
    cursor = 0
    while cursor < len(payload):
        matched = False
        for width in range(min(max_code, len(payload) - cursor), 0, -1):
            code = payload[cursor : cursor + width]
            if code in cmap:
                result.append(cmap[code])
                cursor += width
                matched = True
                break
        if not matched:
            result.append(bytes((payload[cursor],)).decode("latin-1", errors="replace"))
            cursor += 1
    return "".join(result)


def _text_from_tokens(
    tokens: tuple[PdfToken, ...],
    fonts: frozenset[bytes],
    font_maps: dict[bytes, dict[bytes, str]] | None = None,
) -> str | None:
    in_text = False
    active_font: bytes | None = None
    operands: list[tuple[str, object]] = []
    arrays: list[list[tuple[str, object]]] = []
    output: list[str] = []
    for token in tokens:
        if token.kind == "INLINE_IMAGE":
            if in_text or arrays:
                return None
            operands.clear()
            continue
        if token.kind == "ARRAY_START":
            if len(arrays) >= _MAX_CONTENT_NESTING:
                return None
            arrays.append([])
            continue
        if token.kind == "ARRAY_END":
            if not arrays:
                return None
            value = ("ARRAY", tuple(arrays.pop()))
            if arrays:
                arrays[-1].append(value)
            else:
                operands.append(value)
            continue
        if token.kind in {"STRING", "HEX_STRING"}:
            decoded = _decode_text_token(token)
            if decoded is None:
                return None
            operand = ("TEXT", decoded)
        elif token.kind == "NAME":
            operand = ("NAME", token.value)
        elif token.kind == "NUMBER":
            operand = ("NUMBER", token.value)
        elif token.kind == "KEYWORD":
            if arrays:
                return None
            operator = token.value
            if operator == b"BT":
                if in_text:
                    return None
                in_text = True
                active_font = None
            elif operator == b"ET":
                if not in_text:
                    return None
                in_text = False
                active_font = None
            elif in_text and operator == b"Tf":
                active_font = None
                if (
                    len(operands) >= 2
                    and operands[-2][0] == "NAME"
                    and operands[-1][0] == "NUMBER"
                    and operands[-2][1] in fonts
                ):
                    try:
                        if float(operands[-1][1]) > 0:  # type: ignore[arg-type]
                            active_font = operands[-2][1]  # type: ignore[assignment]
                    except (TypeError, ValueError):
                        pass
            elif in_text and operator == b"T*":
                output.append("\n")
            elif in_text and active_font is not None:
                if operator in {b"Tj", b"'"} and operands and operands[-1][0] == "TEXT":
                    output.append(_decode_text_with_cmap(operands[-1][1], (font_maps or {}).get(active_font)))  # type: ignore[arg-type]
                elif operator == b'"' and len(operands) >= 3:
                    if operands[-3][0] == operands[-2][0] == "NUMBER" and operands[-1][0] == "TEXT":
                        output.append(_decode_text_with_cmap(operands[-1][1], (font_maps or {}).get(active_font)))  # type: ignore[arg-type]
                elif operator == b"TJ" and operands and operands[-1][0] == "ARRAY":
                    for kind, value in operands[-1][1]:  # type: ignore[union-attr]
                        if kind == "TEXT":
                            output.append(_decode_text_with_cmap(value, (font_maps or {}).get(active_font)))  # type: ignore[arg-type]
            operands.clear()
            continue
        else:
            return None
        if arrays:
            arrays[-1].append(operand)
        else:
            operands.append(operand)
    if in_text or arrays:
        return None
    return "".join(output)


def _text_to_string(payload: bytes) -> str:
    if payload.startswith(b"\xfe\xff"):
        return payload[2:].decode("utf-16-be", errors="replace")
    try:
        return payload.decode("utf-8")
    except UnicodeDecodeError:
        pass
    return payload.decode("latin-1", errors="replace")


def _extract_text(
    pages: tuple[tuple[PdfObject, PdfValue | None, tuple[PdfObject, ...]], ...],
    physical: dict[tuple[int, int], PdfObject],
    warnings: list[str],
) -> tuple[str, tuple[tuple[int, int], ...], tuple[RecoveredText, ...]]:
    chunks: list[RecoveredText] = []
    page_texts: list[tuple[int, str, tuple[int, int]]] = []
    total = 0
    for page_index, (page, resources, _) in enumerate(pages, start=1):
        page_chunks: list[str] = []
        page_ranges: list[tuple[int, int]] = []
        fonts = _usable_resource_names(resources, b"Font", physical)
        font_maps = _font_to_unicode_maps(resources, physical)
        for reference in _references(_entry(page, b"Contents")):
            content = physical.get(reference)
            stream = content.stream if content is not None else None
            if stream is None or not stream.valid:
                warnings.append("unverified_content_stream")
                continue
            if stream.decoded is None:
                warnings.append("unsupported_content_filter")
                continue
            tokens = _tokenize_content(stream.decoded)
            extracted = _text_from_tokens(tokens, fonts, font_maps) if tokens is not None else None
            if extracted is None:
                warnings.append("invalid_content_stream")
                continue
            if not extracted:
                continue
            encoded = extracted.encode("utf-8")
            remaining = _MAX_TEXT_BYTES - total
            if remaining <= 0:
                warnings.append("text_limit")
                continue
            selected = encoded[:remaining]
            text = selected.decode("utf-8", errors="ignore")
            source_range = (stream.data_offset, stream.data_end_offset)
            chunks.append(RecoveredText(text, (source_range,)))
            page_chunks.append(text)
            page_ranges.append(source_range)
            total += len(selected)
            if len(selected) < len(encoded):
                warnings.append("text_limit")
        if page_chunks:
            page_texts.append(
                (
                    page_index,
                    "\n".join(page_chunks),
                    (min(start for start, _ in page_ranges), max(end for _, end in page_ranges)),
                )
            )
    # Damaged page trees can leave valid Page objects orphaned from the
    # catalog. Recover their directly referenced content streams as additional
    # pages when they were not already visited above.
    visited_pages = {id(page) for page, _, _ in pages}
    orphan_index = len(pages) + 1
    for page in sorted(physical.values(), key=lambda item: (item.number, item.generation)):
        if id(page) in visited_pages or _entry(page, b"Type") != b"Page":
            continue
        contents = _references(_entry(page, b"Contents"))
        if not contents:
            continue
        resources = _entry(page, b"Resources")
        page_chunks: list[str] = []
        page_ranges: list[tuple[int, int]] = []
        fonts = _usable_resource_names(resources, b"Font", physical)
        font_maps = _font_to_unicode_maps(resources, physical)
        for reference in contents:
            content = physical.get(reference)
            stream = content.stream if content is not None else None
            if stream is None or not stream.valid or stream.decoded is None:
                continue
            tokens = _tokenize_content(stream.decoded)
            extracted = _text_from_tokens(tokens, fonts, font_maps) if tokens is not None else None
            if not extracted:
                continue
            remaining = _MAX_TEXT_BYTES - total
            if remaining <= 0:
                break
            text_part = extracted.encode("utf-8")[:remaining].decode("utf-8", errors="ignore")
            source_range = (stream.data_offset, stream.data_end_offset)
            chunks.append(RecoveredText(text_part, (source_range,)))
            page_chunks.append(text_part)
            page_ranges.append(source_range)
            total += len(text_part.encode("utf-8"))
        if page_chunks and page_ranges:
            page_texts.append((orphan_index, "\n".join(page_chunks), (min(a for a, _ in page_ranges), max(b for _, b in page_ranges))))
            orphan_index += 1
            warnings.append("orphan_page_recovered")
    # Last-resort recovery for damaged page dictionaries: retain unreferenced
    # content streams that contain a complete text section and decode to a
    # meaningful amount of printable text. This is intentionally conservative
    # and only activates when page-linked text is sparse.
    if sum(len(chunk.text) for chunk in chunks) < 2048:
        linked_ranges = {rng for chunk in chunks for rng in chunk.source_ranges}
        for obj in sorted(physical.values(), key=lambda item: (item.number, item.generation)):
            stream = obj.stream
            if stream is None or not stream.valid or stream.decoded is None:
                continue
            source_range = (stream.data_offset, stream.data_end_offset)
            if source_range in linked_ranges or b"BT" not in stream.decoded or b"ET" not in stream.decoded:
                continue
            tokens = _tokenize_content(stream.decoded)
            extracted = _text_from_tokens(tokens, (), {}) if tokens is not None else None
            if not extracted or sum(ch.isalnum() for ch in extracted) < 24:
                continue
            remaining = _MAX_TEXT_BYTES - total
            if remaining <= 0:
                break
            text_part = extracted.encode("utf-8")[:remaining].decode("utf-8", errors="ignore")
            chunks.append(RecoveredText(text_part, (source_range,), ("orphan_text_stream_recovered",)))
            page_texts.append((orphan_index, text_part, source_range))
            orphan_index += 1
            total += len(text_part.encode("utf-8"))
            linked_ranges.add(source_range)
            warnings.append("orphan_text_stream_recovered")
    full_text = "".join(chunk.text for chunk in chunks)
    selection = select_pdf_body(tuple(page_texts))
    if selection.full_text != full_text:
        # Page joining is the only intentional separator added by the selector.
        selection = select_pdf_body(
            tuple(
                (page_index, text.rstrip("\r\n"), source_range)
                for page_index, text, source_range in page_texts
            )
        )
    for exclusion in selection.exclusions:
        encoded = base64.urlsafe_b64encode(
            selection.full_text[exclusion.start : exclusion.end].encode("utf-8")
        ).decode("ascii")
        warnings.append(
            f"text_exclusion:{exclusion.start}:{exclusion.end}:{exclusion.reason}:{encoded}"
        )
    # Submission text follows the page-body selector so repeated headers,
    # footers and standalone page numbers do not pollute the competition TXT.
    text = selection.submission_text
    if text and full_text.endswith(("\r", "\n")):
        text += "\n"
    ranges = tuple(source_range for chunk in chunks for source_range in chunk.source_ranges)
    if selection.exclusions and text:
        chunks = [
            RecoveredText(
                text,
                ranges,
                tuple(f"filtered_{item.reason}" for item in selection.exclusions),
            )
        ]
    return text, ranges, tuple(chunks)


def _positive_integer(value: PdfValue | None) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


_ORPHAN_ASCII85_DCT_STREAM = re.compile(
    rb"<<(?P<dictionary>(?:(?!>>).){0,32768})>>[ \t\r\n]*stream(?:\r\n|\n|\r)",
    re.DOTALL,
)


def _orphan_ascii85_dct_images(
    data: bytes,
) -> tuple[tuple[RecoveredArtifact, bool, bool, bool], ...]:
    """Recover complete image streams whose PDF object header was deleted.

    This intentionally recognizes a narrow, self-contained shape: a complete
    image dictionary, an exact declared stream length, Adobe ASCII85 decoding,
    and a strictly loadable JPEG.  The stream itself remains the provenance
    range; no boundary or image bytes are synthesized.
    """
    images: list[tuple[RecoveredArtifact, bool, bool, bool]] = []
    for match in _ORPHAN_ASCII85_DCT_STREAM.finditer(data):
        dictionary = match.group("dictionary")
        if not (
            re.search(rb"/Type\s*/XObject\b", dictionary)
            and re.search(rb"/Subtype\s*/Image\b", dictionary)
            and re.search(rb"/Filter\s*\[\s*/ASCII85Decode\s*/DCTDecode\s*\]", dictionary)
        ):
            continue
        length_match = re.search(rb"/Length\s+(\d+)\b", dictionary)
        if length_match is None:
            continue
        length = int(length_match.group(1))
        start = match.end()
        end = start + length
        if length <= 0:
            continue
        encoded = data[start:min(end, len(data))]
        source_ranges = ((start, min(end, len(data))),)
        partial = False
        length_recovered = False
        ascii85_resynced = False
        ascii85_inserted_at = None
        ascii85_inserted_value = None
        try:
            payload = base64.a85decode(encoded, adobe=True)
        except (ValueError, base64.binascii.Error):
            # Some damaged PDFs retain a complete Adobe ASCII85 stream but
            # have a corrupt /Length. Accept a physical terminator only when
            # it is unique in a bounded neighborhood and the resulting JPEG
            # independently validates.
            boundary_window_end = min(len(data), max(end, start) + 32768)
            boundaries = tuple(
                boundary.start() + 2
                for boundary in re.finditer(
                    rb"~>[ \t\r\n]*endstream[ \t\r\n]*endobj\b",
                    data[start:boundary_window_end],
                )
            )
            recovered_payload = None
            if len(boundaries) == 1:
                recovered_end = start + boundaries[0]
                recovered_encoded = data[start:recovered_end]
                try:
                    decoded = base64.a85decode(recovered_encoded, adobe=True)
                except (ValueError, base64.binascii.Error):
                    pass
                else:
                    if _validated_dct_payload(decoded) is not None:
                        encoded = recovered_encoded
                        end = recovered_end
                        payload = decoded
                        recovered_payload = decoded
                        length_recovered = True
            if recovered_payload is None:
                resynced = _ascii85_single_symbol_resync(encoded)
                if resynced is not None:
                    payload, removed, consumed = resynced
                    end = start + consumed
                    source_ranges = (
                        (start, start + removed),
                        (start + removed + 1, end),
                    )
                    length_recovered = consumed != length
                    ascii85_resynced = True
                else:
                    prefix = _validated_ascii85_jpeg_prefix(encoded)
                    if prefix is None:
                        continue
                    payload, consumed, insertion = prefix
                    ascii85_inserted_at = insertion[0] if insertion is not None else None
                    ascii85_inserted_value = insertion[1] if insertion is not None else None
                    end = start + consumed
                    source_ranges = (
                        ((start, start + ascii85_inserted_at), (start + ascii85_inserted_at, end))
                        if ascii85_inserted_at is not None
                        else ((start, end),)
                    )
                    partial = insertion is None
                    length_recovered = insertion is not None and consumed != length
            else:
                source_ranges = ((start, end),)
        # The declared PDF stream may include harmless bytes after JPEG EOI.
        # Keep only the independently decodable JPEG, while retaining the full
        # declared ASCII85 stream as provenance.
        if not partial:
            payload = _validated_dct_payload(payload)
        if payload is None:
            continue
        artifact_warnings = []
        if partial:
            artifact_warnings.append("jpeg.partial_ascii85_prefix")
        if ascii85_inserted_at is not None:
            artifact_warnings.append(f"pdf.ascii85_single_symbol_insert:{start + ascii85_inserted_at}:0x{ascii85_inserted_value:02x}")
        images.append(
            (
                RecoveredArtifact(
                    "image",
                    payload,
                    "image/jpeg",
                    source_ranges,
                    tuple(artifact_warnings),
                ),
                partial,
                length_recovered,
                ascii85_resynced,
            )
        )
    return tuple(images)


def _orphan_encoded_text_streams(data: bytes, physical: dict[tuple[int, int], PdfObject]) -> tuple[RecoveredText, ...]:
    """Decode unreferenced ASCII85/Flate streams containing page text."""
    result: list[RecoveredText] = []
    pattern = re.compile(rb"<<(?P<dict>(?:(?!>>).){0,8192})>>\s*stream\r?\n", re.DOTALL)
    for match in pattern.finditer(data):
        dictionary = match.group("dict")
        if b"/ASCII85Decode" not in dictionary or b"/FlateDecode" not in dictionary:
            continue
        end = data.find(b"endstream", match.end())
        if end < 0 or end - match.end() > 2_000_000:
            continue
        encoded = data[match.end() : end].rstrip(b"\r\n")
        try:
            decoded = zlib.decompress(base64.a85decode(encoded, adobe=True))
        except Exception:
            continue
        start_bt, end_et = decoded.find(b"BT"), decoded.rfind(b"ET")
        if start_bt < 0 or end_et <= start_bt:
            continue
        payload = decoded[start_bt : end_et + 2]
        # Reuse every surviving page font map; orphan streams commonly belong
        # to a page whose dictionary was damaged, while the font object remains.
        font_names: set[bytes] = set()
        font_maps: dict[bytes, dict[bytes, str]] = {}
        for page in physical.values():
            if _entry(page, b"Type") != b"Page":
                continue
            resources = _inherited(page, b"Resources", physical)
            font_names.update(_usable_resource_names(resources, b"Font", physical))
            font_maps.update(_font_to_unicode_maps(resources, physical))
        tokens = _tokenize_content(payload)
        mapped = _text_from_tokens(tokens, frozenset(font_names), font_maps) if tokens is not None else None
        if mapped and sum(ch.isalnum() for ch in mapped) >= 16:
            result.append(RecoveredText(mapped, ((match.start(), end + len(b"endstream")),), ("orphan_encoded_text_stream",)))
            continue
        # Without a surviving font map, raw string tokens are often glyph
        # indices rather than Unicode text. Do not emit them as readable text.
    return tuple(result)


def _extract_images(
    pages: tuple[tuple[PdfObject, PdfValue | None, tuple[PdfObject, ...]], ...],
    physical: dict[tuple[int, int], PdfObject],
    duplicate_keys: frozenset[tuple[int, int]],
    data: bytes,
    warnings: list[str],
    extractable_image_keys: frozenset[tuple[int, int]],
) -> tuple[RecoveredArtifact, ...]:
    reachable_keys = {
        (obj.number, obj.generation)
        for _, _, dependencies in pages
        for obj in dependencies
        if _entry(obj, b"Subtype") == b"Image"
        and (obj.number, obj.generation) in extractable_image_keys
    }
    # A damaged page resource dictionary can lose the only reference to an
    # otherwise complete image XObject.  The image stream remains independently
    # verifiable, so retain it as a clearly-audited source artifact.
    resource_linked_keys = {
        reference
        for resource in physical.values()
        for reference in _xobject_references(
            _entry(resource, b"Resources"),
            duplicate_keys,
            physical,
        )
    }
    direct_page_image_keys = {
        reference
        for page in physical.values()
        if _entry(page, b"Type") == b"Page"
        for reference in _xobject_references(
            _inherited(page, b"Resources", physical),
            duplicate_keys,
            physical,
        )
    }
    fallback_keys = {
        key
        for key, obj in physical.items()
        if obj.standalone
        and not obj.orphan
        and _entry(obj, b"Type") == b"XObject"
        and _entry(obj, b"Subtype") == b"Image"
        and obj.stream is not None
        and obj.stream.valid
        and key not in duplicate_keys
        and (key not in resource_linked_keys or key in direct_page_image_keys)
    }
    candidates = sorted(
        {
            key: physical[key]
            for key in reachable_keys | fallback_keys
            if key in physical
        }.values(),
        key=lambda item: (item.number, item.generation),
    )
    images: list[RecoveredArtifact] = []
    digests: set[bytes] = set()
    processed_stream_ranges: list[tuple[int, int]] = []
    total = 0
    for image in candidates:
        stream = image.stream
        if (
            _entry(image, b"Type") != b"XObject"
            or stream is None
            or not stream.valid
            or not _positive_integer(_entry(image, b"Width"))
            or not _positive_integer(_entry(image, b"Height"))
            or not (0 <= stream.data_offset < stream.data_end_offset <= len(data))
        ):
            warnings.append("ambiguous_image_stream")
            continue
        stream_payload = data[stream.data_offset : stream.data_end_offset]
        processed_stream_ranges.append((stream.data_offset, stream.data_end_offset))
        payload = stream_payload
        source_range = (stream.data_offset, stream.data_end_offset)
        source_ranges_override: tuple[tuple[int, int], ...] | None = None
        payload_is_source = True
        partial_ascii85_prefix = False
        ascii85_resynced = False
        ascii85_inserted_at = None
        ascii85_inserted_value = None
        is_dct = bool(stream.filters and stream.filters[-1:] == (b"DCTDecode",))
        if is_dct and stream.decoded is not None:
            payload = stream.decoded
            payload_is_source = False
        elif stream.filters == (b"ASCII85Decode", b"DCTDecode"):
            try:
                payload = base64.a85decode(payload.strip(), adobe=True)
                payload_is_source = False
            except (ValueError, base64.binascii.Error):
                resynced = _ascii85_single_symbol_resync(payload)
                if resynced is not None:
                    payload, removed, consumed = resynced
                    source_ranges_override = (
                        (stream.data_offset, stream.data_offset + removed),
                        (stream.data_offset + removed + 1, stream.data_offset + consumed),
                    )
                    ascii85_resynced = True
                else:
                    prefix = _validated_ascii85_jpeg_prefix(payload)
                    payload = prefix[0] if prefix is not None else b""
                    if prefix is not None:
                        source_range = (stream.data_offset, stream.data_offset + prefix[1])
                        insertion = prefix[2]
                        partial_ascii85_prefix = insertion is None
                        if insertion is not None:
                            ascii85_inserted_at, ascii85_inserted_value = insertion
                            source_ranges_override = (
                                (stream.data_offset, stream.data_offset + ascii85_inserted_at),
                                (stream.data_offset + ascii85_inserted_at, stream.data_offset + prefix[1]),
                            )
                payload_is_source = False
        if is_dct:
            soi = payload.find(b"\xff\xd8")
            missing_eoi = partial_ascii85_prefix or (soi >= 0 and payload.rfind(b"\xff\xd9") < soi)
            validated_payload = payload if partial_ascii85_prefix else _validated_dct_payload(payload)
            if validated_payload is None:
                warnings.append(f"invalid_image_stream:{_object_identity(image)}")
                continue
            if missing_eoi and validated_payload.endswith(b"\xff\xd9"):
                warnings.append("jpeg.eoi_repaired")
            if partial_ascii85_prefix:
                warnings.append("jpeg.partial_ascii85_prefix")
            if ascii85_resynced:
                warnings.append("pdf.ascii85_single_symbol_resync")
            if ascii85_inserted_at is not None:
                warnings.append(f"pdf.ascii85_single_symbol_insert:{stream.data_offset + ascii85_inserted_at}:0x{ascii85_inserted_value:02x}")
            if payload_is_source and validated_payload != stream_payload:
                start = stream_payload.find(validated_payload)
                source_range = (
                    stream.data_offset + start,
                    stream.data_offset + start + len(validated_payload),
                )
            payload = validated_payload
        dictionary = dict(image.dictionary)
        colorspace = dictionary.get(b"ColorSpace")
        if isinstance(colorspace, tuple):
            colorspace = colorspace[0] if colorspace else None
        result = _decode_pdf_image(
            payload,
            width=int(dictionary[b"Width"]),
            height=int(dictionary[b"Height"]),
            bits=int(dictionary.get(b"BitsPerComponent", 8)),
            colorspace=colorspace if isinstance(colorspace, bytes) else None,
            filters=(b"DCTDecode",) if stream.filters and stream.filters[-1:] == (b"DCTDecode",) else stream.filters,
        )
        if result is None:
            warnings.append(
                f"invalid_image_stream:{_object_identity(image)}"
                if is_dct
                else "invalid_image_stream"
            )
            continue
        payload, media_type = result
        if media_type == "image/jpeg" and not _jpeg_decodes(payload):
            warnings.append(
                f"invalid_image_stream:{_object_identity(image)}"
                if is_dct
                else "invalid_image_stream"
            )
            continue
        digest = sha256(payload).digest()
        if digest in digests:
            continue
        if len(images) >= _MAX_IMAGES:
            warnings.append("image_limit")
            continue
        if len(payload) > _MAX_IMAGE_BYTES - total:
            warnings.append("image_bytes_limit")
            continue
        digests.add(digest)
        total += len(payload)
        artifact_warnings = []
        if partial_ascii85_prefix:
            artifact_warnings.append("jpeg.partial_ascii85_prefix")
        if ascii85_inserted_at is not None:
            artifact_warnings.append(f"pdf.ascii85_single_symbol_insert:{stream.data_offset + ascii85_inserted_at}:0x{ascii85_inserted_value:02x}")
        images.append(
            RecoveredArtifact(
                "image",
                payload,
                media_type,
                source_ranges_override or (source_range,),
                tuple(artifact_warnings),
            )
        )
        if (image.number, image.generation) not in reachable_keys:
            warnings.append(f"unlinked_image_xobject:{_object_identity(image)}")
    # A damaged object prefix may make a complete image invisible to the PDF
    # graph. Scan only bounded, fully decodable ASCII85+DCT streams so this is
    # an extraction of original evidence rather than a speculative repair.
    for artifact, partial, length_recovered, ascii85_resynced in _orphan_ascii85_dct_images(data):
        if partial and any(
            start <= artifact.source_ranges[0][0]
            and artifact.source_ranges[-1][1] <= end
            for start, end in processed_stream_ranges
        ):
            continue
        digest = sha256(artifact.data).digest()
        if digest in digests:
            continue
        if len(images) >= _MAX_IMAGES:
            warnings.append("image_limit")
            break
        if len(artifact.data) > _MAX_IMAGE_BYTES - total:
            warnings.append("image_bytes_limit")
            continue
        digests.add(digest)
        total += len(artifact.data)
        images.append(artifact)
        warnings.append("orphan_ascii85_dct_image")
        if partial:
            warnings.append("jpeg.partial_ascii85_prefix")
        if length_recovered:
            warnings.append("pdf.stream_length_recovered")
        if ascii85_resynced:
            warnings.append("pdf.ascii85_single_symbol_resync")
        warnings.extend(
            warning for warning in artifact.warnings
            if warning.startswith("pdf.ascii85_single_symbol_insert:")
        )
    return tuple(images)


def _deduplicate(values: list[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))


def _redundant_text_chunk(candidate: str, existing: tuple[RecoveredText, ...]) -> bool:
    """Avoid appending an orphan stream that duplicates a page-linked chunk."""
    normalized = "".join(candidate.split())
    if len(normalized) < 64:
        return False
    for chunk in existing:
        other = "".join(chunk.text.split())
        if normalized in other or other in normalized:
            return True
    return False


def extract_pdf_artifacts(data: bytes, graph: PdfGraph) -> RecoveredArtifacts:
    """Extract independently verifiable text and JPEGs from original PDF bytes."""
    if len(data) != graph.data_length or data != graph.source:
        return RecoveredArtifacts("", (), ("source_mismatch",))
    physical = _physical_objects(graph)
    warnings: list[str] = []
    extractable_image_keys = _inspect_page_stream_warnings(graph, physical, warnings)
    pages = _eligible_pages(graph, physical)
    if not pages:
        # A missing optional XObject or embedded font program must not hide a
        # separately verified page text stream.  Text extraction only needs a
        # valid content stream and usable font/ToUnicode resources.
        recovered_pages = []
        for page in sorted(physical.values(), key=lambda item: (item.number, item.generation)):
            if _entry(page, b"Type") != b"Page":
                continue
            resources = _inherited(page, b"Resources", physical)
            if not _usable_resource_names(resources, b"Font", physical):
                continue
            refs = _references(_entry(page, b"Contents"))
            if refs and all(
                (content := physical.get(reference)) is not None
                and content.stream is not None
                and content.stream.valid
                and content.stream.decoded is not None
                for reference in refs
            ):
                recovered_pages.append((page, resources, ()))
        pages = tuple(recovered_pages)
    text, text_ranges, text_chunks = _extract_text(pages, physical, warnings)
    orphan_text = _orphan_encoded_text_streams(data, physical) if len(text.encode("utf-8")) < 4096 else ()
    if orphan_text:
        orphan_text = tuple(
            chunk for chunk in orphan_text if not _redundant_text_chunk(chunk.text, text_chunks)
        )
        text_chunks = (*text_chunks, *orphan_text)
        text = "\n".join(chunk.text for chunk in text_chunks)
        text_ranges = tuple(range_ for chunk in text_chunks for range_ in chunk.source_ranges)
        warnings.append("orphan_encoded_text_stream")
    images = _extract_images(
        pages,
        physical,
        frozenset(graph.duplicate_object_keys),
        data,
        warnings,
        extractable_image_keys,
    )
    return RecoveredArtifacts(
        text,
        images,
        _deduplicate(warnings),
        text_ranges,
        text_chunks,
    )
