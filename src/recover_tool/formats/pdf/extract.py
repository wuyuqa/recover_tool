from __future__ import annotations

from collections import deque
from hashlib import sha256
from io import BytesIO
import zlib
import base64
import re

from PIL import Image

from recover_tool.core.model import RecoveredArtifact, RecoveredArtifacts, RecoveredText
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
                    "".join(page_chunks),
                    (min(start for start, _ in page_ranges), max(end for _, end in page_ranges)),
                )
            )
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
    text = selection.submission_text if selection.exclusions else full_text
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
        payload = stream_payload
        source_range = (stream.data_offset, stream.data_end_offset)
        payload_is_source = True
        is_dct = bool(stream.filters and stream.filters[-1:] == (b"DCTDecode",))
        if is_dct and stream.decoded is not None:
            payload = stream.decoded
            payload_is_source = False
        elif stream.filters == (b"ASCII85Decode", b"DCTDecode"):
            try:
                payload = base64.a85decode(payload.strip(), adobe=True)
                payload_is_source = False
            except (ValueError, base64.binascii.Error):
                payload = b""
                payload_is_source = False
        if is_dct:
            missing_eoi = payload.find(b"\xff\xd8") >= 0 and payload.rfind(b"\xff\xd9") < payload.find(b"\xff\xd8")
            validated_payload = _validated_dct_payload(payload)
            if validated_payload is None:
                warnings.append(f"invalid_image_stream:{_object_identity(image)}")
                continue
            if missing_eoi and validated_payload.endswith(b"\xff\xd9"):
                warnings.append("jpeg.eoi_repaired")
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
        images.append(
            RecoveredArtifact(
                "image",
                payload,
                media_type,
                (source_range,),
            )
        )
        if (image.number, image.generation) not in reachable_keys:
            warnings.append(f"unlinked_image_xobject:{_object_identity(image)}")
    return tuple(images)


def _deduplicate(values: list[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))


def extract_pdf_artifacts(data: bytes, graph: PdfGraph) -> RecoveredArtifacts:
    """Extract independently verifiable text and JPEGs from original PDF bytes."""
    if len(data) != graph.data_length or data != graph.source:
        return RecoveredArtifacts("", (), ("source_mismatch",))
    physical = _physical_objects(graph)
    warnings: list[str] = []
    extractable_image_keys = _inspect_page_stream_warnings(graph, physical, warnings)
    pages = _eligible_pages(graph, physical)
    text, text_ranges, text_chunks = _extract_text(pages, physical, warnings)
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
