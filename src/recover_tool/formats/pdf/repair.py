from __future__ import annotations

import base64
import re
from io import BytesIO

from PIL import Image

from recover_tool.core.model import (
    DamageIssue,
    DamagePrecision,
    Evidence,
    FileType,
    PatchOp,
    PatchOpKind,
    PatchPlan,
)
from recover_tool.formats.pdf.model import PdfGraph, PdfObject, PdfReal, PdfToken, PdfValue
from recover_tool.formats.pdf.parse import parse_pdf
from recover_tool.formats.pdf.serialize import (
    CanonicalObject,
    canonical_object_from_source,
    serialize_canonical,
    serialize_dictionary,
    valid_classic_object_key,
)
from recover_tool.formats.pdf.tokenize import tokenize_pdf_relaxed
_MAX_DIAGNOSTIC_ISSUES = 64
_MAX_DEPENDENCIES = 4096
_MAX_CONTENT_STREAM_BYTES = 1_048_576
_MAX_CONTENT_TOKENS = 65_536
_MAX_CONTENT_NESTING = 64
_MAX_CONTENT_NUMERIC_LEXEME = 64
_MAX_INLINE_IMAGE_PARAMETERS = 256
_PATH_OPERANDS = {b"m": 2, b"l": 2, b"c": 6, b"v": 4, b"y": 4, b"re": 4}
_PATH_PAINT_OPERATORS = {b"S", b"s", b"f", b"F", b"f*", b"B", b"B*", b"b", b"b*"}
_CONTENT_WHITESPACE = b"\x00\x09\x0a\x0c\x0d\x20"
_CONTENT_DELIMITERS = b"()<>[]{}/%"
_CONTENT_NUMBER = re.compile(rb"[+-]?(?:\d+(?:\.\d*)?|\.\d+)\Z")
_REPORTLAB_BINARY_COMMENT_PREFIX = b"%\x93\x8c\x8b\x9e"
_REPORTLAB_HEADER_INSERTION = b"PDF-1.3\n%"
_EOF_INSERTION = b"%%EOF\n"
_ORPHAN_ASCII85_DCT_STREAM = re.compile(
    rb"<<(?P<dictionary>(?:(?!>>).){0,32768})>>[ \t\r\n]*stream(?:\r\n|\n|\r)",
    re.DOTALL,
)


def _entry(obj: PdfObject, key: bytes) -> PdfValue | None:
    return next((value for name, value in obj.dictionary if name == key), None)


def _reference(value: PdfValue | None) -> tuple[int, int] | None:
    if (
        isinstance(value, tuple)
        and len(value) == 3
        and isinstance(value[0], int)
        and isinstance(value[1], int)
        and value[2] == b"R"
    ):
        return value[0], value[1]
    return None


def _references(value: PdfValue | None) -> tuple[tuple[int, int], ...]:
    reference = _reference(value)
    if reference is not None:
        return (reference,)
    if not isinstance(value, tuple):
        return ()
    if all(isinstance(item, tuple) and len(item) == 2 for item in value):
        return tuple(ref for _, child in value for ref in _references(child))  # type: ignore[misc]
    return tuple(ref for child in value for ref in _references(child))


def _issue(category: str, graph: PdfGraph, detail: str) -> DamageIssue:
    return DamageIssue(
        FileType.PDF,
        0,
        graph.data_length,
        DamagePrecision.BOUNDED,
        category,
        2,
        (Evidence(f"pdf.{category}", 0.0, 0, detail),),
        ("canonical_pdf_reconstruction",),
    )


def _reportlab_header_repair(data: bytes) -> PatchPlan | None:
    if data.startswith(b"%PDF-"):
        return None
    if not data.startswith(_REPORTLAB_BINARY_COMMENT_PREFIX):
        return None
    first_line_end = data.find(b"\n", 0, 256)
    first_line = data[: first_line_end if first_line_end >= 0 else min(len(data), 256)]
    if b"ReportLab Generated PDF document" not in first_line:
        return None
    operations = [
        PatchOp(
            PatchOpKind.INSERT,
            1,
            0,
            _REPORTLAB_HEADER_INSERTION,
            "restore the missing PDF header version before the surviving ReportLab binary comment",
        )
    ]
    if b"%%EOF" not in data[-1024:] and re.search(rb"startxref\s+\d+\s*\Z", data):
        operations.append(
            PatchOp(
                PatchOpKind.INSERT,
                len(data),
                0,
                _EOF_INSERTION,
                "restore the missing EOF marker after a complete startxref value",
            )
        )
    return PatchPlan(
        "pdf.reportlab_header_repair",
        tuple(operations),
        (
            "the source starts with a surviving ReportLab binary PDF comment",
            "object bytes and stream payloads are preserved without canonical rewriting",
        ),
        estimated_cost=float(sum(len(operation.data) for operation in operations)),
        source_preservation=1.0,
    )


def diagnose_pdf(data: bytes, graph: PdfGraph) -> tuple[DamageIssue, ...]:
    del data
    issues = list(graph.issues[:_MAX_DIAGNOSTIC_ISSUES])
    if not graph.startxref_valid and len(issues) < _MAX_DIAGNOSTIC_ISSUES:
        issues.append(_issue("missing_xref", graph, "classic xref reconstruction is required"))
    if not any(_entry(obj, b"Type") == b"Catalog" and obj.standalone for obj in graph.objects):
        if len(issues) < _MAX_DIAGNOSTIC_ISSUES:
            issues.append(_issue("missing_catalog", graph, "no physical Catalog object survives"))
    if not any(_entry(obj, b"Type") == b"Pages" and obj.standalone for obj in graph.objects):
        if len(issues) < _MAX_DIAGNOSTIC_ISSUES:
            issues.append(_issue("missing_pages_root", graph, "no physical Pages object survives"))
    return tuple(issues)


def _physical_objects(graph: PdfGraph) -> dict[tuple[int, int], PdfObject]:
    """Return one serializable standalone object per physical generation."""
    candidates: dict[tuple[int, int], list[PdfObject]] = {}
    for obj in graph.objects:
        key = (obj.number, obj.generation)
        if (
            obj.standalone
            and _safe_object_range(obj, graph)
            and valid_classic_object_key(*key)
        ):
            candidates.setdefault(key, []).append(obj)
    xref_locations = {
        (entry.number, entry.generation, entry.offset)
        for entry in graph.xref_entries
        if entry.in_use and not entry.compressed and entry.matches_object is True
    }
    selected: dict[tuple[int, int], PdfObject] = {}
    for key, objects in candidates.items():
        matched = [obj for obj in objects if (*key, obj.offset) in xref_locations]
        pool = matched or objects
        selected[key] = max(pool, key=lambda item: item.offset)
    return selected


def _safe_object_range(obj: PdfObject, graph: PdfGraph) -> bool:
    source_end = min(graph.data_length, len(graph.source))
    if not (
        0 <= obj.offset < obj.end_offset <= source_end
        and obj.offset <= obj.body_offset <= obj.body_end_offset <= obj.end_offset
    ):
        return False
    if obj.stream is None:
        return True
    return (
        obj.stream.valid
        and obj.body_offset <= obj.stream.marker_offset < obj.stream.data_offset
        <= obj.stream.data_end_offset <= obj.stream.end_marker_offset
        <= obj.body_end_offset
    )


def _matching_xref_locations(graph: PdfGraph) -> set[tuple[int, int, int]]:
    return {
        (entry.number, entry.generation, entry.offset)
        for entry in graph.xref_entries
        if entry.in_use and not entry.compressed and entry.matches_object is True
    }


def _preferred_objects_by_number(
    graph: PdfGraph,
    objects: tuple[PdfObject, ...],
) -> dict[int, PdfObject]:
    candidates: dict[int, list[PdfObject]] = {}
    for obj in objects:
        candidates.setdefault(obj.number, []).append(obj)
    xref_locations = _matching_xref_locations(graph)
    preferred: dict[int, PdfObject] = {}
    for number, numbered in candidates.items():
        matched = [
            obj
            for obj in numbered
            if (obj.number, obj.generation, obj.offset) in xref_locations
        ]
        preferred[number] = max(matched or numbered, key=lambda item: (item.generation, item.offset))
    return preferred


def _trailer_reference(graph: PdfGraph, key: bytes) -> tuple[int, int] | None:
    return _reference(next((value for name, value in graph.trailer if name == key), None))


def _inherited(
    page: PdfObject,
    key: bytes,
    physical: dict[tuple[int, int], PdfObject],
) -> PdfValue | None:
    current = page
    visited: set[tuple[int, int]] = set()
    for _ in range(64):
        value = _entry(current, key)
        if value is not None:
            return value
        parent = _reference(_entry(current, b"Parent"))
        if parent is None or parent in visited or parent not in physical:
            return None
        visited.add(parent)
        current = physical[parent]
    return None


def _is_media_box(value: PdfValue | None) -> bool:
    return isinstance(value, tuple) and len(value) == 4 and all(isinstance(item, (int, PdfReal)) for item in value)


def _dependency_closure(
    seeds: tuple[tuple[int, int], ...],
    physical: dict[tuple[int, int], PdfObject],
    graph: PdfGraph,
) -> tuple[PdfObject, ...] | None:
    pending = list(seeds)
    selected: dict[tuple[int, int], PdfObject] = {}
    selected_numbers: dict[int, int] = {}
    duplicate_keys = set(graph.duplicate_object_keys)
    while pending and len(selected) < _MAX_DEPENDENCIES:
        key = pending.pop()
        if key in selected:
            continue
        obj = physical.get(key)
        if (
            obj is None
            or key in duplicate_keys
            or not obj.standalone
            or not _safe_object_range(obj, graph)
            or (obj.number in selected_numbers and selected_numbers[obj.number] != obj.generation)
        ):
            return None
        selected[key] = obj
        selected_numbers[obj.number] = obj.generation
        if obj.body_kind == "DICT_START":
            for name, value in obj.dictionary:
                if obj.stream is not None and name == b"Length":
                    continue
                pending.extend(_references(value))
        else:
            pending.extend((reference.number, reference.generation) for reference in obj.references)
    if pending:
        return None
    return tuple(selected.values())


def _dependency_closure_relaxed(
    seeds: tuple[tuple[int, int], ...],
    physical: dict[tuple[int, int], PdfObject],
    graph: PdfGraph,
) -> tuple[PdfObject, ...]:
    """Collect available dependencies while skipping damaged optional refs."""
    pending = list(seeds)
    selected: dict[tuple[int, int], PdfObject] = {}
    while pending and len(selected) < _MAX_DEPENDENCIES:
        key = pending.pop()
        if key in selected:
            continue
        obj = physical.get(key)
        if obj is None or not obj.standalone or not _safe_object_range(obj, graph):
            continue
        selected[key] = obj
        if obj.body_kind == "DICT_START":
            for name, value in obj.dictionary:
                if obj.stream is not None and name == b"Length":
                    continue
                pending.extend(_references(value))
        else:
            pending.extend((reference.number, reference.generation) for reference in obj.references)
    return tuple(selected.values())


def _has_text(token: PdfToken) -> bool:
    if token.kind not in {"STRING", "HEX_STRING"} or len(token.value) < 2:
        return False
    return bool(token.value[1:-1].strip(b"\x00\x09\x0a\x0c\x0d\x20"))


def _scan_content_string(payload: bytes, offset: int) -> int | None:
    depth = 1
    cursor = offset + 1
    while cursor < len(payload):
        byte = payload[cursor]
        if byte == 0x5C:
            cursor += 2
            continue
        if byte == 0x28:
            depth += 1
            if depth > _MAX_CONTENT_NESTING:
                return None
        elif byte == 0x29:
            depth -= 1
            if depth == 0:
                return cursor + 1
        cursor += 1
    return None


def _inline_image_end(payload: bytes, marker_end: int, parameters: tuple[PdfToken, ...]) -> int | None:
    values: dict[bytes, PdfToken] = {}
    index = 0
    while index + 1 < len(parameters):
        key = parameters[index]
        if key.kind == "NAME":
            values[key.value] = parameters[index + 1]
            index += 2
        else:
            index += 1
    if b"F" in values or b"Filter" in values:
        return None
    width_token = values.get(b"W") or values.get(b"Width")
    height_token = values.get(b"H") or values.get(b"Height")
    bits_token = values.get(b"BPC") or values.get(b"BitsPerComponent")
    color_token = values.get(b"CS") or values.get(b"ColorSpace")
    if not all(token is not None and token.kind == "NUMBER" for token in (width_token, height_token, bits_token)):
        return None
    try:
        width = int(width_token.value)
        height = int(height_token.value)
        bits = int(bits_token.value)
    except ValueError:
        return None
    components = {
        b"G": 1,
        b"DeviceGray": 1,
        b"RGB": 3,
        b"DeviceRGB": 3,
        b"CMYK": 4,
        b"DeviceCMYK": 4,
    }.get(color_token.value if color_token is not None and color_token.kind == "NAME" else b"")
    if width <= 0 or height <= 0 or bits not in {1, 2, 4, 8, 16} or components is None:
        return None
    row_bytes = (width * components * bits + 7) // 8
    image_bytes = row_bytes * height
    if image_bytes <= 0 or image_bytes > _MAX_CONTENT_STREAM_BYTES:
        return None
    if marker_end >= len(payload) or payload[marker_end] not in _CONTENT_WHITESPACE:
        return None
    data_start = marker_end + (2 if payload.startswith(b"\r\n", marker_end) else 1)
    data_end = data_start + image_bytes
    if data_end >= len(payload) or payload[data_end] not in _CONTENT_WHITESPACE:
        return None
    end_marker = data_end
    while end_marker < len(payload) and payload[end_marker] in _CONTENT_WHITESPACE:
        end_marker += 1
    if not payload.startswith(b"EI", end_marker):
        return None
    marker_boundary = end_marker + 2
    if marker_boundary < len(payload) and payload[marker_boundary] not in _CONTENT_WHITESPACE + _CONTENT_DELIMITERS:
        return None
    return marker_boundary


def _tokenize_content(payload: bytes) -> tuple[PdfToken, ...] | None:
    if not payload or len(payload) > _MAX_CONTENT_STREAM_BYTES:
        return None
    tokens: list[PdfToken] = []
    inline_parameters: list[PdfToken] | None = None
    inline_start = 0
    array_depth = 0
    offset = 0
    while offset < len(payload) and len(tokens) < _MAX_CONTENT_TOKENS:
        byte = payload[offset]
        if byte in _CONTENT_WHITESPACE:
            offset += 1
            continue
        if byte == 0x25:
            while offset < len(payload) and payload[offset] not in (0x0A, 0x0D):
                offset += 1
            continue
        if byte == 0x28:
            end = _scan_content_string(payload, offset)
            if end is None:
                return None
            token = PdfToken("STRING", payload[offset:end], offset, end)
        elif byte == 0x3C:
            if payload.startswith(b"<<", offset):
                return None
            end = payload.find(b">", offset + 1)
            if end < 0 or any(item not in b"0123456789abcdefABCDEF\x00\x09\x0a\x0c\x0d\x20" for item in payload[offset + 1 : end]):
                return None
            end += 1
            token = PdfToken("HEX_STRING", payload[offset:end], offset, end)
        elif byte == 0x2F:
            end = offset + 1
            while end < len(payload) and payload[end] not in _CONTENT_WHITESPACE + _CONTENT_DELIMITERS:
                end += 1
            token = PdfToken("NAME", payload[offset + 1 : end], offset, end)
        elif byte in (0x5B, 0x5D):
            if byte == 0x5B:
                array_depth += 1
                if array_depth > _MAX_CONTENT_NESTING:
                    return None
            else:
                if array_depth == 0:
                    return None
                array_depth -= 1
            end = offset + 1
            token = PdfToken("ARRAY_START" if byte == 0x5B else "ARRAY_END", payload[offset:end], offset, end)
        elif byte in b")>{}":
            return None
        else:
            end = offset
            while end < len(payload) and payload[end] not in _CONTENT_WHITESPACE + _CONTENT_DELIMITERS:
                end += 1
            if end == offset:
                return None
            value = payload[offset:end]
            numeric = len(value) <= _MAX_CONTENT_NUMERIC_LEXEME and _CONTENT_NUMBER.fullmatch(value)
            token = PdfToken("NUMBER" if numeric else "KEYWORD", value, offset, end)

        if inline_parameters is not None:
            if token.kind == "KEYWORD" and token.value == b"ID":
                image_end = _inline_image_end(payload, token.end_offset, tuple(inline_parameters))
                if image_end is None:
                    return None
                tokens.append(PdfToken("INLINE_IMAGE", payload[inline_start:image_end], inline_start, image_end))
                inline_parameters = None
                offset = image_end
                continue
            inline_parameters.append(token)
            if len(inline_parameters) > _MAX_INLINE_IMAGE_PARAMETERS:
                return None
        elif token.kind == "KEYWORD" and token.value == b"BI":
            inline_parameters = []
            inline_start = token.offset
        else:
            tokens.append(token)
        offset = token.end_offset
    if offset < len(payload) or inline_parameters is not None or array_depth or not tokens:
        return None
    return tuple(tokens)


def _as_dictionary(
    value: PdfValue | None,
    physical: dict[tuple[int, int], PdfObject],
) -> tuple[tuple[bytes, PdfValue], ...] | None:
    reference = _reference(value)
    if reference is not None:
        obj = physical.get(reference)
        return obj.dictionary if obj is not None and obj.dictionary else None
    if isinstance(value, tuple) and all(
        isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], bytes) for item in value
    ):
        return value  # type: ignore[return-value]
    return None


def _number_array(value: PdfValue | None, length: int | None = None) -> bool:
    return (
        isinstance(value, tuple)
        and (length is None or len(value) == length)
        and all(isinstance(item, (int, PdfReal)) and not isinstance(item, bool) for item in value)
    )


def _usable_font(entries: dict[bytes, PdfValue], physical: dict[tuple[int, int], PdfObject]) -> bool:
    if entries.get(b"Type") != b"Font":
        return False
    subtype = entries.get(b"Subtype")
    base_font = entries.get(b"BaseFont")
    if subtype in {b"Type1", b"MMType1", b"TrueType"}:
        return isinstance(base_font, bytes) and bool(base_font)
    if subtype == b"Type0":
        descendants = entries.get(b"DescendantFonts")
        return (
            isinstance(base_font, bytes)
            and bool(base_font)
            and isinstance(entries.get(b"Encoding"), bytes)
            and isinstance(descendants, tuple)
            and bool(descendants)
            and all(_as_dictionary(item, physical) is not None for item in descendants)
        )
    if subtype == b"Type3":
        return (
            _number_array(entries.get(b"FontBBox"), 4)
            and _number_array(entries.get(b"FontMatrix"), 6)
            and _as_dictionary(entries.get(b"CharProcs"), physical) is not None
            and entries.get(b"Encoding") is not None
            and isinstance(entries.get(b"FirstChar"), int)
            and not isinstance(entries.get(b"FirstChar"), bool)
            and isinstance(entries.get(b"LastChar"), int)
            and not isinstance(entries.get(b"LastChar"), bool)
            and _number_array(entries.get(b"Widths"))
        )
    return False


def _usable_xobject(entries: dict[bytes, PdfValue], resource: PdfObject | None) -> bool:
    if (
        resource is None
        or resource.stream is None
        or not resource.stream.valid
        or entries.get(b"Type") != b"XObject"
    ):
        return False
    subtype = entries.get(b"Subtype")
    if subtype == b"Form":
        return _number_array(entries.get(b"BBox"), 4)
    if subtype != b"Image":
        return False
    width = entries.get(b"Width")
    height = entries.get(b"Height")
    if (
        not isinstance(width, int)
        or isinstance(width, bool)
        or width <= 0
        or not isinstance(height, int)
        or isinstance(height, bool)
        or height <= 0
    ):
        return False
    bits = entries.get(b"BitsPerComponent")
    image_mask = entries.get(b"ImageMask")
    if image_mask == b"true":
        return bits is None or bits == 1
    if image_mask is not None and image_mask != b"false":
        return False
    return isinstance(bits, int) and not isinstance(bits, bool) and bits in {1, 2, 4, 8, 16} and entries.get(b"ColorSpace") is not None


def _usable_shading(entries: dict[bytes, PdfValue], resource: PdfObject | None) -> bool:
    if entries.get(b"Type") not in {None, b"Shading"} or entries.get(b"ColorSpace") is None:
        return False
    shading_type = entries.get(b"ShadingType")
    if not isinstance(shading_type, int) or isinstance(shading_type, bool) or shading_type not in range(1, 8):
        return False
    if shading_type == 1:
        return entries.get(b"Function") is not None
    if shading_type in {2, 3}:
        coordinate_count = 4 if shading_type == 2 else 6
        return _number_array(entries.get(b"Coords"), coordinate_count) and entries.get(b"Function") is not None
    if resource is None or resource.stream is None or not resource.stream.valid:
        return False
    required_integers = (b"BitsPerCoordinate", b"BitsPerComponent", b"BitsPerFlag")
    if any(
        not isinstance(entries.get(key), int)
        or isinstance(entries.get(key), bool)
        or entries.get(key) <= 0
        for key in required_integers
    ):
        return False
    if not _number_array(entries.get(b"Decode")):
        return False
    return shading_type != 5 or (
        isinstance(entries.get(b"VerticesPerRow"), int)
        and not isinstance(entries.get(b"VerticesPerRow"), bool)
        and entries.get(b"VerticesPerRow") >= 2
    )


def _usable_resource_names(
    resources: PdfValue | None,
    category: bytes,
    physical: dict[tuple[int, int], PdfObject],
) -> frozenset[bytes]:
    resources_dictionary = _as_dictionary(resources, physical)
    if resources_dictionary is None:
        return frozenset()
    category_value = next((value for name, value in resources_dictionary if name == category), None)
    category_dictionary = _as_dictionary(category_value, physical)
    if category_dictionary is None:
        return frozenset()
    usable: set[bytes] = set()
    for name, value in category_dictionary:
        reference = _reference(value)
        direct = _as_dictionary(value, physical)
        resource = physical.get(reference) if reference is not None else None
        dictionary = resource.dictionary if resource is not None else direct
        if dictionary is None:
            continue
        entries = dict(dictionary)
        if category == b"Font" and _usable_font(entries, physical):
            usable.add(name)
        elif category == b"XObject" and _usable_xobject(entries, resource):
            usable.add(name)
        elif category == b"Shading" and _usable_shading(entries, resource):
            usable.add(name)
    return frozenset(usable)


def _positive_number(operand: tuple[str, object]) -> bool:
    if operand[0] != "NUMBER" or not isinstance(operand[1], bytes):
        return False
    try:
        return float(operand[1]) > 0.0
    except ValueError:
        return False


def _content_has_rendering_evidence(
    payload: bytes,
    resources: PdfValue | None,
    physical: dict[tuple[int, int], PdfObject],
) -> bool:
    tokens = _tokenize_content(payload)
    if tokens is None:
        return False
    fonts = _usable_resource_names(resources, b"Font", physical)
    xobjects = _usable_resource_names(resources, b"XObject", physical)
    shadings = _usable_resource_names(resources, b"Shading", physical)

    in_text = False
    active_font: bytes | None = None
    has_path = False
    operands: list[tuple[str, object]] = []
    arrays: list[bool] = []
    for token in tokens:
        if token.kind == "INLINE_IMAGE":
            if in_text or arrays:
                return False
            return True
        if token.kind == "ARRAY_START":
            if len(arrays) >= _MAX_CONTENT_NESTING:
                return False
            arrays.append(False)
            continue
        if token.kind == "ARRAY_END":
            if not arrays:
                return False
            has_text = arrays.pop()
            if arrays:
                arrays[-1] = arrays[-1] or has_text
            else:
                operands.append(("ARRAY_TEXT", has_text))
            continue
        if arrays:
            if _has_text(token):
                arrays[-1] = True
            continue
        if token.kind == "NAME":
            operands.append(("NAME", token.value))
            continue
        if token.kind == "NUMBER":
            operands.append(("NUMBER", token.value))
            continue
        if token.kind in {"STRING", "HEX_STRING"}:
            operands.append(("TEXT", _has_text(token)))
            continue
        if token.kind != "KEYWORD":
            return False
        operator = token.value
        if operator == b"BT":
            if in_text or arrays:
                return False
            in_text = True
            operands.clear()
            continue
        if operator == b"ET":
            if not in_text:
                return False
            in_text = False
            operands.clear()
            continue
        if in_text and operator == b"Tf":
            active_font = None
            if len(operands) >= 2 and operands[-2][0] == "NAME" and _positive_number(operands[-1]):
                font_name = operands[-2][1]
                if isinstance(font_name, bytes) and font_name in fonts:
                    active_font = font_name
            operands.clear()
            continue
        if not in_text and operator == b"Do" and operands and operands[-1][0] == "NAME" and operands[-1][1] in xobjects:
            return True
        if not in_text and operator == b"sh" and operands and operands[-1][0] == "NAME" and operands[-1][1] in shadings:
            return True
        if in_text:
            if active_font is not None and operator in {b"Tj", b"'"} and operands and operands[-1] == ("TEXT", True):
                return True
            if active_font is not None and operator == b"TJ" and operands and operands[-1] == ("ARRAY_TEXT", True):
                return True
            if active_font is not None and operator == b'"' and len(operands) >= 3:
                if operands[-3][0] == operands[-2][0] == "NUMBER" and operands[-1] == ("TEXT", True):
                    return True
        if not in_text and operator in _PATH_OPERANDS and len(operands) >= _PATH_OPERANDS[operator]:
            required = operands[-_PATH_OPERANDS[operator] :]
            if all(operand[0] == "NUMBER" for operand in required):
                has_path = True
        elif not in_text and operator == b"h" and has_path:
            pass
        elif operator in _PATH_PAINT_OPERATORS:
            if not in_text and has_path:
                return True
            has_path = False
        elif operator == b"n":
            has_path = False
        operands.clear()
    return False


def _page_candidate(
    graph: PdfGraph,
    page: PdfObject,
    physical: dict[tuple[int, int], PdfObject],
) -> tuple[PdfValue, PdfValue | None, tuple[PdfObject, ...]] | None:
    media_box = _inherited(page, b"MediaBox", physical)
    if not _is_media_box(media_box):
        return None
    contents = _entry(page, b"Contents")
    content_refs = _references(contents)
    if not content_refs:
        return None
    resources = _inherited(page, b"Resources", physical)
    has_rendering_content = False
    for reference in content_refs:
        content = physical.get(reference)
        if content is None or content.stream is None or not content.stream.valid:
            return None
        if content.stream.decoded is not None and _content_has_rendering_evidence(
            content.stream.decoded, resources, physical
        ):
            has_rendering_content = True
    if not has_rendering_content:
        return None
    resource_refs = _references(resources)
    dependencies = _dependency_closure(content_refs + resource_refs, physical, graph)
    if dependencies is None:
        return None
    return media_box, resources, dependencies


def _page_body(
    page: PdfObject,
    parent: tuple[int, int],
    media_box: PdfValue,
    resources: PdfValue | None,
) -> bytes:
    kept = {b"Type", b"MediaBox", b"CropBox", b"Rotate", b"UserUnit", b"Contents", b"Resources"}
    entries = tuple((key, value) for key, value in page.dictionary if key in kept)
    overrides: dict[bytes, PdfValue] = {b"Type": b"Page", b"Parent": (*parent, b"R"), b"MediaBox": media_box}
    if resources is not None:
        overrides[b"Resources"] = resources
    return serialize_dictionary(entries, overrides=overrides)


def _source_preservation(graph: PdfGraph, selected: tuple[CanonicalObject, ...]) -> float:
    all_ranges = {
        (obj.offset, obj.end_offset)
        for obj in graph.objects
        if obj.standalone and 0 <= obj.offset < obj.end_offset <= graph.data_length
    }
    selected_ranges = {
        source_range
        for obj in selected
        for source_range in obj.source_ranges
        if 0 <= source_range[0] < source_range[1] <= graph.data_length
    }
    denominator = sum(end - start for start, end in all_ranges)
    numerator = sum(end - start for start, end in selected_ranges)
    return min(1.0, numerator / denominator) if denominator else 0.0


def _verified_image_xobjects(
    data: bytes,
    physical: dict[tuple[int, int], PdfObject],
) -> tuple[tuple[bytes, int, int, bytes, tuple[int, int]], ...]:
    """Return complete DCT image streams that can be rendered independently."""
    images: list[tuple[bytes, int, int, bytes, tuple[int, int]]] = []
    digests: set[bytes] = set()
    for obj in sorted(physical.values(), key=lambda item: (item.number, item.generation)):
        entries = dict(obj.dictionary)
        stream = obj.stream
        if (
            entries.get(b"Type") != b"XObject"
            or entries.get(b"Subtype") != b"Image"
            or stream is None
            or not stream.valid
            or not isinstance(entries.get(b"Width"), int)
            or not isinstance(entries.get(b"Height"), int)
            or entries.get(b"Width", 0) <= 0
            or entries.get(b"Height", 0) <= 0
            or entries.get(b"Width", 0) * entries.get(b"Height", 0) > 32_000_000
            or entries.get(b"BitsPerComponent", 8) != 8
            or stream.filters not in {(b"DCTDecode",), (b"ASCII85Decode", b"DCTDecode")}
            or not (0 <= stream.data_offset < stream.data_end_offset <= len(data))
        ):
            continue
        payload = data[stream.data_offset : stream.data_end_offset]
        if stream.filters == (b"ASCII85Decode", b"DCTDecode"):
            try:
                payload = base64.a85decode(payload.strip(), adobe=True)
            except (ValueError, base64.binascii.Error):
                continue
        start = payload.find(b"\xff\xd8")
        end = payload.rfind(b"\xff\xd9")
        if start < 0 or end <= start:
            continue
        payload = payload[start : end + 2]
        try:
            with Image.open(BytesIO(payload)) as image:
                image.verify()
            with Image.open(BytesIO(payload)) as image:
                image.load()
                width, height = image.size
                colorspace = {"RGB": b"DeviceRGB", "L": b"DeviceGray", "CMYK": b"DeviceCMYK"}.get(image.mode)
        except (OSError, SyntaxError, ValueError):
            continue
        if (
            colorspace is None
            or (width, height) != (entries[b"Width"], entries[b"Height"])
            or payload in digests
        ):
            continue
        digests.add(payload)
        images.append((payload, width, height, colorspace, (stream.data_offset, stream.data_end_offset)))
    # Object headers are commonly destroyed independently of their following
    # dictionary and stream.  These candidates have no graph identity, so
    # accept only a declared, bounded ASCII85+DCT stream that decodes and
    # renders exactly at the dimensions stated by the surviving dictionary.
    for match in _ORPHAN_ASCII85_DCT_STREAM.finditer(data):
        dictionary = match.group("dictionary")
        if not (
            re.search(rb"/Type\s*/XObject\b", dictionary)
            and re.search(rb"/Subtype\s*/Image\b", dictionary)
            and re.search(rb"/Filter\s*\[\s*/ASCII85Decode\s*/DCTDecode\s*\]", dictionary)
        ):
            continue
        width_match = re.search(rb"/Width\s+(\d+)\b", dictionary)
        height_match = re.search(rb"/Height\s+(\d+)\b", dictionary)
        length_match = re.search(rb"/Length\s+(\d+)\b", dictionary)
        colorspace_match = re.search(rb"/ColorSpace\s*/(DeviceRGB|DeviceGray|DeviceCMYK)\b", dictionary)
        if width_match is None or height_match is None or length_match is None or colorspace_match is None:
            continue
        width, height, length = (int(width_match.group(1)), int(height_match.group(1)), int(length_match.group(1)))
        if width <= 0 or height <= 0 or width * height > 32_000_000 or length <= 0:
            continue
        start = match.end()
        end = start + length
        if end > len(data):
            continue
        try:
            decoded = base64.a85decode(data[start:end], adobe=True)
        except (ValueError, base64.binascii.Error):
            continue
        jpeg_start = decoded.find(b"\xff\xd8")
        jpeg_end = decoded.rfind(b"\xff\xd9")
        if jpeg_start < 0 or jpeg_end <= jpeg_start:
            continue
        payload = decoded[jpeg_start : jpeg_end + 2]
        try:
            with Image.open(BytesIO(payload)) as image:
                image.verify()
            with Image.open(BytesIO(payload)) as image:
                image.load()
                decoded_width, decoded_height = image.size
                colorspace = {"RGB": b"DeviceRGB", "L": b"DeviceGray", "CMYK": b"DeviceCMYK"}.get(image.mode)
        except (OSError, SyntaxError, ValueError):
            continue
        if (
            colorspace is None
            or (decoded_width, decoded_height) != (width, height)
            or colorspace != colorspace_match.group(1)
            or payload in digests
        ):
            continue
        digests.add(payload)
        images.append((payload, width, height, colorspace, (start, end)))
    return tuple(images)


def _image_xobject_reconstruction_plan(
    data: bytes,
    physical: dict[tuple[int, int], PdfObject],
) -> PatchPlan | None:
    """Build pages solely from complete, independently verified source images."""
    images = _verified_image_xobjects(data, physical)
    if not images:
        return None
    objects: list[CanonicalObject] = []
    page_numbers: list[int] = []
    for index, (payload, width, height, colorspace, _) in enumerate(images):
        page_number = 3 + index * 3
        content_number = page_number + 1
        image_number = page_number + 2
        page_numbers.append(page_number)
        content = f"q {width} 0 0 {height} 0 0 cm /Im0 Do Q".encode("ascii")
        page_body = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {width} {height}] ".encode("ascii")
            + f"/Resources << /XObject << /Im0 {image_number} 0 R >> >> /Contents {content_number} 0 R >>".encode("ascii")
        )
        content_body = b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"\nendstream"
        image_body = (
            b"<< /Type /XObject /Subtype /Image /Width "
            + str(width).encode("ascii")
            + b" /Height "
            + str(height).encode("ascii")
            + b" /ColorSpace /"
            + colorspace
            + b" /BitsPerComponent 8 /Filter /DCTDecode /Length "
            + str(len(payload)).encode("ascii")
            + b" >>\nstream\n"
            + payload
            + b"\nendstream"
        )
        objects.extend(
            (
                CanonicalObject(page_number, 0, page_body),
                CanonicalObject(content_number, 0, content_body),
                CanonicalObject(image_number, 0, image_body),
            )
        )
    pages = b"<< /Type /Pages /Kids [" + b" ".join(f"{number} 0 R".encode("ascii") for number in page_numbers) + b"] /Count " + str(len(page_numbers)).encode("ascii") + b" >>"
    objects.extend((CanonicalObject(1, 0, b"<< /Type /Catalog /Pages 2 0 R >>"), CanonicalObject(2, 0, pages)))
    try:
        output = serialize_canonical(tuple(objects), (1, 0))
    except ValueError:
        return None
    preservation = sum(end - start for _, _, _, _, (start, end) in images) / len(data) if data else 0.0
    return PatchPlan(
        "pdf.image_xobject_reconstruction",
        (
            PatchOp(
                PatchOpKind.REPLACE,
                0,
                len(data),
                output,
                "wrap only independently verified source JPEG XObjects in new PDF pages",
            ),
        ),
        (
            "each page contains one complete source JPEG image",
            "no text, page layout, or image bytes are inferred",
        ),
        estimated_cost=1.0 - min(1.0, preservation),
        source_preservation=min(1.0, preservation),
    )


def _text_page_reconstruction_plan(
    data: bytes,
    graph: PdfGraph,
    physical: dict[tuple[int, int], PdfObject],
) -> PatchPlan | None:
    """Rebuild text pages when only optional image/font-program resources are absent."""
    records: list[tuple[PdfObject, PdfValue, tuple[PdfObject, ...]]] = []
    dependencies: dict[tuple[int, int], PdfObject] = {}
    content_objects: dict[tuple[int, int], PdfObject] = {}

    for page in sorted(physical.values(), key=lambda item: (item.number, item.generation)):
        if _entry(page, b"Type") != b"Page":
            continue
        media_box = _inherited(page, b"MediaBox", physical)
        resources = _inherited(page, b"Resources", physical)
        resource_dict = _as_dictionary(resources, physical)
        content_refs = _references(_entry(page, b"Contents"))
        if not _is_media_box(media_box) or resource_dict is None or not content_refs:
            continue
        # XObjects are deliberately excluded here.  A missing image must not
        # invalidate source-proven text and vector drawing operations.
        text_resources = tuple((name, value) for name, value in resource_dict if name != b"XObject")
        if not _usable_resource_names(text_resources, b"Font", physical):
            continue
        streams: list[PdfObject] = []
        for reference in content_refs:
            content = physical.get(reference)
            if (
                content is None
                or content.stream is None
                or not content.stream.valid
                or content.stream.decoded is None
                or not _content_has_rendering_evidence(content.stream.decoded, text_resources, physical)
            ):
                streams = []
                break
            streams.append(content)
        if not streams:
            continue

        pending = list(_references(text_resources))
        local: dict[tuple[int, int], PdfObject] = {}
        while pending and len(local) < _MAX_DEPENDENCIES:
            key = pending.pop()
            if key in local:
                continue
            obj = physical.get(key)
            if obj is None or not obj.standalone or not _safe_object_range(obj, graph):
                # Missing embedded font programs are optional at render time;
                # every other missing dependency rejects this page.
                continue
            local[key] = obj
            for name, value in obj.dictionary:
                if _entry(obj, b"Type") == b"FontDescriptor" and name in {b"FontFile", b"FontFile2", b"FontFile3"}:
                    continue
                if obj.stream is not None and name == b"Length":
                    continue
                pending.extend(_references(value))
        if not local:
            continue
        dependencies.update(local)
        for stream in streams:
            content_objects[(stream.number, stream.generation)] = stream
        records.append((page, media_box, text_resources))

    if not records:
        return None
    maximum = max((obj.number for obj in graph.objects), default=0)
    pages_number, catalog_number = maximum + 1, maximum + 2
    if not valid_classic_object_key(catalog_number, 0):
        return None
    canonical: dict[int, CanonicalObject] = {}
    for obj in dependencies.values():
        drop = frozenset({b"FontFile", b"FontFile2", b"FontFile3"}) if _entry(obj, b"Type") == b"FontDescriptor" else frozenset()
        canonical[obj.number] = (
            CanonicalObject(obj.number, obj.generation, serialize_dictionary(obj.dictionary, drop=drop), ())
            if drop
            else canonical_object_from_source(graph, obj)
        )
    for stream in content_objects.values():
        payload = re.sub(rb"/[^\s/<>\[\]()]+\s+Do\s*", b"", stream.stream.decoded or b"")
        body = serialize_dictionary(
            stream.dictionary,
            overrides={b"Length": len(payload)},
            drop=frozenset({b"Filter", b"DecodeParms"}),
        ) + b"\nstream\n" + payload + b"\nendstream"
        canonical[stream.number] = CanonicalObject(stream.number, stream.generation, body, ())
    for page, media_box, resources in records:
        body = serialize_dictionary(
            page.dictionary,
            overrides={b"Type": b"Page", b"Parent": (pages_number, 0, b"R"), b"MediaBox": media_box, b"Resources": resources},
            drop=frozenset({b"Annots"}),
        )
        canonical[page.number] = CanonicalObject(page.number, page.generation, body, ())
    canonical[pages_number] = CanonicalObject(
        pages_number, 0,
        serialize_dictionary((), overrides={b"Type": b"Pages", b"Kids": tuple((page.number, page.generation, b"R") for page, _, _ in records), b"Count": len(records)}),
        (),
    )
    canonical[catalog_number] = CanonicalObject(catalog_number, 0, serialize_dictionary((), overrides={b"Type": b"Catalog", b"Pages": (pages_number, 0, b"R")}), ())
    try:
        output = serialize_canonical(tuple(canonical.values()), (catalog_number, 0))
    except ValueError:
        return None
    return PatchPlan(
        "pdf.text_page_reconstruction",
        (PatchOp(PatchOpKind.REPLACE, 0, len(data), output, "rebuild source-proven text pages without unresolved optional image/font-program resources"),),
        ("only verified text streams and resolvable font resources are retained", "unresolved XObject calls and optional embedded font programs are omitted rather than inferred"),
        estimated_cost=1.0,
        source_preservation=0.0,
    )


def _generate_pdf_plans(data: bytes, graph: PdfGraph) -> tuple[PatchPlan, ...]:
    plans: list[PatchPlan] = []
    header_plan = _reportlab_header_repair(data)
    if header_plan is not None:
        plans.append(header_plan)
    physical = _physical_objects(graph)
    page_records: list[tuple[PdfObject, PdfValue, PdfValue | None, tuple[PdfObject, ...]]] = []
    fallback_pages: list[PdfObject] = []
    for page in sorted(physical.values(), key=lambda item: (item.number, item.generation)):
        if _entry(page, b"Type") != b"Page":
            continue
        candidate = _page_candidate(graph, page, physical)
        if candidate is not None:
            page_records.append((page, *candidate))
        else:
            fallback_pages.append(page)
    # Salvage pages whose MediaBox or rendering hints were damaged while their
    # content stream and dependency graph remain intact. Reuse a verified
    # sibling MediaBox, and retain only valid stream-backed pages.
    fallback_media = page_records[0][1] if page_records else (0, 0, 612, 792)
    for page in fallback_pages if len(data) > 1_000_000 else ():
        refs = _references(_entry(page, b"Contents"))
        if not refs or any((physical.get(ref) is None or physical[ref].stream is None or not physical[ref].stream.valid) for ref in refs):
            continue
        resources = _inherited(page, b"Resources", physical)
        dependencies = (
            _dependency_closure_relaxed(refs + _references(resources), physical, graph)
            if len(data) > 1_000_000
            else _dependency_closure(refs + _references(resources), physical, graph)
        )
        if dependencies is not None:
            page_records.append((page, fallback_media, resources, dependencies))
    required = tuple(
        obj
        for page, _, _, dependencies in page_records
        for obj in (page, *dependencies)
    )
    preferred = _preferred_objects_by_number(graph, required)
    page_records = [
        record
        for record in page_records
        if all(
            preferred.get(obj.number) == obj
            for obj in (record[0], *record[3])
        )
    ]
    if not page_records:
        image_plan = _image_xobject_reconstruction_plan(data, physical)
        if image_plan is not None:
            plans.append(image_plan)
        return tuple(plans)

    maximum = max((obj.number for obj in graph.objects), default=0)
    catalog_candidates = tuple(
        obj for obj in physical.values() if _entry(obj, b"Type") == b"Catalog"
    )
    catalogs = sorted(
        _preferred_objects_by_number(graph, catalog_candidates).values(),
        key=lambda item: (item.number, item.generation),
    )
    trailer_root = _trailer_reference(graph, b"Root")
    catalog = physical.get(trailer_root) if trailer_root is not None else None
    if catalog is None or _entry(catalog, b"Type") != b"Catalog":
        catalog = catalogs[0] if catalogs else None
    pages_root_candidates = tuple(
        obj for obj in physical.values() if _entry(obj, b"Type") == b"Pages"
    )
    pages_roots = sorted(
        _preferred_objects_by_number(graph, pages_root_candidates).values(),
        key=lambda item: (item.number, item.generation),
    )
    catalog_pages = _reference(_entry(catalog, b"Pages")) if catalog is not None else None
    pages_root = physical.get(catalog_pages) if catalog_pages is not None else None
    if pages_root is None or _entry(pages_root, b"Type") != b"Pages":
        pages_root = pages_roots[0] if pages_roots else None
    pages_number = pages_root.number if pages_root is not None else maximum + 1
    catalog_number = catalog.number if catalog is not None else maximum + (2 if pages_root is None else 1)
    pages_generation = pages_root.generation if pages_root is not None else 0
    renumbered_pages_root = pages_number == catalog_number
    if renumbered_pages_root:
        pages_number = maximum + 1
        pages_generation = 0
        if not valid_classic_object_key(pages_number, pages_generation):
            return tuple(plans)
    root_key = (catalog_number, catalog.generation if catalog is not None else 0)
    pages_key = (pages_number, pages_generation)

    page_records = [
        record
        for record in page_records
        if all(
            obj.number not in {catalog_number, pages_number}
            for obj in (record[0], *record[3])
        )
    ]
    if not page_records:
        return tuple(plans)

    canonical: dict[int, CanonicalObject] = {}
    for page, media_box, resources, dependencies in page_records:
        canonical[page.number] = CanonicalObject(
            page.number,
            page.generation,
            _page_body(page, pages_key, media_box, resources),
            (),
        )
        for dependency in dependencies:
            existing = canonical.get(dependency.number)
            serialized = canonical_object_from_source(graph, dependency)
            if existing is not None and existing != serialized:
                return tuple(plans)
            canonical[dependency.number] = serialized

    page_refs: PdfValue = tuple((page.number, page.generation, b"R") for page, *_ in page_records)
    pages_body = serialize_dictionary(
        (),
        overrides={b"Type": b"Pages", b"Kids": page_refs, b"Count": len(page_records)},
    )
    selected_physical = {
        (obj.number, obj.generation, obj.offset): obj
        for page, _, _, dependencies in page_records
        for obj in (page, *dependencies)
    }
    orphan_object_count = sum(obj.orphan for obj in selected_physical.values())
    resynchronized_page_count = sum(
        page.orphan or any(dependency.orphan for dependency in dependencies)
        for page, _, _, dependencies in page_records
    )
    catalog_body = serialize_dictionary(
        (),
        overrides={
            b"Type": b"Catalog",
            b"Pages": (*pages_key, b"R"),
            b"RecoverToolOrphanObjectCount": orphan_object_count,
            b"RecoverToolResynchronizedPageCount": resynchronized_page_count,
        },
    )
    canonical[pages_number] = CanonicalObject(
        pages_number,
        pages_key[1],
        pages_body,
        (),
    )
    canonical[catalog_number] = CanonicalObject(
        catalog_number,
        root_key[1],
        catalog_body,
        (),
    )

    try:
        output = serialize_canonical(tuple(canonical.values()), root_key)
    except ValueError:
        return tuple(plans)
    preservation = _source_preservation(graph, tuple(canonical.values()))
    assumptions = [
        "only standalone physical objects are serialized",
        "stream payloads require an unambiguous parsed boundary",
        "pages without resolvable content and MediaBox are excluded",
    ]
    if orphan_object_count:
        assumptions.append("resynchronized orphan objects have independently verified source boundaries")
    if renumbered_pages_root:
        assumptions.append("Catalog and Pages roots sharing an object number are structurally renumbered")
    plans.append(
        PatchPlan(
            "canonical_pdf_reconstruction",
            (
                PatchOp(
                    PatchOpKind.REPLACE,
                    0,
                    len(data),
                    output,
                    "replace damaged structure with parser-derived canonical PDF",
                ),
            ),
            tuple(assumptions),
            estimated_cost=1.0 - preservation,
            source_preservation=preservation,
        ),
    )
    # Always offer a loadable image-only fallback. A malformed page tree can
    # leave canonical reconstruction with dangling optional font references;
    # independently verified JPEG XObjects still provide valid PDF pages and
    # preserve the highest-confidence visual payload.
    image_plan = _image_xobject_reconstruction_plan(data, physical)
    if image_plan is not None and image_plan not in plans:
        plans.append(image_plan)
    return tuple(plans)


def generate_pdf_plans(data: bytes, graph: PdfGraph) -> tuple[PatchPlan, ...]:
    """Offer strict and independently verifiable joined-marker reconstructions."""
    plans = list(_generate_pdf_plans(data, graph))
    relaxed = parse_pdf(data, tokenizer=tokenize_pdf_relaxed)
    for plan in _generate_pdf_plans(data, relaxed):
        if plan not in plans:
            plans.append(plan)
    return tuple(plans)
