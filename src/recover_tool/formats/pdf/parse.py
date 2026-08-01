from __future__ import annotations

import re
import zlib

from recover_tool.core.model import DamageIssue, DamagePrecision, Evidence, FileType
from recover_tool.formats.pdf.model import PdfGraph, PdfObject, PdfReference, PdfStream, PdfToken, PdfValue, PdfXrefEntry
from recover_tool.formats.pdf.tokenize import tokenize_pdf

_MAX_ISSUES = 64
_MAX_FLATE_OUTPUT = 16 * 1024 * 1024
_MAX_OBJECT_STREAM_MEMBERS = 4096
_MAX_NESTING = 64
_MAX_TOKENS = 65_536
_MAX_STRING_SCAN = 1_048_576
_MAX_NUMERIC_LEXEME = 64


def _issue(category: str, offset: int, end_offset: int, detail: str) -> DamageIssue:
    return DamageIssue(FileType.PDF, max(0, offset), max(offset, end_offset), DamagePrecision.BOUNDED, category, 2, (Evidence("pdf." + category, 0.0, offset, detail),), ("rescan_pdf_structure",))


def _parse_value(tokens: tuple[PdfToken, ...], index: int, stop: int, depth: int = 0) -> tuple[PdfValue, int]:
    token = tokens[index]
    if depth >= _MAX_NESTING:
        return token.value, index + 1
    if token.kind == "INTEGER":
        if index + 2 < stop and tokens[index + 1].kind == "INTEGER" and tokens[index + 2].value == b"R":
            return (int(token.value), int(tokens[index + 1].value), b"R"), index + 3
        return int(token.value), index + 1
    if token.kind in {"NAME", "STRING", "HEX_STRING", "KEYWORD"}:
        return token.value, index + 1
    if token.kind == "ARRAY_START":
        values: list[PdfValue] = []
        index += 1
        while index < stop and tokens[index].kind != "ARRAY_END":
            value, index = _parse_value(tokens, index, stop, depth + 1)
            values.append(value)
        return tuple(values), min(index + 1, stop)
    if token.kind == "DICT_START":
        value, index = _parse_dictionary(tokens, index, stop, depth + 1)
        return value, index
    return token.value, index + 1


def _parse_dictionary(tokens: tuple[PdfToken, ...], index: int, stop: int, depth: int = 0) -> tuple[tuple[tuple[bytes, PdfValue], ...], int]:
    entries: list[tuple[bytes, PdfValue]] = []
    index += 1
    while index < stop and tokens[index].kind != "DICT_END":
        if tokens[index].kind != "NAME" or index + 1 >= stop:
            index += 1
            continue
        key = tokens[index].value
        value, index = _parse_value(tokens, index + 1, stop, depth + 1)
        entries.append((key, value))
    return tuple(entries), min(index + 1, stop)


def _dictionary_for(tokens: tuple[PdfToken, ...], start: int, stop: int) -> tuple[tuple[bytes, PdfValue], ...]:
    for index in range(start, stop):
        if tokens[index].kind == "DICT_START":
            dictionary, _ = _parse_dictionary(tokens, index, stop)
            return dictionary
    return ()


def _references_for(tokens: tuple[PdfToken, ...], start: int, stop: int) -> tuple[PdfReference, ...]:
    references: list[PdfReference] = []
    for index in range(start, max(start, stop - 2)):
        if tokens[index].kind == tokens[index + 1].kind == "INTEGER" and tokens[index + 2].value == b"R":
            references.append(PdfReference(int(tokens[index].value), int(tokens[index + 1].value), tokens[index].offset, tokens[index + 2].end_offset))
    return tuple(references)


def _stream_for(tokens: tuple[PdfToken, ...], start: int, stop: int, dictionary: tuple[tuple[bytes, PdfValue], ...]) -> PdfStream | None:
    for index in range(start, stop):
        if tokens[index].value != b"stream":
            continue
        payload = tokens[index + 1] if index + 1 < stop and tokens[index + 1].kind == "STREAM_DATA" else None
        endstream = tokens[index + 2] if index + 2 < stop and tokens[index + 2].value == b"endstream" else None
        length_value = next((value for key, value in dictionary if key == b"Length" and isinstance(value, int)), None)
        if payload is None:
            return PdfStream(tokens[index].offset, tokens[index].end_offset, tokens[index].end_offset, tokens[index].end_offset, length_value, False)
        filters: tuple[bytes, ...] = ()
        filter_value = next((value for key, value in dictionary if key == b"Filter"), None)
        if isinstance(filter_value, bytes):
            filters = (filter_value,)
        elif isinstance(filter_value, tuple):
            filters = tuple(item for item in filter_value if isinstance(item, bytes))
        return PdfStream(tokens[index].offset, endstream.offset if endstream else payload.end_offset, payload.offset, payload.end_offset, length_value, endstream is not None, filters)
    return None


def parse_pdf(data: bytes) -> PdfGraph:
    """Build a source-ranged object graph without relying on xref."""
    tokens = tokenize_pdf(data)
    objects: list[PdfObject] = []
    issues: list[DamageIssue] = []
    if len(tokens) >= _MAX_TOKENS and tokens and tokens[-1].end_offset < len(data):
        issues.append(_issue("token_bound", tokens[-1].offset, len(data), "token count exceeded bound"))
    depth = 0
    nesting_reported = False
    for token in tokens:
        if token.kind in {"ARRAY_START", "DICT_START"}:
            depth += 1
            if depth > _MAX_NESTING and not nesting_reported:
                issues.append(_issue("nesting_bound", token.offset, token.end_offset, "container nesting exceeded bound"))
                nesting_reported = True
        elif token.kind in {"ARRAY_END", "DICT_END"}:
            depth = max(0, depth - 1)
        if token.kind == "STRING" and token.end_offset - token.offset >= _MAX_STRING_SCAN and not token.value.endswith(b")"):
            issues.append(_issue("string_scan_bound", token.offset, token.end_offset, "literal string scan exceeded bound"))
        if token.kind == "KEYWORD" and len(token.value) > _MAX_NUMERIC_LEXEME and token.value.lstrip(b"+-").isdigit():
            issues.append(_issue("numeric_lexeme_bound", token.offset, token.end_offset, "numeric lexeme exceeded bound"))
    index = 0
    while index + 2 < len(tokens):
        if tokens[index].kind != "INTEGER" or tokens[index + 1].kind != "INTEGER" or tokens[index + 2].value != b"obj":
            index += 1
            continue
        end = index + 3
        while end < len(tokens) and tokens[end].value != b"endobj":
            end += 1
        if end >= len(tokens):
            issues.append(_issue("impossible_object", tokens[index].offset, len(data), "object declaration has no endobj"))
            index += 3
            continue
        dictionary = _dictionary_for(tokens, index + 3, end)
        references = _references_for(tokens, index + 3, end)
        stream = _stream_for(tokens, index + 3, end, dictionary)
        objects.append(PdfObject(int(tokens[index].value), int(tokens[index + 1].value), tokens[index].offset, tokens[end].end_offset, tokens[index + 2].end_offset, tokens[end].offset, dictionary, references, stream))
        index = end + 1
    references = tuple(reference for obj in objects for reference in obj.references)
    keys = {(obj.number, obj.generation) for obj in objects}
    dangling = tuple(reference for reference in references if (reference.number, reference.generation) not in keys)
    duplicate_keys = tuple(sorted(key for key in keys if sum(1 for obj in objects if (obj.number, obj.generation) == key) > 1))
    if duplicate_keys:
        issues.append(_issue("duplicate_object", 0, len(data), "duplicate indirect object declaration"))
    for obj in objects:
        seen: set[bytes] = set()
        if len(obj.dictionary) != len({name for name, _ in obj.dictionary}):
            issues.append(_issue("duplicate_key", obj.body_offset, obj.body_end_offset, "duplicate dictionary key"))
        if obj.stream is None:
            continue
        if obj.stream.valid and not obj.stream.filters:
            raw = data[obj.stream.data_offset : obj.stream.data_end_offset]
            stream = PdfStream(obj.stream.marker_offset, obj.stream.end_marker_offset, obj.stream.data_offset, obj.stream.data_end_offset, obj.stream.declared_length, obj.stream.valid, obj.stream.filters, raw)
            objects[objects.index(obj)] = PdfObject(obj.number, obj.generation, obj.offset, obj.end_offset, obj.body_offset, obj.body_end_offset, obj.dictionary, obj.references, stream, obj.container_number, obj.standalone)
            continue
        if obj.stream.valid and b"FlateDecode" in obj.stream.filters:
            try:
                decoder = zlib.decompressobj()
                decoded = decoder.decompress(data[obj.stream.data_offset : obj.stream.data_end_offset], _MAX_FLATE_OUTPUT + 1)
                if len(decoded) > _MAX_FLATE_OUTPUT or decoder.unconsumed_tail:
                    issues.append(_issue("flate_expansion_bound", obj.stream.data_offset, obj.stream.data_end_offset, "Flate output exceeded bound"))
                else:
                    decoded += decoder.flush(_MAX_FLATE_OUTPUT - len(decoded) + 1)
                    if len(decoded) > _MAX_FLATE_OUTPUT:
                        issues.append(_issue("flate_expansion_bound", obj.stream.data_offset, obj.stream.data_end_offset, "Flate output exceeded bound"))
                    else:
                        stream = PdfStream(obj.stream.marker_offset, obj.stream.end_marker_offset, obj.stream.data_offset, obj.stream.data_end_offset, obj.stream.declared_length, obj.stream.valid, obj.stream.filters, decoded)
                        objects[objects.index(obj)] = PdfObject(obj.number, obj.generation, obj.offset, obj.end_offset, obj.body_offset, obj.body_end_offset, obj.dictionary, obj.references, stream, obj.container_number, obj.standalone)
            except zlib.error:
                issues.append(_issue("flate_decode", obj.stream.data_offset, obj.stream.data_end_offset, "invalid Flate stream"))
    by_key = {(obj.number, obj.generation): obj for obj in objects}
    stream_markers = sum(1 for token in tokens if token.value == b"stream")
    endstream_markers = sum(1 for token in tokens if token.value == b"endstream")
    if stream_markers > endstream_markers:
        issues.append(_issue("unmatched_stream", 0, len(data), "stream delimiter is unmatched"))
    for obj in tuple(objects):
        if _entry(obj.dictionary, b"Type") != b"ObjStm" or obj.stream is None or obj.stream.decoded is None:
            continue
        n_value = _entry(obj.dictionary, b"N")
        first_value = _entry(obj.dictionary, b"First")
        if not isinstance(n_value, int) or not isinstance(first_value, int) or n_value < 0 or first_value < 0:
            continue
        embedded = obj.stream.decoded
        header = embedded[:first_value]
        numbers = re.findall(rb"(?<!\S)(\d+)\s+(\d+)(?=\s|$)", header)
        members = min(len(numbers), n_value, _MAX_OBJECT_STREAM_MEMBERS)
        for member_index in range(members):
            number = int(numbers[member_index][0])
            relative = int(numbers[member_index][1])
            body_start = first_value + relative
            body_end = first_value + (int(numbers[member_index + 1][1]) if member_index + 1 < members else len(embedded) - first_value)
            if body_start > len(embedded):
                continue
            body = embedded[body_start:max(body_start, min(len(embedded), body_end))]
            embedded_tokens = tokenize_pdf(body)
            dictionary = _dictionary_for(embedded_tokens, 0, len(embedded_tokens))
            refs = _references_for(embedded_tokens, 0, len(embedded_tokens))
            objects.append(PdfObject(number, 0, obj.stream.data_offset + body_start, obj.stream.data_offset + body_end, obj.stream.data_offset + body_start, obj.stream.data_offset + body_end, dictionary, refs, None, obj.number, False))
    xref_entries, trailer, startxref, startxref_valid = _parse_xref(data, objects, issues)
    references = tuple(reference for obj in objects for reference in obj.references)
    keys = {(obj.number, obj.generation) for obj in objects}
    dangling = tuple(reference for reference in references if (reference.number, reference.generation) not in keys)
    streams = tuple(obj.stream for obj in objects if obj.stream is not None)
    return PdfGraph(data, len(data), tokens, tuple(objects), streams, references, xref_entries, trailer, startxref, startxref_valid, dangling, duplicate_keys, tuple(issues[:_MAX_ISSUES]), tuple(token.offset for token in tokens if token.kind == "COMMENT" and token.value.startswith(b"%PDF-")), tuple(token.offset for token in tokens if token.kind == "COMMENT" and token.value == b"%%EOF"))


def _entry(dictionary: tuple[tuple[bytes, PdfValue], ...], key: bytes) -> PdfValue | None:
    return next((value for name, value in dictionary if name == key), None)


def _parse_xref(data: bytes, objects: list[PdfObject], issues: list[DamageIssue]) -> tuple[tuple, tuple[tuple[bytes, PdfValue], ...], int | None, bool]:
    start_match = list(re.finditer(rb"(?:^|\r?\n)startxref\s*(\d+)", data[-1_048_576:]))
    startxref = int(start_match[-1].group(1)) if start_match else None
    xref_stream_object = next((obj for obj in objects if obj.offset == startxref and _entry(obj.dictionary, b"Type") == b"XRef"), None)
    valid_start = startxref is not None and startxref < len(data) and (data.startswith(b"xref", startxref) or xref_stream_object is not None)
    if startxref is not None and not valid_start:
        issues.append(_issue("startxref_mismatch", startxref, min(len(data), startxref + 1), "startxref does not point to xref"))
    xref_entries = []
    trailer: tuple[tuple[bytes, PdfValue], ...] = ()
    if xref_stream_object is not None and xref_stream_object.stream is not None and xref_stream_object.stream.decoded is not None:
        widths = _entry(xref_stream_object.dictionary, b"W")
        size = _entry(xref_stream_object.dictionary, b"Size")
        indices = _entry(xref_stream_object.dictionary, b"Index")
        if isinstance(widths, tuple) and len(widths) >= 3 and isinstance(size, int):
            pairs = indices if isinstance(indices, tuple) and len(indices) % 2 == 0 else (0, size)
            cursor = 0
            for pair_index in range(0, len(pairs), 2):
                first = pairs[pair_index]; count = pairs[pair_index + 1]
                if not isinstance(first, int) or not isinstance(count, int):
                    continue
                for number in range(first, first + min(count, _MAX_OBJECT_STREAM_MEMBERS)):
                    width = sum(item for item in widths if isinstance(item, int))
                    if cursor + width > len(xref_stream_object.stream.decoded):
                        break
                    fields = []
                    field_cursor = cursor
                    for field_width in widths[:3]:
                        field_width = field_width if isinstance(field_width, int) else 0
                        raw = xref_stream_object.stream.decoded[field_cursor : field_cursor + field_width]
                        fields.append(int.from_bytes(raw, "big") if field_width else 0)
                        field_cursor += field_width
                    cursor += width
                    kind, offset, generation = fields
                    in_use = kind == 1
                    actual = next((obj for obj in objects if obj.number == number and obj.generation == generation), None)
                    matches = (actual is not None and actual.offset == offset) if in_use else None
                    xref_entries.append(PdfXrefEntry(number, generation, offset, in_use, xref_stream_object.offset, matches))
                    if in_use and matches is False:
                        issues.append(_issue("xref_mismatch", offset, min(len(data), offset + 1), "xref stream offset differs from object declaration"))
        trailer = xref_stream_object.dictionary
        return tuple(xref_entries), trailer, startxref, bool(valid_start and xref_entries)
    classic = startxref if valid_start and startxref is not None and data.startswith(b"xref", startxref) else -1
    if classic >= 0:
        tail = data[classic : min(len(data), classic + 1_048_576)]
        section = re.search(rb"xref\s*\r?\n(.*?)(?:\r?\ntrailer\b)", tail, re.S)
        if section:
            lines = section.group(1).splitlines()
            cursor = 0
            while cursor < len(lines):
                header = re.fullmatch(rb"\s*(\d+)\s+(\d+)\s*", lines[cursor])
                if not header:
                    cursor += 1
                    continue
                first, count = int(header.group(1)), int(header.group(2))
                cursor += 1
                for number in range(first, first + count):
                    if cursor >= len(lines):
                        break
                    row = re.fullmatch(rb"\s*(\d{10})\s+(\d{5})\s+([nf])\s*", lines[cursor])
                    if row:
                        offset = int(row.group(1)); generation = int(row.group(2)); in_use = row.group(3) == b"n"
                        actual = next((obj for obj in objects if obj.number == number and obj.generation == generation), None)
                        matches = (actual is not None and actual.offset == offset) if in_use else None
                        xref_entries.append(PdfXrefEntry(number, generation, offset, in_use, classic, matches))
                        if in_use and matches is False:
                            issues.append(_issue("xref_mismatch", offset, min(len(data), offset + 1), "xref offset differs from object declaration"))
                    cursor += 1
            trailer_start = data.find(b"trailer", classic)
            if trailer_start >= 0:
                trailer_tokens = tokenize_pdf(data[trailer_start + 7 : min(len(data), trailer_start + 4096)])
                trailer = _dictionary_for(trailer_tokens, 0, len(trailer_tokens))
    return tuple(xref_entries), trailer, startxref, bool(valid_start and xref_entries)
