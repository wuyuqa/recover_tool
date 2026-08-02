from __future__ import annotations

import base64
import re
import zlib
from collections import Counter

from recover_tool.core.model import DamageIssue, DamagePrecision, Evidence, FileType
from recover_tool.formats.pdf.model import PdfGraph, PdfObject, PdfReal, PdfReference, PdfStream, PdfToken, PdfValue, PdfXrefEntry
from recover_tool.formats.pdf.tokenize import tokenize_pdf

_MAX_ISSUES = 64
_MAX_FLATE_OUTPUT = 16 * 1024 * 1024
_MAX_OBJECT_STREAM_MEMBERS = 4096
_MAX_NESTING = 64
_MAX_TOKENS = 65_536
_MAX_STRING_SCAN = 1_048_576
_MAX_NUMERIC_LEXEME = 64
_MAX_XREF_WORK = 4096
_MAX_XREF_FIELD_WIDTH = 8
_LINE_END = rb"(?:\r\n|\r|\n)"


def _issue(category: str, offset: int, end_offset: int, detail: str) -> DamageIssue:
    return DamageIssue(FileType.PDF, max(0, offset), max(offset, end_offset), DamagePrecision.BOUNDED, category, 2, (Evidence("pdf." + category, 0.0, offset, detail),), ("rescan_pdf_structure",))


def _bounded_decimal(raw: bytes, issues: list[DamageIssue], offset: int, end_offset: int | None = None) -> int | None:
    if not raw or len(raw) > _MAX_NUMERIC_LEXEME or not raw.isdigit():
        _add_issue(issues, _issue("numeric_lexeme_bound", offset, end_offset if end_offset is not None else offset + len(raw), "numeric lexeme exceeded bound"))
        return None
    return int(raw)


def _add_issue(issues: list[DamageIssue], issue: DamageIssue) -> None:
    if len(issues) < _MAX_ISSUES:
        issues.append(issue)


def _parse_value(tokens: tuple[PdfToken, ...], index: int, stop: int, depth: int = 0) -> tuple[PdfValue, int]:
    token = tokens[index]
    if depth >= _MAX_NESTING:
        return token.value, index + 1
    if token.kind == "INTEGER":
        if index + 2 < stop and tokens[index + 1].kind == "INTEGER" and tokens[index + 2].value == b"R":
            return (int(token.value), int(tokens[index + 1].value), b"R"), index + 3
        return int(token.value), index + 1
    if token.kind == "REAL":
        return PdfReal(token.value), index + 1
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


def _decode_stream_filters(raw: bytes, filters: tuple[bytes, ...]) -> bytes:
    decoded = raw
    for filter_name in filters:
        if filter_name == b"ASCII85Decode":
            decoded = base64.a85decode(decoded, adobe=True)
            if len(decoded) > _MAX_FLATE_OUTPUT:
                raise ValueError("ASCII85 output exceeded bound")
        elif filter_name == b"FlateDecode":
            decoder = zlib.decompressobj()
            inflated = decoder.decompress(decoded, _MAX_FLATE_OUTPUT + 1)
            if len(inflated) > _MAX_FLATE_OUTPUT or decoder.unconsumed_tail:
                raise ValueError("Flate output exceeded bound")
            inflated += decoder.flush(_MAX_FLATE_OUTPUT - len(inflated) + 1)
            if len(inflated) > _MAX_FLATE_OUTPUT:
                raise ValueError("Flate output exceeded bound")
            decoded = inflated
        else:
            raise NotImplementedError(filter_name)
    return decoded


def parse_pdf(data: bytes) -> PdfGraph:
    """Build a source-ranged object graph without relying on xref."""
    tokens = tokenize_pdf(data)
    objects: list[PdfObject] = []
    issues: list[DamageIssue] = []
    if len(tokens) >= _MAX_TOKENS and tokens and tokens[-1].end_offset < len(data):
        _add_issue(issues, _issue("token_bound", tokens[-1].offset, len(data), "token count exceeded bound"))
    depth = 0
    nesting_reported = False
    for token in tokens:
        if token.kind in {"ARRAY_START", "DICT_START"}:
            depth += 1
            if depth > _MAX_NESTING and not nesting_reported:
                _add_issue(issues, _issue("nesting_bound", token.offset, token.end_offset, "container nesting exceeded bound"))
                nesting_reported = True
        elif token.kind in {"ARRAY_END", "DICT_END"}:
            depth = max(0, depth - 1)
        if token.kind == "STRING" and token.end_offset - token.offset >= _MAX_STRING_SCAN and not token.value.endswith(b")"):
            _add_issue(issues, _issue("string_scan_bound", token.offset, token.end_offset, "literal string scan exceeded bound"))
        if token.kind == "KEYWORD" and len(token.value) > _MAX_NUMERIC_LEXEME and token.value.lstrip(b"+-").isdigit():
            _add_issue(issues, _issue("numeric_lexeme_bound", token.offset, token.end_offset, "numeric lexeme exceeded bound"))
    index = 0
    while index + 2 < len(tokens):
        if tokens[index].kind != "INTEGER" or tokens[index + 1].kind != "INTEGER" or tokens[index + 2].value != b"obj":
            index += 1
            continue
        end = index + 3
        while end < len(tokens) and tokens[end].value != b"endobj":
            end += 1
        if end >= len(tokens):
            _add_issue(issues, _issue("impossible_object", tokens[index].offset, len(data), "object declaration has no endobj"))
            index += 3
            continue
        number = _bounded_decimal(tokens[index].value, issues, tokens[index].offset)
        generation = _bounded_decimal(tokens[index + 1].value, issues, tokens[index + 1].offset)
        if number is None or generation is None:
            index = end + 1
            continue
        dictionary = _dictionary_for(tokens, index + 3, end)
        references = _references_for(tokens, index + 3, end)
        stream = _stream_for(tokens, index + 3, end, dictionary)
        objects.append(PdfObject(number, generation, tokens[index].offset, tokens[end].end_offset, tokens[index + 2].end_offset, tokens[end].offset, dictionary, references, stream))
        index = end + 1
    references = tuple(reference for obj in objects for reference in obj.references)
    object_counts = Counter((obj.number, obj.generation) for obj in objects)
    keys = set(object_counts)
    dangling = tuple(reference for reference in references if (reference.number, reference.generation) not in keys)
    duplicate_keys = tuple(sorted(key for key, count in object_counts.items() if count > 1))
    if duplicate_keys:
        _add_issue(issues, _issue("duplicate_object", 0, len(data), "duplicate indirect object declaration"))
    for object_index, obj in enumerate(tuple(objects)):
        if len(obj.dictionary) != len({name for name, _ in obj.dictionary}):
            _add_issue(issues, _issue("duplicate_key", obj.body_offset, obj.body_end_offset, "duplicate dictionary key"))
        if obj.stream is None:
            continue
        if obj.stream.valid and not obj.stream.filters:
            raw = data[obj.stream.data_offset : obj.stream.data_end_offset]
            stream = PdfStream(obj.stream.marker_offset, obj.stream.end_marker_offset, obj.stream.data_offset, obj.stream.data_end_offset, obj.stream.declared_length, obj.stream.valid, obj.stream.filters, raw)
            objects[object_index] = PdfObject(obj.number, obj.generation, obj.offset, obj.end_offset, obj.body_offset, obj.body_end_offset, obj.dictionary, obj.references, stream, obj.container_number, obj.standalone, obj.decoded_offset, obj.decoded_end_offset, obj.container_index)
            continue
        if obj.stream.valid and b"FlateDecode" in obj.stream.filters:
            try:
                decoded = _decode_stream_filters(
                    data[obj.stream.data_offset : obj.stream.data_end_offset],
                    obj.stream.filters,
                )
                stream = PdfStream(obj.stream.marker_offset, obj.stream.end_marker_offset, obj.stream.data_offset, obj.stream.data_end_offset, obj.stream.declared_length, obj.stream.valid, obj.stream.filters, decoded)
                objects[object_index] = PdfObject(obj.number, obj.generation, obj.offset, obj.end_offset, obj.body_offset, obj.body_end_offset, obj.dictionary, obj.references, stream, obj.container_number, obj.standalone, obj.decoded_offset, obj.decoded_end_offset, obj.container_index)
            except ValueError as error:
                category = "flate_expansion_bound" if "bound" in str(error) else "flate_decode"
                _add_issue(issues, _issue(category, obj.stream.data_offset, obj.stream.data_end_offset, str(error)))
            except (NotImplementedError, zlib.error):
                _add_issue(issues, _issue("flate_decode", obj.stream.data_offset, obj.stream.data_end_offset, "invalid Flate stream"))
    stream_markers = sum(1 for token in tokens if token.value == b"stream")
    endstream_markers = sum(1 for token in tokens if token.value == b"endstream")
    if stream_markers > endstream_markers:
        _add_issue(issues, _issue("unmatched_stream", 0, len(data), "stream delimiter is unmatched"))
    for obj in tuple(objects):
        if _entry(obj.dictionary, b"Type") != b"ObjStm" or obj.stream is None or obj.stream.decoded is None:
            continue
        n_value = _entry(obj.dictionary, b"N")
        first_value = _entry(obj.dictionary, b"First")
        if not isinstance(n_value, int) or not isinstance(first_value, int) or n_value < 0 or first_value < 0:
            continue
        embedded = obj.stream.decoded
        header = embedded[:first_value]
        numbers: list[tuple[bytes, bytes]] = []
        member_limit = min(n_value, _MAX_OBJECT_STREAM_MEMBERS)
        if member_limit:
            for match in re.finditer(rb"(?<!\S)(\d+)\s+(\d+)(?=\s|$)", header):
                numbers.append((match.group(1), match.group(2)))
                if len(numbers) >= member_limit:
                    break
        members = len(numbers)
        for member_index in range(members):
            number = _bounded_decimal(numbers[member_index][0], issues, obj.offset, obj.end_offset)
            relative = _bounded_decimal(numbers[member_index][1], issues, obj.offset, obj.end_offset)
            if number is None or relative is None:
                continue
            body_start = first_value + relative
            if member_index + 1 < members:
                next_relative = _bounded_decimal(numbers[member_index + 1][1], issues, obj.offset, obj.end_offset)
                if next_relative is None:
                    continue
                body_end = first_value + next_relative
            else:
                body_end = len(embedded)
            if body_start > len(embedded):
                continue
            body = embedded[body_start:max(body_start, min(len(embedded), body_end))]
            embedded_tokens = tokenize_pdf(body)
            dictionary = _dictionary_for(embedded_tokens, 0, len(embedded_tokens))
            raw_refs = _references_for(embedded_tokens, 0, len(embedded_tokens))
            refs = tuple(
                PdfReference(
                    ref.number,
                    ref.generation,
                    obj.offset,
                    obj.end_offset,
                    obj.number,
                    body_start + ref.offset,
                    body_start + ref.end_offset,
                )
                for ref in raw_refs
            )
            if len(dictionary) != len({name for name, _ in dictionary}):
                _add_issue(issues, _issue("duplicate_key", obj.offset, obj.end_offset, "duplicate embedded dictionary key"))
            objects.append(PdfObject(number, 0, obj.offset, obj.end_offset, obj.body_offset, obj.body_end_offset, dictionary, refs, None, obj.number, False, body_start, body_end, member_index))
    xref_entries, trailer, startxref, startxref_valid = _parse_xref(data, objects, issues)
    references = tuple(reference for obj in objects for reference in obj.references)
    object_counts = Counter((obj.number, obj.generation) for obj in objects)
    keys = set(object_counts)
    dangling = tuple(reference for reference in references if (reference.number, reference.generation) not in keys)
    duplicate_keys = tuple(sorted(key for key, count in object_counts.items() if count > 1))
    if duplicate_keys and not any(issue.category == "duplicate_object" for issue in issues):
        _add_issue(issues, _issue("duplicate_object", 0, len(data), "duplicate indirect object declaration"))
    streams = tuple(obj.stream for obj in objects if obj.stream is not None)
    return PdfGraph(data, len(data), tokens, tuple(objects), streams, references, xref_entries, trailer, startxref, startxref_valid, dangling, duplicate_keys, tuple(issues), tuple(token.offset for token in tokens if token.kind == "COMMENT" and token.value.startswith(b"%PDF-")), tuple(token.offset for token in tokens if token.kind == "COMMENT" and token.value == b"%%EOF"))


def _entry(dictionary: tuple[tuple[bytes, PdfValue], ...], key: bytes) -> PdfValue | None:
    return next((value for name, value in dictionary if name == key), None)


def _parse_xref(data: bytes, objects: list[PdfObject], issues: list[DamageIssue]) -> tuple[tuple, tuple[tuple[bytes, PdfValue], ...], int | None, bool]:
    physical_locations = {(obj.number, obj.generation, obj.offset) for obj in objects if obj.standalone}
    compressed_locations = {(obj.number, obj.container_number, obj.container_index) for obj in objects if not obj.standalone}
    tail_start = max(0, len(data) - 1_048_576)
    start_match = list(re.finditer(rb"(?:^|\r\n|\r|\n)startxref[\x00\x09\x0a\x0c\x0d\x20]*(\d+)", data[tail_start:]))
    startxref = None
    startxref_source = None
    if start_match:
        raw_startxref = start_match[-1].group(1)
        startxref_source = tail_start + start_match[-1].start(1)
        startxref = _bounded_decimal(raw_startxref, issues, startxref_source)
    xref_stream_object = next((obj for obj in objects if obj.offset == startxref and _entry(obj.dictionary, b"Type") == b"XRef"), None)
    valid_start = startxref is not None and startxref < len(data) and (data.startswith(b"xref", startxref) or xref_stream_object is not None)
    if startxref is not None and not valid_start:
        issue_offset = startxref_source if startxref_source is not None else 0
        _add_issue(issues, _issue("startxref_mismatch", issue_offset, min(len(data), issue_offset + len(str(startxref))), "startxref does not point to xref"))
    xref_entries: list[PdfXrefEntry] = []
    trailer: tuple[tuple[bytes, PdfValue], ...] = ()
    xref_work = 0
    bound_reported = False
    xref_complete = True

    def report_xref_bound(offset: int, end_offset: int) -> None:
        nonlocal bound_reported, xref_complete
        xref_complete = False
        if not bound_reported:
            _add_issue(issues, _issue("xref_entry_bound", offset, end_offset, "xref work exceeded global bound"))
            bound_reported = True

    if xref_stream_object is not None and xref_stream_object.stream is not None and xref_stream_object.stream.decoded is not None:
        widths = _entry(xref_stream_object.dictionary, b"W")
        size = _entry(xref_stream_object.dictionary, b"Size")
        indices = _entry(xref_stream_object.dictionary, b"Index")
        if isinstance(widths, tuple) and len(widths) >= 3 and isinstance(size, int):
            pairs = indices if isinstance(indices, tuple) and len(indices) % 2 == 0 else (0, size)
            cursor = 0
            field_widths = widths[:3]
            if not all(isinstance(item, int) and 0 <= item <= _MAX_XREF_FIELD_WIDTH for item in field_widths):
                _add_issue(issues, _issue("xref_field_bound", xref_stream_object.offset, xref_stream_object.end_offset, "xref field width is invalid or excessive"))
                trailer = xref_stream_object.dictionary
                return (), trailer, startxref, False
            width = sum(field_widths)
            for pair_index in range(0, len(pairs), 2):
                if xref_work >= _MAX_XREF_WORK:
                    report_xref_bound(xref_stream_object.offset, xref_stream_object.end_offset)
                    break
                xref_work += 1
                first = pairs[pair_index]
                count = pairs[pair_index + 1]
                if not isinstance(first, int) or not isinstance(count, int) or first < 0 or count < 0:
                    xref_complete = False
                    _add_issue(issues, _issue("xref_syntax", xref_stream_object.offset, xref_stream_object.end_offset, "xref Index pair is invalid"))
                    continue
                available = _MAX_XREF_WORK - xref_work
                entry_count = min(count, available)
                if count > entry_count:
                    report_xref_bound(xref_stream_object.offset, xref_stream_object.end_offset)
                for entry_index in range(entry_count):
                    xref_work += 1
                    if cursor + width > len(xref_stream_object.stream.decoded):
                        xref_complete = False
                        _add_issue(issues, _issue("xref_syntax", xref_stream_object.offset, xref_stream_object.end_offset, "xref stream data is truncated"))
                        break
                    fields = []
                    field_cursor = cursor
                    for field_index, field_width in enumerate(field_widths):
                        raw = xref_stream_object.stream.decoded[field_cursor : field_cursor + field_width]
                        fields.append(int.from_bytes(raw, "big") if field_width else (1 if field_index == 0 else 0))
                        field_cursor += field_width
                    number = first + entry_index
                    decoded_source_offset = cursor
                    cursor += width
                    kind, offset, generation = fields
                    compressed = kind == 2
                    in_use = kind in {1, 2}
                    if compressed:
                        matches = (number, offset, generation) in compressed_locations
                    else:
                        matches = (number, generation, offset) in physical_locations if in_use else None
                    xref_entries.append(PdfXrefEntry(number, generation, offset, in_use, xref_stream_object.offset, matches, compressed, offset if compressed else None, generation if compressed else None, decoded_source_offset))
                    if in_use and matches is False:
                        _add_issue(issues, _issue("xref_mismatch", xref_stream_object.offset, xref_stream_object.end_offset, "xref stream entry does not match an object declaration"))
                if entry_count < count:
                    break
        trailer = xref_stream_object.dictionary
        return tuple(xref_entries), trailer, startxref, bool(valid_start and xref_entries and xref_complete)
    classic = startxref if valid_start and startxref is not None and data.startswith(b"xref", startxref) else -1
    if classic >= 0:
        tail = data[classic : min(len(data), classic + 1_048_576)]
        section = re.search(rb"xref\s*" + _LINE_END + rb"(.*?)" + _LINE_END + rb"trailer\b", tail, re.S)
        if section:
            lines: list[tuple[bytes, int]] = []
            line_offset = classic + section.start(1)
            for raw_line in section.group(1).splitlines(keepends=True):
                lines.append((raw_line.rstrip(b"\r\n"), line_offset))
                line_offset += len(raw_line)
            cursor = 0
            while cursor < len(lines):
                if xref_work >= _MAX_XREF_WORK:
                    report_xref_bound(lines[cursor][1], min(len(data), lines[cursor][1] + len(lines[cursor][0])))
                    break
                xref_work += 1
                line, source_offset = lines[cursor]
                header = re.fullmatch(rb"\s*(\d+)\s+(\d+)\s*", line)
                if not header:
                    cursor += 1
                    continue
                first = _bounded_decimal(header.group(1), issues, source_offset + header.start(1))
                count = _bounded_decimal(header.group(2), issues, source_offset + header.start(2))
                if first is None or count is None:
                    xref_complete = False
                    cursor += 1
                    continue
                cursor += 1
                entry_index = 0
                while entry_index < count:
                    if cursor >= len(lines):
                        xref_complete = False
                        break
                    if xref_work >= _MAX_XREF_WORK:
                        report_xref_bound(lines[cursor][1], min(len(data), lines[cursor][1] + len(lines[cursor][0])))
                        break
                    xref_work += 1
                    line, source_offset = lines[cursor]
                    row = re.fullmatch(rb"\s*(\d{10})\s+(\d{5})\s+([nf])\s*", line)
                    if row:
                        offset = int(row.group(1))
                        generation = int(row.group(2))
                        in_use = row.group(3) == b"n"
                        number = first + entry_index
                        matches = (number, generation, offset) in physical_locations if in_use else None
                        xref_entries.append(PdfXrefEntry(number, generation, offset, in_use, source_offset, matches))
                        if in_use and matches is False:
                            _add_issue(issues, _issue("xref_mismatch", source_offset, min(len(data), source_offset + len(line)), "xref offset differs from object declaration"))
                    else:
                        xref_complete = False
                    cursor += 1
                    entry_index += 1
                if xref_work >= _MAX_XREF_WORK:
                    break
            trailer_start = data.find(b"trailer", classic)
            if trailer_start >= 0:
                trailer_tokens = tokenize_pdf(data[trailer_start + 7 : min(len(data), trailer_start + 4096)])
                trailer = _dictionary_for(trailer_tokens, 0, len(trailer_tokens))
    return tuple(xref_entries), trailer, startxref, bool(valid_start and xref_entries and xref_complete)
