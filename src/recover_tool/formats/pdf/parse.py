from __future__ import annotations

import base64
import re
import zlib
from collections import Counter
from typing import Callable

from recover_tool.core.model import DamageIssue, DamagePrecision, Evidence, FileType
from recover_tool.formats.pdf.model import PdfGraph, PdfObject, PdfReal, PdfReference, PdfStream, PdfToken, PdfValue, PdfXrefEntry
from recover_tool.formats.pdf.tokenize import _tokenize_pdf_window, tokenize_pdf

_MAX_ISSUES = 64
_MAX_FLATE_OUTPUT = 16 * 1024 * 1024
_MAX_OBJECT_STREAM_MEMBERS = 4096
_MAX_NESTING = 64
_MAX_TOKENS = 65_536
_MAX_STRING_SCAN = 1_048_576
_MAX_NUMERIC_LEXEME = 64
_MAX_XREF_WORK = 4096
_MAX_XREF_FIELD_WIDTH = 8
_MAX_RESYNC_SCAN = 16 * 1024 * 1024
_MAX_RESYNC_CANDIDATES = 512
_MAX_ORPHAN_OBJECTS = 256
_MAX_RESYNC_OBJECT_BYTES = 1 * 1024 * 1024
_LINE_END = rb"(?:\r\n|\r|\n)"
_PDF_WHITESPACE = b"\x00\x09\x0a\x0c\x0d\x20"
_PDF_DELIMITERS = b"()<>[]{}/%"
_RESYNC_ANCHOR = re.compile(rb"(\d{1,6})[\x00\x09\x0a\x0c\x0d\x20]+(\d{1,5})[\x00\x09\x0a\x0c\x0d\x20]+obj")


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


def _top_level_body_kind(
    tokens: tuple[PdfToken, ...],
    start: int,
    stop: int,
) -> str | None:
    return next(
        (tokens[index].kind for index in range(start, stop) if tokens[index].kind != "COMMENT"),
        None,
    )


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
            if not decoder.eof:
                raise ValueError("incomplete Flate stream")
            if decoder.unused_data:
                raise ValueError("trailing data after Flate stream")
            inflated += decoder.flush(_MAX_FLATE_OUTPUT - len(inflated) + 1)
            if len(inflated) > _MAX_FLATE_OUTPUT:
                raise ValueError("Flate output exceeded bound")
            decoded = inflated
        else:
            raise NotImplementedError(filter_name)
    return decoded


def _stream_data_is_confirmed(tokens: tuple[PdfToken, ...], index: int) -> bool:
    token = tokens[index]
    if index == 0 or index + 1 >= len(tokens) or tokens[index - 1].value != b"stream" or tokens[index + 1].value != b"endstream":
        return False
    object_start = index - 2
    while object_start >= 0 and tokens[object_start].value not in {b"obj", b"endobj"}:
        object_start -= 1
    object_tokens = tuple(token for token in tokens[object_start + 1 : index - 1] if token.kind != "COMMENT")
    dictionary = _dictionary_for(object_tokens, 0, len(object_tokens)) if object_start >= 0 and tokens[object_start].value == b"obj" else ()
    declared_length = _entry(dictionary, b"Length")
    if isinstance(declared_length, int):
        return declared_length >= 0 and token.end_offset - token.offset == declared_length
    return False


def _stream_data_is_lexically_opaque(tokens: tuple[PdfToken, ...], index: int) -> bool:
    return (
        index > 0
        and index + 1 < len(tokens)
        and tokens[index - 1].value == b"stream"
        and tokens[index + 1].value == b"endstream"
    )


def _literal_string_is_confirmed(token: PdfToken) -> bool:
    if not token.value.startswith(b"(") or not token.value.endswith(b")"):
        return False
    depth = 1
    cursor = 1
    while cursor < len(token.value):
        byte = token.value[cursor]
        if byte == 0x5C:
            cursor += 2
            continue
        if byte == 0x28:
            depth += 1
        elif byte == 0x29:
            depth -= 1
            if depth == 0:
                return cursor == len(token.value) - 1
        cursor += 1
    return False


def _hex_string_is_confirmed(token: PdfToken) -> bool:
    return token.value.endswith(b">") and all(
        byte in b"0123456789abcdefABCDEF" + _PDF_WHITESPACE for byte in token.value[1:-1]
    )


def _confirmed_opaque_ranges(tokens: tuple[PdfToken, ...]) -> tuple[tuple[int, int], ...]:
    """Return lexical regions whose contents cannot contain object anchors."""
    ranges: list[tuple[int, int]] = []
    for index, token in enumerate(tokens):
        if token.kind == "STRING" and _literal_string_is_confirmed(token):
            ranges.append((token.offset, token.end_offset))
        elif token.kind == "HEX_STRING" and _hex_string_is_confirmed(token):
            ranges.append((token.offset, token.end_offset))
        elif token.kind == "COMMENT":
            ranges.append((token.offset, token.end_offset))
        elif token.kind == "STREAM_DATA" and _stream_data_is_lexically_opaque(tokens, index):
            ranges.append((token.offset, token.end_offset))
    return tuple(ranges)


def _merge_ranges(ranges: tuple[tuple[int, int], ...]) -> tuple[tuple[int, int], ...]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if start >= end:
            continue
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return tuple(merged)


def _immediately_follows_control_line(data: bytes, start: int, offset: int, keyword: bytes) -> bool:
    cursor = offset
    while cursor > start and data[cursor - 1] in _PDF_WHITESPACE:
        cursor -= 1
    line_start = max(data.rfind(b"\n", start, cursor), data.rfind(b"\r", start, cursor)) + 1
    return data[line_start:cursor].strip(_PDF_WHITESPACE) == keyword


def _discover_resync_candidate_offsets(
    data: bytes,
    *,
    start: int,
    stop: int,
    excluded: tuple[tuple[int, int], ...],
) -> tuple[tuple[int, ...], int | None]:
    start = max(0, min(len(data), start))
    stop = max(start, min(len(data), stop))
    excluded = _merge_ranges(excluded)
    candidates: list[int] = []
    gaps: list[tuple[int, int]] = []
    cursor = start
    for range_start, range_end in excluded:
        if range_end <= cursor or range_start >= stop:
            continue
        if cursor < range_start:
            gaps.append((cursor, min(range_start, stop)))
        cursor = max(cursor, range_end)
    if cursor < stop:
        gaps.append((cursor, stop))
    for gap_start, gap_end in gaps:
        for match in _RESYNC_ANCHOR.finditer(data, gap_start, gap_end):
            offset = match.start(1)
            marker_end = match.end()
            if offset > 0 and data[offset - 1] not in _PDF_WHITESPACE + _PDF_DELIMITERS:
                continue
            if offset > 0 and data[offset - 1] == 0x2F:
                continue
            if marker_end < len(data) and data[marker_end] not in _PDF_WHITESPACE + _PDF_DELIMITERS:
                continue
            if _immediately_follows_control_line(data, start, offset, b"xref"):
                continue
            number = int(match.group(1))
            generation = int(match.group(2))
            if not 1 <= number <= 100_000 or not 0 <= generation <= 65_534:
                continue
            if len(candidates) >= _MAX_RESYNC_CANDIDATES:
                return tuple(candidates), offset
            candidates.append(offset)
    return tuple(candidates), None


def _resync_candidate_offsets(
    data: bytes,
    *,
    start: int,
    stop: int,
    excluded: tuple[tuple[int, int], ...],
    issues: list[DamageIssue],
) -> tuple[int, ...]:
    candidates, overflow = _discover_resync_candidate_offsets(
        data,
        start=start,
        stop=stop,
        excluded=excluded,
    )
    if overflow is not None:
        _add_resync_limit_issue(
            issues,
            _issue("orphan_candidate_bound", overflow, overflow, "orphan candidate count exceeded bound"),
        )
    return candidates


def _closed_value_end(tokens: tuple[PdfToken, ...], index: int, stop: int, depth: int = 0) -> int | None:
    if index >= stop or depth >= _MAX_NESTING:
        return None
    token = tokens[index]
    if token.kind == "STRING":
        return index + 1 if _literal_string_is_confirmed(token) else None
    if token.kind == "HEX_STRING":
        return index + 1 if _hex_string_is_confirmed(token) else None
    if token.kind == "KEYWORD":
        return index + 1 if token.value in {b"true", b"false", b"null"} else None
    if token.kind in {"INTEGER", "REAL", "NAME"}:
        if index + 2 < stop and token.kind == tokens[index + 1].kind == "INTEGER" and tokens[index + 2].value == b"R":
            return index + 3
        return index + 1
    if token.kind == "ARRAY_START":
        cursor = index + 1
        while cursor < stop and tokens[cursor].kind != "ARRAY_END":
            cursor = _closed_value_end(tokens, cursor, stop, depth + 1)
            if cursor is None:
                return None
        return cursor + 1 if cursor < stop else None
    if token.kind == "DICT_START":
        cursor = index + 1
        while cursor < stop and tokens[cursor].kind != "DICT_END":
            if tokens[cursor].kind != "NAME":
                return None
            cursor = _closed_value_end(tokens, cursor + 1, stop, depth + 1)
            if cursor is None:
                return None
        return cursor + 1 if cursor < stop else None
    return None


def _skip_source_space_and_comments(data: bytes, offset: int, stop: int) -> int:
    while offset < stop:
        if data[offset] in _PDF_WHITESPACE:
            offset += 1
            continue
        if data[offset] != 0x25:
            break
        while offset < stop and data[offset] not in (0x0A, 0x0D):
            offset += 1
    return offset


def _stream_payload_source_start(data: bytes, marker_end: int, stop: int) -> int | None:
    if marker_end + 2 <= stop and data.startswith(b"\r\n", marker_end):
        return marker_end + 2
    if marker_end < stop and data[marker_end] in (0x0A, 0x0D):
        return marker_end + 1
    return None


def _direct_endstream_offset(data: bytes, payload_end: int, stop: int) -> int | None:
    marker = payload_end
    if marker + 2 <= stop and data.startswith(b"\r\n", marker):
        marker += 2
    elif marker < stop and data[marker] in (0x0A, 0x0D):
        marker += 1
    if data.startswith(b"endstream", marker) and marker + 9 <= stop and (
        marker + 9 == len(data) or data[marker + 9] in _PDF_WHITESPACE + _PDF_DELIMITERS
    ):
        return marker
    return None


def _bounded_stream_boundaries(data: bytes, payload_start: int, stop: int) -> tuple[tuple[int, int], ...]:
    boundaries: list[tuple[int, int]] = []
    cursor = payload_start
    while len(boundaries) <= 1:
        marker = data.find(b"endstream", cursor, stop)
        if marker < 0:
            break
        marker_end = marker + 9
        cursor = marker_end
        if marker <= payload_start or data[marker - 1] not in (0x0A, 0x0D):
            continue
        if marker_end < len(data) and data[marker_end] not in _PDF_WHITESPACE + _PDF_DELIMITERS:
            continue
        endobj = _skip_source_space_and_comments(data, marker_end, stop)
        if data.startswith(b"endobj", endobj) and endobj + 6 <= stop and (
            endobj + 6 == len(data) or data[endobj + 6] in _PDF_WHITESPACE + _PDF_DELIMITERS
        ):
            boundaries.append((marker, endobj))
    return tuple(boundaries)


def _filtered_stream_boundary(
    data: bytes,
    payload_start: int,
    stop: int,
    filters: tuple[bytes, ...],
) -> tuple[int, int, int, bytes] | None:
    """Prove a swallowed stream boundary from a complete filtered payload."""
    if not filters:
        return None
    accepted: list[tuple[int, int, int, bytes]] = []
    cursor = payload_start
    for _ in range(128):
        marker = data.find(b"endstream", cursor, stop)
        if marker < 0:
            break
        marker_end = marker + 9
        cursor = marker_end
        if marker_end < len(data) and data[marker_end] not in _PDF_WHITESPACE + _PDF_DELIMITERS:
            continue
        endobj = _skip_source_space_and_comments(data, marker_end, stop)
        if not data.startswith(b"endobj", endobj) or (
            endobj + 6 < len(data) and data[endobj + 6] not in _PDF_WHITESPACE + _PDF_DELIMITERS
        ):
            continue
        payload_end = marker
        if payload_end > payload_start and data[payload_end - 1] == 0x0A:
            payload_end -= 1
            if payload_end > payload_start and data[payload_end - 1] == 0x0D:
                payload_end -= 1
        elif payload_end > payload_start and data[payload_end - 1] == 0x0D:
            payload_end -= 1
        try:
            decoded = _decode_stream_filters(data[payload_start:payload_end], filters)
        except (NotImplementedError, ValueError, zlib.error):
            continue
        accepted.append((payload_end, marker, endobj, decoded))
        if len(accepted) > 1:
            return None
    return accepted[0] if len(accepted) == 1 else None


def _parse_resynchronized_object(
    data: bytes,
    offset: int,
    *,
    stop: int,
    issues: list[DamageIssue],
) -> PdfObject | None:
    window_stop = min(len(data), stop, offset + _MAX_RESYNC_OBJECT_BYTES)
    tokens = tuple(token for token in _tokenize_pdf_window(data, offset, window_stop) if token.kind != "COMMENT")
    if len(tokens) < 5 or tokens[0].offset != offset:
        return None
    if tokens[0].kind != "INTEGER" or tokens[1].kind != "INTEGER" or tokens[2].value != b"obj":
        return None
    number = int(tokens[0].value)
    generation = int(tokens[1].value)
    if not 1 <= number <= 100_000 or not 0 <= generation <= 65_534:
        return None
    value_end = _closed_value_end(tokens, 3, len(tokens))
    if value_end is None or value_end >= len(tokens):
        if window_stop < min(len(data), stop):
            _add_issue(issues, _issue("orphan_object_size_bound", offset, window_stop, "orphan object exceeded byte bound"))
        return None

    dictionary = _dictionary_for(tokens, 3, value_end)
    endobj_index: int | None
    endobj_token: PdfToken
    stream: PdfStream | None = None
    if tokens[value_end].value == b"endobj":
        endobj_index = value_end
        endobj_token = tokens[value_end]
    elif tokens[value_end].value == b"stream":
        stream_index = value_end
        if tokens[3].kind != "DICT_START":
            return None
        payload_start = _stream_payload_source_start(data, tokens[stream_index].end_offset, window_stop)
        if payload_start is None:
            return None
        declared_length = _entry(dictionary, b"Length")
        filters = _entry(dictionary, b"Filter")
        stream_filters = (
            (filters,)
            if isinstance(filters, bytes)
            else tuple(item for item in filters if isinstance(item, bytes))
            if isinstance(filters, tuple)
            else ()
        )
        tokenized_stream = stream_index + 3 < len(tokens)
        if tokenized_stream:
            payload = tokens[stream_index + 1]
            endstream = tokens[stream_index + 2]
            endobj_token = tokens[stream_index + 3]
            tokenized_stream = (
                payload.kind == "STREAM_DATA"
                and payload.offset == payload_start
                and endstream.value == b"endstream"
                and endobj_token.value == b"endobj"
            )
        if tokenized_stream:
            direct_marker = None
            if isinstance(declared_length, int) and declared_length >= 0 and payload_start + declared_length <= window_stop:
                direct_marker = _direct_endstream_offset(data, payload_start + declared_length, window_stop)
            if direct_marker != endstream.offset:
                boundaries = _bounded_stream_boundaries(data, payload_start, window_stop)
                if len(boundaries) != 1 or boundaries[0] != (endstream.offset, endobj_token.offset):
                    return None
            endobj_index = stream_index + 3
            stream = _stream_for(tokens, 3, endobj_index, dictionary)
            if stream is None or not stream.valid:
                return None
            raw = data[stream.data_offset : stream.data_end_offset]
            try:
                decoded = _decode_stream_filters(raw, stream.filters) if stream.filters else raw
            except ValueError as error:
                category = "flate_expansion_bound" if "bound" in str(error) else "flate_decode"
                _add_issue(issues, _issue(category, stream.data_offset, stream.data_end_offset, str(error)))
                decoded = None
            except (NotImplementedError, zlib.error):
                decoded = None
            stream = PdfStream(
                stream.marker_offset,
                stream.end_marker_offset,
                stream.data_offset,
                stream.data_end_offset,
                stream.declared_length,
                stream.valid,
                stream.filters,
                decoded,
            )
        else:
            boundary = _filtered_stream_boundary(data, payload_start, window_stop, stream_filters)
            if boundary is None:
                return None
            payload_end, marker, endobj_offset, decoded = boundary
            endobj_index = None
            endobj_token = PdfToken("KEYWORD", b"endobj", endobj_offset, endobj_offset + 6)
            stream = PdfStream(
                tokens[stream_index].offset,
                marker,
                payload_start,
                payload_end,
                declared_length if isinstance(declared_length, int) else None,
                True,
                stream_filters,
                decoded,
            )
    else:
        return None

    references = _references_for(tokens, 3, endobj_index if endobj_index is not None else value_end)
    return PdfObject(
        number,
        generation,
        offset,
        endobj_token.end_offset,
        tokens[2].end_offset,
        endobj_token.offset,
        dictionary,
        references,
        stream,
        orphan=True,
        body_kind=tokens[3].kind,
    )


def _ranges_overlap(left: tuple[int, int], right: tuple[int, int]) -> bool:
    return left[0] < right[1] and right[0] < left[1]


def _add_resync_limit_issue(issues: list[DamageIssue], issue: DamageIssue) -> None:
    if len(issues) < _MAX_ISSUES:
        issues.append(issue)
        return
    for index in range(len(issues) - 1, -1, -1):
        if issues[index].category == "orphan_resynchronized":
            issues[index] = issue
            return


def _is_confirmed_physical_object(obj: PdfObject) -> bool:
    if not obj.standalone or obj.orphan:
        return False
    if obj.stream is None:
        return True
    if not obj.stream.valid:
        return False
    declared_length = _entry(obj.dictionary, b"Length")
    if isinstance(declared_length, int):
        return declared_length >= 0 and obj.stream.data_end_offset - obj.stream.data_offset == declared_length
    return False


def _fallback_tail_candidates(
    data: bytes,
    known: tuple[PdfObject, ...],
    stop: int,
) -> tuple[dict[int, int], int | None]:
    """Find bounded anchors that could own a fallback stream's consumed endobj."""
    candidates: dict[int, int] = {}
    for obj in sorted(known, key=lambda item: (item.offset, item.end_offset)):
        stream = obj.stream
        if (
            not obj.standalone
            or obj.orphan
            or stream is None
            or not stream.valid
            or _is_confirmed_physical_object(obj)
        ):
            continue
        start = max(stream.data_offset, obj.end_offset - _MAX_RESYNC_OBJECT_BYTES)
        end = min(stream.data_end_offset, stop)
        for match in _RESYNC_ANCHOR.finditer(data, start, end):
            offset = match.start(1)
            marker_end = match.end()
            if offset > 0 and (
                data[offset - 1] not in _PDF_WHITESPACE + _PDF_DELIMITERS
                or data[offset - 1] == 0x2F
            ):
                continue
            if marker_end < len(data) and data[marker_end] not in _PDF_WHITESPACE + _PDF_DELIMITERS:
                continue
            number = int(match.group(1))
            generation = int(match.group(2))
            if not 1 <= number <= 100_000 or not 0 <= generation <= 65_534:
                continue
            if len(candidates) >= _MAX_RESYNC_CANDIDATES:
                return candidates, offset
            candidates[offset] = obj.end_offset
    return candidates, None


def _resynchronize_orphan_objects(
    data: bytes,
    tokens: tuple[PdfToken, ...],
    known: tuple[PdfObject, ...],
    issues: list[DamageIssue],
) -> tuple[PdfObject, ...]:
    damage_offsets: list[int] = []
    for index, token in enumerate(tokens):
        if token.kind == "STREAM_DATA" and not _stream_data_is_confirmed(tokens, index):
            damage_offsets.append(token.offset)
        elif token.value == b"stream" and (index + 1 >= len(tokens) or tokens[index + 1].kind != "STREAM_DATA"):
            damage_offsets.append(token.end_offset)
    damage_offsets.extend(
        issue.offset
        for issue in issues
        if issue.category in {"impossible_object", "token_bound", "unmatched_stream", "hex_string_syntax"}
    )
    if not damage_offsets:
        return ()

    start = min(damage_offsets)
    stop = min(len(data), start + _MAX_RESYNC_SCAN)
    physical_ranges = tuple((obj.offset, obj.end_offset) for obj in known if _is_confirmed_physical_object(obj))
    excluded = _merge_ranges(_confirmed_opaque_ranges(tokens) + physical_ranges)
    if stop < len(data):
        _add_issue(issues, _issue("orphan_scan_bound", stop, stop, "orphan resynchronization scan exceeded byte bound"))
    known_keys = {(obj.number, obj.generation) for obj in known}
    rejected_anchors = {issue.offset for issue in issues if issue.category == "impossible_object"}
    fallback_tail_candidates, fallback_overflow = _fallback_tail_candidates(data, known, stop)
    accepted: list[PdfObject] = []
    accepted_ranges: list[tuple[int, int]] = []
    candidate_count = 0
    cursor = start
    candidate_bound_reached = False
    object_bound_reached = False
    while cursor < stop and not candidate_bound_reached and not object_bound_reached:
        candidates, overflow = _discover_resync_candidate_offsets(
            data,
            start=cursor,
            stop=stop,
            excluded=excluded + tuple(accepted_ranges),
        )
        if fallback_tail_candidates:
            candidates = tuple(sorted(set(candidates) | set(fallback_tail_candidates)))
            if fallback_overflow is not None:
                overflow = min(
                    value for value in (overflow, fallback_overflow) if value is not None
                )
            fallback_tail_candidates_pending = fallback_tail_candidates
            fallback_tail_candidates = {}
        else:
            fallback_tail_candidates_pending = {}
        for offset in candidates:
            if any(begin <= offset < end for begin, end in accepted_ranges):
                continue
            if candidate_count >= _MAX_RESYNC_CANDIDATES:
                _add_resync_limit_issue(
                    issues,
                    _issue("orphan_candidate_bound", offset, offset, "orphan candidate count exceeded bound"),
                )
                candidate_bound_reached = True
                break
            candidate_count += 1
            if offset in rejected_anchors:
                continue
            if len(accepted) >= _MAX_ORPHAN_OBJECTS:
                _add_resync_limit_issue(
                    issues,
                    _issue("orphan_object_bound", offset, offset, "orphan object count exceeded bound"),
                )
                object_bound_reached = True
                break
            obj = _parse_resynchronized_object(data, offset, stop=stop, issues=issues)
            if obj is None or (obj.number, obj.generation) in known_keys:
                continue
            expected_end = fallback_tail_candidates_pending.get(offset)
            if expected_end is not None and obj.end_offset != expected_end:
                continue
            obj_range = (obj.offset, obj.end_offset)
            if any(_ranges_overlap(obj_range, normal_range) for normal_range in physical_ranges):
                continue
            if any(_ranges_overlap(obj_range, accepted_range) for accepted_range in accepted_ranges):
                continue
            accepted.append(obj)
            accepted_ranges.append(obj_range)
            known_keys.add((obj.number, obj.generation))
            _add_issue(
                issues,
                _issue("orphan_resynchronized", obj.offset, obj.offset, "orphan object boundaries were independently verified"),
            )
        if candidate_bound_reached or object_bound_reached or overflow is None:
            break
        if any(begin <= overflow < end for begin, end in accepted_ranges):
            cursor = overflow
            continue
        if candidate_count >= _MAX_RESYNC_CANDIDATES:
            _add_resync_limit_issue(
                issues,
                _issue("orphan_candidate_bound", overflow, overflow, "orphan candidate count exceeded bound"),
            )
            break
        cursor = overflow
    return tuple(accepted)


def parse_pdf(
    data: bytes,
    *,
    tokenizer: Callable[[bytes], tuple[PdfToken, ...]] = tokenize_pdf,
) -> PdfGraph:
    """Build a source-ranged object graph without relying on xref."""
    tokens = tokenizer(data)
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
        if token.kind == "HEX_STRING" and not _hex_string_is_confirmed(token):
            _add_issue(issues, _issue("hex_string_syntax", token.offset, token.end_offset, "hex string is not lexically valid"))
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
        nested_object = next(
            (
                candidate
                for candidate in range(index + 3, end - 1)
                if tokens[candidate].kind == tokens[candidate + 1].kind == "INTEGER" and tokens[candidate + 2].value == b"obj"
            ),
            None,
        )
        if nested_object is not None:
            _add_issue(
                issues,
                _issue("impossible_object", tokens[index].offset, tokens[nested_object].offset, "object declaration is interrupted by another object"),
            )
            index = end + 1
            continue
        unconfirmed_lexical = next(
            (
                token
                for token in tokens[index + 3 : end]
                if (token.kind == "STRING" and not _literal_string_is_confirmed(token))
                or (token.kind == "HEX_STRING" and not _hex_string_is_confirmed(token))
            ),
            None,
        )
        if unconfirmed_lexical is not None:
            _add_issue(
                issues,
                _issue("impossible_object", tokens[index].offset, unconfirmed_lexical.end_offset, "object contains an unconfirmed lexical region"),
            )
            index = end + 1
            continue
        number = _bounded_decimal(tokens[index].value, issues, tokens[index].offset)
        generation = _bounded_decimal(tokens[index + 1].value, issues, tokens[index + 1].offset)
        if number is None or generation is None:
            index = end + 1
            continue
        dictionary = _dictionary_for(tokens, index + 3, end)
        references = _references_for(tokens, index + 3, end)
        stream = _stream_for(tokens, index + 3, end, dictionary)
        objects.append(
            PdfObject(
                number,
                generation,
                tokens[index].offset,
                tokens[end].end_offset,
                tokens[index + 2].end_offset,
                tokens[end].offset,
                dictionary,
                references,
                stream,
                body_kind=_top_level_body_kind(tokens, index + 3, end),
            )
        )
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
            objects[object_index] = PdfObject(obj.number, obj.generation, obj.offset, obj.end_offset, obj.body_offset, obj.body_end_offset, obj.dictionary, obj.references, stream, obj.container_number, obj.standalone, obj.decoded_offset, obj.decoded_end_offset, obj.container_index, obj.orphan, obj.body_kind)
            continue
        if obj.stream.valid and b"FlateDecode" in obj.stream.filters:
            try:
                decoded = _decode_stream_filters(
                    data[obj.stream.data_offset : obj.stream.data_end_offset],
                    obj.stream.filters,
                )
                stream = PdfStream(obj.stream.marker_offset, obj.stream.end_marker_offset, obj.stream.data_offset, obj.stream.data_end_offset, obj.stream.declared_length, obj.stream.valid, obj.stream.filters, decoded)
                objects[object_index] = PdfObject(obj.number, obj.generation, obj.offset, obj.end_offset, obj.body_offset, obj.body_end_offset, obj.dictionary, obj.references, stream, obj.container_number, obj.standalone, obj.decoded_offset, obj.decoded_end_offset, obj.container_index, obj.orphan, obj.body_kind)
            except ValueError as error:
                category = "flate_expansion_bound" if "bound" in str(error) else "flate_decode"
                _add_issue(issues, _issue(category, obj.stream.data_offset, obj.stream.data_end_offset, str(error)))
            except (NotImplementedError, zlib.error):
                _add_issue(issues, _issue("flate_decode", obj.stream.data_offset, obj.stream.data_end_offset, "invalid Flate stream"))
    stream_markers = sum(1 for token in tokens if token.value == b"stream")
    endstream_markers = sum(1 for token in tokens if token.value == b"endstream")
    if stream_markers > endstream_markers:
        unmatched_marker = next(
            (
                token
                for marker_index, token in enumerate(tokens)
                if token.value == b"stream"
                and (
                    marker_index + 2 >= len(tokens)
                    or tokens[marker_index + 1].kind != "STREAM_DATA"
                    or tokens[marker_index + 2].value != b"endstream"
                )
            ),
            None,
        )
        issue_offset = unmatched_marker.offset if unmatched_marker is not None else 0
        _add_issue(issues, _issue("unmatched_stream", issue_offset, issue_offset, "stream delimiter is unmatched"))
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
            objects.append(
                PdfObject(
                    number,
                    0,
                    obj.offset,
                    obj.end_offset,
                    obj.body_offset,
                    obj.body_end_offset,
                    dictionary,
                    refs,
                    None,
                    obj.number,
                    False,
                    body_start,
                    body_end,
                    member_index,
                    body_kind=_top_level_body_kind(embedded_tokens, 0, len(embedded_tokens)),
                )
            )
    orphan_objects = _resynchronize_orphan_objects(data, tokens, tuple(objects), issues)
    objects.extend(orphan_objects)
    xref_entries, trailer, startxref, startxref_valid = _parse_xref(data, objects, issues)
    references = tuple(reference for obj in objects for reference in obj.references)
    object_counts = Counter((obj.number, obj.generation) for obj in objects)
    keys = set(object_counts)
    dangling = tuple(reference for reference in references if (reference.number, reference.generation) not in keys)
    duplicate_keys = tuple(sorted(key for key, count in object_counts.items() if count > 1))
    if duplicate_keys and not any(issue.category == "duplicate_object" for issue in issues):
        _add_issue(issues, _issue("duplicate_object", 0, len(data), "duplicate indirect object declaration"))
    streams = tuple(obj.stream for obj in objects if obj.stream is not None)
    return PdfGraph(data, len(data), tokens, tuple(objects), streams, references, xref_entries, trailer, startxref, startxref_valid, dangling, duplicate_keys, tuple(issues), tuple(token.offset for token in tokens if token.kind == "COMMENT" and token.value.startswith(b"%PDF-")), tuple(token.offset for token in tokens if token.kind == "COMMENT" and token.value == b"%%EOF"), orphan_objects)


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
