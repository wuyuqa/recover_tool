from __future__ import annotations

import re

from recover_tool.formats.pdf.model import PdfToken

_WHITESPACE = b"\x00\x09\x0a\x0c\x0d\x20"
_DELIMITERS = b"()<>[]{}/%"
_MAX_TOKENS = 65_536
_MAX_STRING_SCAN = 1_048_576
_MAX_NUMERIC_LEXEME = 64
_MAX_STREAM_FALLBACK_SCAN = 16_777_216
_MAX_STREAM_CANDIDATES = 128
_MAX_CONTINUATION_SCAN = 1_048_576
_MAX_CONTINUATION_DEPTH = 8
_REAL = re.compile(rb"[+-]?(?:\d+\.\d*|\.\d+)\Z")


def _is_boundary(data: bytes, offset: int) -> bool:
    return offset >= len(data) or data[offset] in _WHITESPACE + _DELIMITERS


def _scan_literal_string(data: bytes, offset: int) -> int:
    end_limit = min(len(data), offset + _MAX_STRING_SCAN)
    depth = 1
    cursor = offset + 1
    while cursor < end_limit:
        byte = data[cursor]
        if byte == 0x5C:
            cursor += 2
            continue
        if byte == 0x28:
            depth += 1
        elif byte == 0x29:
            depth -= 1
            if depth == 0:
                return cursor + 1
        cursor += 1
    return end_limit


def _stream_payload_start(data: bytes, marker_end: int) -> int | None:
    if data.startswith(b"\r\n", marker_end):
        return marker_end + 2
    if marker_end < len(data) and data[marker_end] in (0x0A, 0x0D):
        return marker_end + 1
    return None


def _endstream_at(data: bytes, payload_end: int) -> tuple[int, int] | None:
    marker = payload_end
    if data.startswith(b"\r\n", marker):
        marker += 2
    elif marker < len(data) and data[marker] in (0x0A, 0x0D):
        marker += 1
    if data.startswith(b"endstream", marker) and _is_boundary(data, marker + 9):
        return marker, marker + 9
    return None


def _skip_space_and_comments(data: bytes, offset: int) -> int:
    while offset < len(data):
        if data[offset] in _WHITESPACE:
            offset += 1
            continue
        if data[offset] != 0x25 or data.startswith(b"%%EOF", offset):
            break
        while offset < len(data) and data[offset] not in (0x0A, 0x0D):
            offset += 1
    return offset


def _valid_top_level_continuation(data: bytes, offset: int, depth: int) -> bool:
    offset = _skip_space_and_comments(data, offset)
    if offset >= len(data):
        return True
    for keyword in (b"xref", b"trailer", b"startxref", b"%%EOF"):
        if data.startswith(keyword, offset) and _is_boundary(data, offset + len(keyword)):
            return True
    if depth >= _MAX_CONTINUATION_DEPTH:
        return False
    limit = min(len(data), offset + _MAX_CONTINUATION_SCAN)
    continuation = data[offset:limit]
    tokens = _tokenize_pdf(continuation, depth + 1)
    token_end = tokens[-1].end_offset if tokens else 0
    tokenization_complete = _skip_space_and_comments(continuation, token_end) >= len(continuation)
    index = 0
    while index < len(tokens):
        while index < len(tokens) and tokens[index].kind == "COMMENT":
            if tokens[index].value == b"%%EOF":
                return True
            index += 1
        if index >= len(tokens):
            return limit == len(data) and tokenization_complete
        if tokens[index].value in {b"xref", b"trailer", b"startxref"}:
            return True
        if (
            index + 2 >= len(tokens)
            or tokens[index].kind != "INTEGER"
            or tokens[index + 1].kind != "INTEGER"
            or tokens[index + 2].value != b"obj"
        ):
            return False
        index += 3
        while index < len(tokens) and tokens[index].value != b"endobj":
            index += 1
        if index >= len(tokens):
            return False
        index += 1
    return limit == len(data) and tokenization_complete


def _has_verified_object_prefix(
    data: bytes,
    offset: int,
    depth: int,
) -> bool:
    """Confirm two adjacent dictionary objects without trusting a damaged tail."""
    limit = min(len(data), offset + _MAX_CONTINUATION_SCAN)
    previous_number: int | None = None
    for _ in range(2):
        offset = _skip_space_and_comments(data, offset)
        tokens = _tokenize_pdf(data[offset:limit], depth + 1)
        if len(tokens) < 5:
            return False
        if (
            tokens[0].kind != "INTEGER"
            or tokens[1].kind != "INTEGER"
            or tokens[2].value != b"obj"
            or tokens[3].kind != "DICT_START"
        ):
            return False
        number = int(tokens[0].value)
        if previous_number is not None and number != previous_number + 1:
            return False
        nesting = 0
        dictionary_end = None
        for index, token in enumerate(tokens[3:], start=3):
            if token.kind == "DICT_START":
                nesting += 1
            elif token.kind == "DICT_END":
                nesting -= 1
                if nesting == 0:
                    dictionary_end = index
                    break
        if dictionary_end is None or dictionary_end + 1 >= len(tokens):
            return False
        endobj = tokens[dictionary_end + 1]
        if endobj.value != b"endobj":
            return False
        offset += endobj.end_offset
        previous_number = number
    return True


def _fallback_endstream(
    data: bytes,
    payload_start: int,
    depth: int,
    allow_joined_marker: bool,
) -> tuple[int, int] | None:
    limit = min(len(data), payload_start + _MAX_STREAM_FALLBACK_SCAN)
    cursor = payload_start
    accepted: list[tuple[int, int]] = []
    for _ in range(_MAX_STREAM_CANDIDATES):
        marker = data.find(b"endstream", cursor, limit)
        if marker < 0:
            return accepted[0] if limit == len(data) and len(accepted) == 1 else None
        marker_end = marker + 9
        line_delimited = marker > payload_start and data[marker - 1] in (0x0A, 0x0D)
        if marker < payload_start or not _is_boundary(data, marker_end) or (not line_delimited and not allow_joined_marker):
            cursor = marker_end
            continue
        probe = _skip_space_and_comments(data, marker_end)
        if data.startswith(b"endobj", probe) and _is_boundary(data, probe + 6):
            continuation = probe + 6
            verified_prefix = _has_verified_object_prefix(data, continuation, depth)
            if not line_delimited and verified_prefix:
                return marker, marker_end
            if line_delimited and _valid_top_level_continuation(data, continuation, depth):
                accepted.append((marker, marker_end))
                if len(accepted) > 1:
                    return None
        cursor = marker_end
    return None


def _direct_length(tokens: list[PdfToken]) -> int | None:
    depth = 0
    dictionary_start = None
    for index in range(len(tokens) - 1, -1, -1):
        token = tokens[index]
        if token.kind == "DICT_END":
            depth += 1
        elif token.kind == "DICT_START":
            if depth == 0:
                dictionary_start = index
                break
            depth -= 1
            if depth == 0:
                dictionary_start = index
                break
    if dictionary_start is not None:
        depth = 0
        index = dictionary_start + 1
        while index < len(tokens):
            token = tokens[index]
            if token.kind == "DICT_START":
                depth += 1
            elif token.kind == "DICT_END":
                if depth == 0:
                    break
                depth -= 1
            elif depth == 0 and token.kind == "NAME" and token.value == b"Length" and index + 1 < len(tokens):
                value = tokens[index + 1]
                if value.kind == "INTEGER" and len(value.value) <= _MAX_NUMERIC_LEXEME:
                    generation_index = index + 2
                    while generation_index < len(tokens) and tokens[generation_index].kind == "COMMENT":
                        generation_index += 1
                    if generation_index < len(tokens) and tokens[generation_index].kind == "INTEGER":
                        marker_index = generation_index + 1
                        while marker_index < len(tokens) and tokens[marker_index].kind == "COMMENT":
                            marker_index += 1
                        if marker_index < len(tokens) and tokens[marker_index].value == b"R":
                            return None
                    length = int(value.value)
                    return length if length >= 0 else None
            index += 1
    return None


def _tokenize_pdf(
    data: bytes,
    continuation_depth: int,
    allow_joined_marker: bool = False,
) -> tuple[PdfToken, ...]:
    tokens: list[PdfToken] = []
    offset = 0
    while offset < len(data) and len(tokens) < _MAX_TOKENS:
        byte = data[offset]
        if byte in _WHITESPACE:
            offset += 1
            continue
        if byte == 0x25:
            end = offset
            while end < len(data) and data[end] not in (0x0A, 0x0D):
                end += 1
            tokens.append(PdfToken("COMMENT", data[offset:end], offset, end))
            offset = end
            continue
        if data.startswith(b"<<", offset):
            tokens.append(PdfToken("DICT_START", b"<<", offset, offset + 2))
            offset += 2
            continue
        if data.startswith(b">>", offset):
            tokens.append(PdfToken("DICT_END", b">>", offset, offset + 2))
            offset += 2
            continue
        if byte == 0x28:
            end = _scan_literal_string(data, offset)
            tokens.append(PdfToken("STRING", data[offset:end], offset, end))
            offset = end
            continue
        if byte == 0x3C:
            end = data.find(b">", offset + 1)
            end = len(data) if end < 0 else end + 1
            tokens.append(PdfToken("HEX_STRING", data[offset:end], offset, end))
            offset = end
            continue
        if byte == 0x2F:
            end = offset + 1
            while end < len(data) and data[end] not in _WHITESPACE + _DELIMITERS:
                end += 1
            tokens.append(PdfToken("NAME", data[offset + 1 : end], offset, end))
            offset = end
            continue
        if byte in (0x5B, 0x5D):
            kind = "ARRAY_START" if byte == 0x5B else "ARRAY_END"
            tokens.append(PdfToken(kind, data[offset : offset + 1], offset, offset + 1))
            offset += 1
            continue
        end = offset
        while end < len(data) and data[end] not in _WHITESPACE + _DELIMITERS:
            end += 1
        if end == offset:
            tokens.append(PdfToken("DELIMITER", data[offset : offset + 1], offset, offset + 1))
            offset += 1
            continue
        value = data[offset:end]
        bounded = len(value) <= _MAX_NUMERIC_LEXEME
        integer = bounded and value.lstrip(b"+-").isdigit()
        real = bounded and _REAL.fullmatch(value) is not None
        kind = "INTEGER" if integer else "REAL" if real else "KEYWORD"
        tokens.append(PdfToken(kind, value, offset, end))
        offset = end
        if value != b"stream":
            continue
        payload_start = _stream_payload_start(data, end)
        if payload_start is None:
            continue
        length = _direct_length(tokens)
        boundary = _endstream_at(data, payload_start + length) if length is not None and payload_start + length <= len(data) else None
        if boundary is None:
            boundary = _fallback_endstream(
                data,
                payload_start,
                continuation_depth,
                allow_joined_marker,
            )
        if boundary is None:
            tokens.append(PdfToken("STREAM_DATA", data[payload_start:], payload_start, len(data)))
            break
        marker, marker_end = boundary
        payload_end = marker
        if payload_end > payload_start and data[payload_end - 1] == 0x0A:
            payload_end -= 1
            if payload_end > payload_start and data[payload_end - 1] == 0x0D:
                payload_end -= 1
        elif payload_end > payload_start and data[payload_end - 1] == 0x0D:
            payload_end -= 1
        tokens.append(PdfToken("STREAM_DATA", data[payload_start:payload_end], payload_start, payload_end))
        tokens.append(PdfToken("KEYWORD", b"endstream", marker, marker_end))
        offset = marker_end
    return tuple(tokens)


def tokenize_pdf(data: bytes) -> tuple[PdfToken, ...]:
    """Tokenize PDF syntax while treating stream payloads as opaque bytes."""
    return _tokenize_pdf(data, 0)


def tokenize_pdf_relaxed(data: bytes) -> tuple[PdfToken, ...]:
    """Tokenize with a separately verifiable recovery for a joined endstream marker."""
    return _tokenize_pdf(data, 0, allow_joined_marker=True)


def _tokenize_pdf_window(data: bytes, start: int, end: int) -> tuple[PdfToken, ...]:
    """Tokenize only a bounded source slice and retain source offsets."""
    start = max(0, min(len(data), start))
    end = max(start, min(len(data), end))
    return tuple(
        PdfToken(token.kind, token.value, start + token.offset, start + token.end_offset)
        for token in _tokenize_pdf(data[start:end], 0)
    )
