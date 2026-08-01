from __future__ import annotations

from recover_tool.formats.pdf.model import PdfToken

_WHITESPACE = b"\x00\x09\x0a\x0c\x0d\x20"
_DELIMITERS = b"()<>[]{}/%"
_MAX_TOKENS = 65_536
_MAX_STRING_SCAN = 1_048_576
_MAX_NUMERIC_LEXEME = 64
_MAX_STREAM_FALLBACK_SCAN = 16_777_216
_MAX_STREAM_CANDIDATES = 128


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


def _fallback_endstream(data: bytes, payload_start: int) -> tuple[int, int] | None:
    limit = min(len(data), payload_start + _MAX_STREAM_FALLBACK_SCAN)
    cursor = payload_start
    for _ in range(_MAX_STREAM_CANDIDATES):
        marker = data.find(b"endstream", cursor, limit)
        if marker < 0:
            return None
        marker_end = marker + 9
        if _is_boundary(data, marker - 1) and _is_boundary(data, marker_end):
            probe = marker_end
            while probe < len(data) and data[probe] in _WHITESPACE:
                probe += 1
            if data.startswith(b"endobj", probe) and _is_boundary(data, probe + 6):
                return marker, marker_end
        cursor = marker_end
    return None


def _direct_length(tokens: list[PdfToken]) -> int | None:
    depth = 0
    for index in range(len(tokens) - 1, -1, -1):
        token = tokens[index]
        if token.kind == "DICT_END":
            depth += 1
        elif token.kind == "DICT_START":
            depth -= 1
            if depth == 0:
                dictionary_tokens = tokens[index + 1 :]
                for item_index, item in enumerate(dictionary_tokens[:-1]):
                    if item.kind == "NAME" and item.value == b"Length":
                        value = dictionary_tokens[item_index + 1]
                        if value.kind == "INTEGER" and len(value.value) <= _MAX_NUMERIC_LEXEME:
                            length = int(value.value)
                            return length if length >= 0 else None
                return None
    return None


def tokenize_pdf(data: bytes) -> tuple[PdfToken, ...]:
    """Tokenize PDF syntax while treating stream payloads as opaque bytes."""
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
        numeric = len(value) <= _MAX_NUMERIC_LEXEME and value.lstrip(b"+-").isdigit()
        kind = "INTEGER" if numeric else "KEYWORD"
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
            boundary = _fallback_endstream(data, payload_start)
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
