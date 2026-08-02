from __future__ import annotations

import re

from recover_tool.core.model import DamageIssue, DamagePrecision, Evidence, FileType
from recover_tool.formats.eml.model import EmlStructure, HeaderField, MimePart

_FIELD_NAME = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_BOUNDARY_LINE = re.compile(rb"^--([A-Za-z0-9'()+_,./:=?-]{1,200})(--)?[ \t]*$")
_MAX_ISSUES = 64


def _issue(category: str, offset: int, end_offset: int, detail: str) -> DamageIssue:
    return DamageIssue(FileType.EML, offset, max(offset, end_offset), DamagePrecision.BOUNDED, category, 2, (Evidence(category, 0.0, offset, detail),), ("rescan_eml_structure",))


def _lines(data: bytes, start: int = 0, end: int | None = None) -> tuple[tuple[int, int, int], ...]:
    stop = len(data) if end is None else end
    result: list[tuple[int, int, int]] = []
    index = start
    while index < stop:
        cursor = index
        while cursor < stop and data[cursor] not in (10, 13):
            cursor += 1
        content_end = cursor
        if cursor < stop:
            if data[cursor] == 13 and cursor + 1 < stop and data[cursor + 1] == 10:
                cursor += 2
            else:
                cursor += 1
        result.append((index, content_end, cursor))
        index = cursor
    return tuple(result)


def _header_block(data: bytes, start: int, end: int, issues: list[DamageIssue]) -> tuple[tuple[HeaderField, ...], int, bool]:
    lines = _lines(data, start, end)
    fields: list[HeaderField] = []
    index = 0
    separator = False
    while index < len(lines):
        line_start, content_end, line_end = lines[index]
        content = data[line_start:content_end]
        if not content:
            separator = True
            return tuple(fields), line_end, separator
        colon = content.find(b":")
        if colon <= 0 or not _FIELD_NAME.fullmatch(content[:colon]):
            if fields:
                issues.append(_issue("eml.missing_header_body_separator", line_start, line_end, "header block ended without an empty line"))
            return tuple(fields), line_start, separator
        field_start = line_start
        name = content[:colon]
        value_start = line_start + colon + 1
        while value_start < content_end and data[value_start] in (32, 9):
            value_start += 1
        field_end = line_end
        value_end = content_end
        index += 1
        while index < len(lines):
            continuation_start, continuation_content_end, continuation_end = lines[index]
            if continuation_start >= end or data[continuation_start:continuation_start + 1] not in (b" ", b"\t"):
                break
            field_end = continuation_end
            value_end = continuation_content_end
            index += 1
        fields.append(HeaderField(name, data[value_start:value_end], field_start, field_end, line_start, line_start + colon, value_start, value_end))
    if fields:
        issues.append(_issue("eml.missing_header_body_separator", end, end, "header block reached end of source without an empty line"))
    return tuple(fields), end, separator


def _header_value(headers: tuple[HeaderField, ...], name: bytes) -> bytes | None:
    wanted = name.lower()
    return next((header.value for header in headers if header.name.lower() == wanted), None)


def _boundary_from_content_type(value: bytes | None) -> bytes | None:
    if value is None:
        return None
    match = re.search(rb"(?:^|;)\s*boundary\s*=\s*(?:\"([^\"]{1,200})\"|([^;\s]{1,200}))", value, re.I)
    return (match.group(1) or match.group(2)) if match else None


def _transfer_valid(data: bytes, encoding: bytes | None) -> bool | None:
    if encoding is None:
        return None
    normalized = encoding.strip().lower()
    if normalized == b"base64":
        compact = b"".join(line.strip() for line in data.splitlines())
        if not compact or len(compact) % 4 or not re.fullmatch(rb"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?", compact):
            return False
        return all(len(line.rstrip(b"\r\n")) <= 76 for line in data.splitlines() if line)
    if normalized in {b"quoted-printable", b"quopri"}:
        for line in data.splitlines():
            position = 0
            while position < len(line):
                if line[position] == 61:
                    if position == len(line) - 1:
                        break
                    if position + 2 >= len(line) or not re.fullmatch(rb"[0-9A-Fa-f]{2}", line[position + 1:position + 3]):
                        return False
                    position += 3
                else:
                    position += 1
        return True
    return None


def _charset_from_content_type(value: bytes | None) -> str | None:
    if value is None:
        return None
    match = re.search(rb"(?:^|;)\s*charset\s*=\s*(?:\"([^\"]{1,80})\"|([^;\s]{1,80}))", value, re.I)
    if not match:
        return None
    return (match.group(1) or match.group(2)).decode("ascii", "ignore") or None


def _decode_display(raw: bytes, declared_charset: str | None) -> tuple[str | None, str | None]:
    encodings = tuple(item for item in (declared_charset, "utf-8", "gb18030") if item)
    failures: list[str] = []
    for encoding in encodings:
        try:
            return raw.decode(encoding, "strict"), None
        except (LookupError, UnicodeDecodeError) as error:
            failures.append(f"{encoding}: {error.__class__.__name__}")
    return None, "; ".join(failures)


def _part(data: bytes, start: int, end: int, issues: list[DamageIssue]) -> MimePart:
    headers, body_offset, _ = _header_block(data, start, end, issues)
    content_type = _header_value(headers, b"content-type")
    encoding = _header_value(headers, b"content-transfer-encoding")
    boundary = _boundary_from_content_type(content_type)
    decoded_text, decode_error = _decode_display(data[body_offset:end], _charset_from_content_type(content_type))
    if decode_error is not None:
        issues.append(_issue("eml.display_decode", body_offset, end, decode_error))
    return MimePart(start, end, headers, body_offset, end, content_type, encoding, _transfer_valid(data[body_offset:end], encoding), boundary, decoded_text, decode_error)


def _discover_boundaries(data: bytes) -> tuple[tuple[bytes, ...], tuple[bytes, ...], dict[bytes, list[tuple[int, int, bool]]]]:
    markers: dict[bytes, list[tuple[int, int, bool]]] = {}
    for start, content_end, line_end in _lines(data):
        line = data[start:content_end]
        if not line.startswith(b"--"):
            continue
        token = line[2:].rstrip(b" \t")
        close = token.endswith(b"--")
        if close:
            token = token[:-2]
        if token and _BOUNDARY_LINE.fullmatch(b"--" + token):
            markers.setdefault(token, []).append((start, line_end, close))
    boundaries = tuple(token for token, found in markers.items() if sum(not close for _, _, close in found) >= 1)
    closed = tuple(token for token in boundaries if any(close for _, _, close in markers[token]))
    return boundaries, closed, markers


def parse_eml(data: bytes) -> EmlStructure:
    """Parse EML syntax directly from bytes, retaining every source coordinate."""
    issues: list[DamageIssue] = []
    headers, body_offset, _ = _header_block(data, 0, len(data), issues)
    root = _part(data, 0, len(data), issues)
    boundaries, closed, markers = _discover_boundaries(data)
    content_type = _header_value(headers, b"content-type")
    declared = _boundary_from_content_type(content_type)
    if content_type is not None and b"boundary=" in content_type.lower() and b"--" in content_type:
        issues.append(_issue("eml.missing_header_body_separator", 0, body_offset, "boundary delimiter was merged into Content-Type header"))
    chosen = declared if declared in markers else next((token for token in boundaries if token in closed), None)
    children: list[MimePart] = []
    if chosen is not None:
        openings = [(start, end) for start, end, close in markers[chosen] if not close]
        closes = [start for start, _, close in markers[chosen] if close]
        close_at = closes[0] if closes else len(data)
        for position, (_, marker_end) in enumerate(openings):
            next_start = openings[position + 1][0] if position + 1 < len(openings) else close_at
            if marker_end <= next_start:
                children.append(_part(data, marker_end, next_start, issues))
        if openings and not closes:
            issues.append(_issue("eml.unclosed_boundary", openings[-1][0], len(data), "multipart delimiter has no close delimiter"))
    if len(issues) > _MAX_ISSUES:
        issues = issues[:_MAX_ISSUES]
    root = MimePart(root.offset, root.end_offset, root.headers, root.body_offset, root.body_end_offset, root.content_type, root.transfer_encoding, root.transfer_valid, root.boundary, root.decoded_text, root.decode_error, tuple(children))
    return EmlStructure(data, len(data), headers, body_offset, (root,), boundaries, closed, tuple(issues))
