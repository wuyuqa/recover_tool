from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass
import re

from recover_tool.core.model import DamageIssue, DamagePrecision, Evidence, FileType
from recover_tool.formats.eml.model import EmlStructure, HeaderField, MimePart

_FIELD_NAME = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_BOUNDARY_LINE = re.compile(rb"^--([A-Za-z0-9'()+_,./:=?-]{1,200})(--)?[ \t]*$")
_MAX_ISSUES = 64
_MAX_MIME_DEPTH = 32
_MAX_BOUNDARY_MARKERS = 8_192
_MAX_BOUNDARY_TOKENS = 256
_MAX_PARTS = 4_096
_VIRTUAL_HEADER_SCAN_BYTES = 64 * 1024
_MIME_STRUCTURAL_FIELDS = frozenset(
    {b"received", b"content-type", b"content-transfer-encoding", b"mime-version"}
)


@dataclass(frozen=True, slots=True)
class EmlHeaderInterpretation:
    """A source-preserving view of the top-level EML header block."""

    headers: tuple[HeaderField, ...]
    body_offset: int
    separator_offset: int | None
    virtual: bool
    warnings: tuple[str, ...]


def _issue(category: str, offset: int, end_offset: int, detail: str) -> DamageIssue:
    return DamageIssue(FileType.EML, offset, max(offset, end_offset), DamagePrecision.BOUNDED, category, 2, (Evidence(category, 0.0, offset, detail),), ("rescan_eml_structure",))


def _add_issue(issues: list[DamageIssue], category: str, offset: int, end_offset: int, detail: str) -> None:
    if len(issues) < _MAX_ISSUES:
        issues.append(_issue(category, offset, end_offset, detail))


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


def header_interpretations(data: bytes, *, limit: int = 2) -> tuple[EmlHeaderInterpretation, ...]:
    """Return the physical header view and, when justified, one virtual view.

    A virtual view treats one premature empty line as damaged only when it is
    immediately followed by a bounded run of MIME-style fields and another
    empty line.  This keeps normal prose with a colon out of the diagnosis.
    """
    original_headers, original_body, separated = _header_block(data, 0, len(data), [])
    results = [EmlHeaderInterpretation(original_headers, original_body, None, False, ())]
    if limit <= 1 or not separated or original_body >= min(len(data), _VIRTUAL_HEADER_SCAN_BYTES):
        return tuple(results[: max(0, min(limit, 2))])

    alternate_headers, alternate_body, alternate_separated = _header_block(
        data, original_body, min(len(data), _VIRTUAL_HEADER_SCAN_BYTES), []
    )
    if (
        alternate_separated
        and 2 <= len(alternate_headers) <= 32
        and alternate_body > original_body
        and not any(field.name.startswith(b"--") for field in alternate_headers)
        and any(field.name.lower() in _MIME_STRUCTURAL_FIELDS for field in alternate_headers)
    ):
        results.append(
            EmlHeaderInterpretation(
                original_headers + alternate_headers,
                alternate_body,
                original_body - 1,
                True,
                ("header_run_after_separator",),
            )
        )
    return tuple(results[: min(limit, 2)])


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
        lines = data.splitlines()
        compact = b"".join(lines)
        if not compact or len(compact) % 4 or not re.fullmatch(rb"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?", compact):
            return False
        return all(len(line) <= 76 for line in lines if line)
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
    if normalized in {b"7bit", b"8bit", b"binary"}:
        return True
    return False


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
            decoded = raw.decode(encoding, "strict")
        except (LookupError, UnicodeDecodeError) as error:
            failures.append(f"{encoding}: {error.__class__.__name__}")
            continue
        try:
            decoded.encode("utf-8", "strict")
        except UnicodeEncodeError:
            # Some permissive codecs can produce lone surrogates. Never let
            # those values reach JSON or filesystem serialization.
            return None, f"{encoding}: UnicodeEncodeError"
        return decoded, "; ".join(failures) or None
    return None, "; ".join(failures)


def _part(
    data: bytes,
    start: int,
    end: int,
    issues: list[DamageIssue],
    markers: dict[bytes, list[tuple[int, int, bool]]],
    part_budget: list[int],
    depth: int = 0,
) -> MimePart:
    headers, body_offset, _ = _header_block(data, start, end, issues)
    content_type = _header_value(headers, b"content-type")
    encoding = _header_value(headers, b"content-transfer-encoding")
    boundary = _boundary_from_content_type(content_type)
    decoded_text, decode_error = _decode_display(data[body_offset:end], _charset_from_content_type(content_type))
    if decode_error is not None:
        issues.append(_issue("eml.display_decode", body_offset, end, decode_error))
    children: list[MimePart] = []
    if boundary is None:
        boundary = next(
            (
                token
                for token, found in markers.items()
                if any(not close and body_offset <= marker_start < end for marker_start, _, close in found)
                and any(close and body_offset <= marker_start < end for marker_start, _, close in found)
            ),
            None,
        )
    if boundary is not None and depth < _MAX_MIME_DEPTH:
        found = markers.get(boundary, [])
        first = bisect_left(found, (body_offset, -1, False))
        last = bisect_left(found, (end, -1, False))
        events = found[first:last]
        openings: list[tuple[int, int]] = []
        closed_at: int | None = None
        for marker_start, marker_end, close in events:
            if close:
                if not openings or closed_at is not None:
                    issues.append(_issue("eml.impossible_boundary_nesting", marker_start, marker_end, "close delimiter appears before an open delimiter"))
                else:
                    closed_at = marker_start
                continue
            if closed_at is not None:
                issues.append(_issue("eml.impossible_boundary_nesting", marker_start, marker_end, "open delimiter appears after close delimiter"))
            else:
                openings.append((marker_start, marker_end))
        if openings and closed_at is None:
            issues.append(_issue("eml.unclosed_boundary", openings[-1][0], end, "multipart delimiter has no close delimiter"))
        part_end = closed_at if closed_at is not None else end
        for index, (_, marker_end) in enumerate(openings):
            next_start = openings[index + 1][0] if index + 1 < len(openings) else part_end
            if marker_end <= next_start:
                if part_budget[0] <= 0:
                    _add_issue(issues, "eml.part_bound", marker_end, next_start, "MIME part count exceeded bound")
                    break
                part_budget[0] -= 1
                children.append(_part(data, marker_end, next_start, issues, markers, part_budget, depth + 1))
    elif boundary is not None:
        issues.append(_issue("eml.impossible_boundary_nesting", body_offset, end, "MIME nesting depth exceeded bound"))
    return MimePart(start, end, headers, body_offset, end, content_type, encoding, _transfer_valid(data[body_offset:end], encoding), boundary, decoded_text, decode_error, tuple(children))


def _discover_boundaries(data: bytes, issues: list[DamageIssue] | None = None) -> tuple[tuple[bytes, ...], tuple[bytes, ...], dict[bytes, list[tuple[int, int, bool]]]]:
    markers: dict[bytes, list[tuple[int, int, bool]]] = {}
    marker_count = 0
    for start, content_end, line_end in _lines(data):
        line = data[start:content_end]
        if not line.startswith(b"--"):
            continue
        token = line[2:].rstrip(b" \t")
        close = token.endswith(b"--")
        if close:
            token = token[:-2]
        if token and _BOUNDARY_LINE.fullmatch(b"--" + token):
            if token not in markers and len(markers) >= _MAX_BOUNDARY_TOKENS:
                if issues is not None:
                    _add_issue(issues, "eml.boundary_token_bound", start, line_end, "boundary token count exceeded bound")
                break
            if marker_count >= _MAX_BOUNDARY_MARKERS:
                if issues is not None:
                    _add_issue(issues, "eml.boundary_marker_bound", start, line_end, "boundary marker count exceeded bound")
                break
            markers.setdefault(token, []).append((start, line_end, close))
            marker_count += 1
    boundaries = tuple(token for token, found in markers.items() if sum(not close for _, _, close in found) >= 1)
    closed = tuple(token for token in boundaries if any(close for _, _, close in markers[token]))
    return boundaries, closed, markers


def parse_eml(data: bytes) -> EmlStructure:
    """Parse EML syntax directly from bytes, retaining every source coordinate."""
    issues: list[DamageIssue] = []
    headers, body_offset, _ = _header_block(data, 0, len(data), issues)
    boundaries, closed, markers = _discover_boundaries(data, issues)
    root = _part(data, 0, len(data), issues, markers, [_MAX_PARTS - 1])
    content_type = _header_value(headers, b"content-type")
    declared = _boundary_from_content_type(content_type)
    if content_type is not None and b"boundary=" in content_type.lower():
        boundary_parameter = content_type.lower().find(b"boundary=")
        merged_delimiter = any(
            content_type.find(b"--" + token, boundary_parameter + len(b"boundary=")) >= 0
            for token in markers
        )
        if merged_delimiter:
            issues.append(_issue("eml.missing_header_body_separator", 0, body_offset, "boundary delimiter was merged into Content-Type header"))
    if len(issues) > _MAX_ISSUES:
        issues = issues[:_MAX_ISSUES]
    return EmlStructure(data, len(data), headers, body_offset, (root,), boundaries, closed, tuple(issues))
