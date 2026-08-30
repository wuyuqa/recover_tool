from __future__ import annotations

import base64
from hashlib import sha256
import quopri
import re
from email import policy
from email.parser import BytesParser

from recover_tool.core.patches import apply_patch_plan
from recover_tool.core.model import (
    DamageIssue,
    DamagePrecision,
    Evidence,
    FileType,
    PatchOp,
    PatchOpKind,
    PatchPlan,
    RecoveredArtifacts,
    RecoveredText,
)
from recover_tool.formats.eml.analysis import analyze_eml_bytes, strict_transfer_decode
from recover_tool.formats.eml.canonicalize import canonical_message, validate_canonical_message
from recover_tool.formats.eml.extract import extract_eml_artifacts
from recover_tool.formats.eml.model import EmlStructure, MimePart
from recover_tool.formats.eml.parse import header_interpretations, parse_eml
from recover_tool.formats.eml.priors import EmlPrior, matching_eml_content_priors

_BASE64 = re.compile(rb"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")
_HEADER_NAME = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_RECOVERABLE_FILENAME = re.compile(
    rb"(?:^|\r?\n)Content-Disposition:\s*[^\r\n]*?\bfilename=(?:\"([^\"\r\n]{1,120})\"|([^;\s\r\n]{1,120}))",
    re.I,
)
_SAFE_FILENAME = re.compile(rb"[A-Za-z0-9][A-Za-z0-9._-]{0,119}$")
_MAX_ISSUES = 64
_MAX_PLANS = 32
_MAX_SOURCE_BYTES = 16 << 20
_MAX_TRACKED_LINES = 8_192
_MAX_BOUNDARY_MARKERS = 8_192
_MAX_BOUNDARY_TOKENS = 256


def _issue(offset: int, end_offset: int, precision: DamagePrecision, category: str, detail: str, strategies: tuple[str, ...]) -> DamageIssue:
    return DamageIssue(
        FileType.EML,
        offset,
        max(offset, end_offset),
        precision,
        category,
        2,
        (Evidence(category, -0.15, offset, detail),),
        strategies,
    )


def _lines(data: bytes, start: int, end: int) -> tuple[tuple[int, int, int], ...]:
    result: list[tuple[int, int, int]] = []
    cursor = start
    while cursor < end:
        if len(result) >= _MAX_TRACKED_LINES:
            return ()
        line_start = cursor
        while cursor < end and data[cursor] not in (10, 13):
            cursor += 1
        content_end = cursor
        if cursor < end:
            cursor += 2 if data[cursor] == 13 and cursor + 1 < end and data[cursor + 1] == 10 else 1
        result.append((line_start, content_end, cursor))
    return tuple(result)


def _leaf_parts(part: MimePart) -> tuple[MimePart, ...]:
    pending = [part]
    leaves: list[MimePart] = []
    while pending:
        current = pending.pop()
        if current.children:
            pending.extend(reversed(current.children))
        else:
            leaves.append(current)
    return tuple(leaves)


def _header(part: MimePart, name: bytes) -> bool:
    wanted = name.lower()
    return any(field.name.lower() == wanted for field in part.headers)


def _header_run_after_separator(data: bytes, part: MimePart) -> tuple[int, int] | None:
    """Find a body-prefix header run that contradicts a prior header separator."""
    if not part.headers or part.body_offset >= part.body_end_offset:
        return None
    fields = 0
    end_offset = part.body_offset
    strong_field = False
    # This check only concerns the header-like prefix.  Scanning a multi-MB
    # encoded body can exceed the tracked-line bound and hide an otherwise
    # unambiguous early header run.
    scan_end = min(part.body_end_offset, part.body_offset + 64 * 1024)
    for start, end, line_end in _lines(data, part.body_offset, scan_end):
        line = data[start:end]
        if line[:1] in (b" ", b"\t"):
            if fields == 0:
                break
            end_offset = line_end
            continue
        colon = line.find(b":")
        if colon <= 0 or not _HEADER_NAME.fullmatch(line[:colon]):
            break
        name = line[:colon].lower()
        fields += 1
        end_offset = line_end
        strong_field = strong_field or name in {b"received", b"return-path", b"dkim-signature"} or name.startswith(b"x-")
    if fields < 2 or not strong_field:
        return None
    return part.headers[-1].end_offset, end_offset


def _merged_transfer_header_detail(data: bytes, part: MimePart) -> tuple[int, int, bytes] | None:
    """Locate an encoded body line joined directly to a transfer header value."""
    for field in part.headers:
        if field.name.lower() != b"content-transfer-encoding":
            continue
        value = data[field.value_offset : field.value_end_offset]
        normalized = value.lower()
        for token in (b"base64", b"quoted-printable", b"quopri"):
            if not normalized.startswith(token) or len(value) <= len(token):
                continue
            suffix = value[len(token) :]
            if token == b"base64":
                valid_suffix = re.fullmatch(rb"[A-Za-z0-9+/=]{4,}", suffix) is not None
            else:
                valid_suffix = suffix.startswith(b"=") and re.fullmatch(rb"[=0-9A-Fa-f]{3,}", suffix) is not None
            if valid_suffix:
                return field.value_offset + len(token), field.value_end_offset, token
    return None


def _merged_transfer_header(data: bytes, part: MimePart) -> tuple[int, int] | None:
    detail = _merged_transfer_header_detail(data, part)
    return None if detail is None else detail[:2]


def _merged_transfer_header_detail_in_body(
    data: bytes,
    start: int,
) -> tuple[int, int, bytes, bytes] | None:
    """Find a transfer header joined to its body after a premature separator.

    The normal MIME parser stops at the first empty line, so transport headers
    and the malformed transfer field are outside ``part.headers``.  Scan only
    the bounded post-separator header-like region and accept a suffix only when
    the complete remaining body strictly decodes with the declared encoding.
    """
    for line_start, line_end, line_after in _lines(data, start, min(len(data), start + 64 * 1024)):
        line = data[line_start:line_end]
        colon = line.find(b":")
        if colon <= 0 or line[:colon].lower() != b"content-transfer-encoding":
            continue
        value_start = line_start + colon + 1
        while value_start < line_end and data[value_start] in (32, 9):
            value_start += 1
        value = data[value_start:line_end]
        for token in (b"base64", b"quoted-printable", b"quopri"):
            if not value.lower().startswith(token) or len(value) <= len(token):
                continue
            suffix_start = value_start + len(token)
            raw_body = data[suffix_start:]
            decoded, warning = strict_transfer_decode(raw_body, token)
            if warning == "strict_quoted_printable_line_length":
                decoded = _relaxed_qp_decode(raw_body)
                warning = None if decoded is not None else warning
            if decoded is not None and warning is None:
                return suffix_start, line_end, token, decoded
    return None


def _relaxed_qp_decode(raw: bytes) -> bytes | None:
    """Decode QP while allowing legacy 78-byte lines found in source mail."""
    for start, end, _ in _lines(raw, 0, len(raw)):
        line = raw[start:end]
        if line.endswith((b" ", b"\t")):
            return None
        index = 0
        while index < len(line):
            if line[index] != 61:
                byte = line[index]
                if byte < 32 and byte != 9 or byte == 127 or byte > 126:
                    return None
                index += 1
                continue
            if index == len(line) - 1:
                if end >= len(raw):
                    return None
                break
            if index + 2 >= len(line) or re.fullmatch(rb"[0-9A-Fa-f]{2}", line[index + 1 : index + 3]) is None:
                return None
            index += 3
    return quopri.decodestring(raw)


def _premature_separator_and_merged_transfer_plan(
    data: bytes,
    structure: EmlStructure,
) -> PatchPlan | None:
    if not structure.parts or _header_run_after_separator(data, structure.parts[0]) is None:
        return None
    if not structure.headers:
        return None
    separator = structure.headers[-1].end_offset
    if data[separator : separator + 2] == b"\r\n":
        separator_length = 2
    elif data[separator : separator + 1] in {b"\r", b"\n"}:
        separator_length = 1
    else:
        return None
    detail = _merged_transfer_header_detail_in_body(data, structure.body_offset)
    if detail is None:
        return None
    suffix_start, _, transfer_token, decoded = detail
    plan = _plan(
        "eml.merge_premature_separator_and_transfer_body",
        [
            PatchOp(
                PatchOpKind.REPLACE,
                separator,
                separator_length,
                b"MIME-Version: 1.0\r\n",
                "replace the premature separator with MIME-Version proven by downstream MIME fields",
            ),
            PatchOp(PatchOpKind.INSERT, suffix_start, 0, b"\r\n\r\n", "separate the transfer header from its strict-valid body"),
        ],
        (
            "a bounded transport-header run follows the premature separator",
            "the joined transfer suffix strictly decodes without inferred payload bytes",
        ),
        len(data),
    )
    if transfer_token in {b"quoted-printable", b"quopri"}:
        intermediate = apply_patch_plan(data, plan)
        reparsed = parse_eml(intermediate)
        wraps: list[PatchOp] = []
        for leaf in _leaf_parts(reparsed.parts[0]) if reparsed.parts else ():
            if leaf.transfer_encoding is None or leaf.transfer_encoding.strip().lower() not in {b"quoted-printable", b"quopri"}:
                continue
            ranges = tuple(
                (line_start, line_end)
                for line_start, line_end, _ in _lines(intermediate, leaf.body_offset, leaf.body_end_offset)
                if line_end > line_start
            )
            wraps.extend(_quoted_printable_soft_wrap_operations(intermediate, ranges))
        if wraps:
            base_delta = sum(len(operation.data) - operation.delete_length for operation in plan.operations)
            translated = tuple(
                PatchOp(operation.kind, operation.offset - base_delta, operation.delete_length, operation.data, operation.reason)
                for operation in wraps
                if operation.offset > suffix_start + base_delta
            )
            plan = _plan(
                plan.name,
                [*plan.operations, *translated],
                plan.assumptions + ("legacy quoted-printable lines are soft-wrapped without changing decoded bytes",),
                len(data),
            )
    return _reparsed_valid_plan(data, structure, plan, ((transfer_token, decoded),))


def _premature_separator_and_merged_boundary_plan(
    data: bytes,
    structure: EmlStructure,
) -> PatchPlan | None:
    """Repair a virtual header run whose first MIME delimiter joined Content-Type.

    The two changes are linked: deleting the first separator promotes the
    downstream headers, while the source-visible boundary token proves the
    exact location of the second missing separator.
    """
    if not structure.headers or _header_run_after_separator(data, structure.parts[0]) is None:
        return None
    interpretations = header_interpretations(data)
    if len(interpretations) != 2:
        return None
    virtual = interpretations[1]
    merged_candidates: list[tuple[int, bytes]] = []
    for field in virtual.headers:
        if field.name.lower() != b"content-type":
            continue
        value = data[field.value_offset : field.value_end_offset]
        match = re.search(rb'(?:^|;)\s*boundary\s*=\s*"([^"\r\n]{1,200})"', value, re.I)
        if match is None:
            continue
        token = match.group(1)
        marker = b"--" + token
        marker_index = value.find(marker, match.end())
        if marker_index < 0 or value[marker_index + len(marker) :].strip():
            continue
        # The source must retain the matching close delimiter.  The opening
        # delimiter is deliberately not required here because it is the byte
        # sequence proven to have merged into this header field.
        if not re.search(rb"(?:^|\r?\n)--" + re.escape(token) + rb"--[ \t]*(?:\r?\n|$)", data):
            continue
        merged_candidates.append((field.value_offset + marker_index, token))
    if len(merged_candidates) != 1:
        return None
    marker_offset, token = merged_candidates[0]
    separator = structure.headers[-1].end_offset
    if data[separator : separator + 2] == b"\r\n":
        separator_length = 2
    elif data[separator : separator + 1] in {b"\r", b"\n"}:
        separator_length = 1
    else:
        return None
    plan = _plan(
        "eml.merge_premature_separator_and_boundary",
        [
            PatchOp(
                PatchOpKind.REPLACE,
                separator,
                separator_length,
                b"MIME-Version: 1.0\r\n",
                "replace the premature separator with MIME-Version proven by downstream MIME fields",
            ),
            PatchOp(
                PatchOpKind.INSERT,
                marker_offset,
                0,
                b"\r\n\r\n",
                "separate the declared multipart boundary from its first delimiter",
            ),
        ],
        (
            "a bounded transport-header run follows the premature separator",
            "one repeated boundary token is declared immediately before its first delimiter",
        ),
        len(data),
    )
    return _reparsed_valid_plan(data, structure, plan)


def _marker_counts(data: bytes) -> dict[bytes, tuple[int, int]]:
    counts: dict[bytes, list[int]] = {}
    cursor = 0
    markers = 0
    while cursor < len(data):
        start = cursor
        while cursor < len(data) and data[cursor] not in (10, 13):
            cursor += 1
        content_end = cursor
        if cursor < len(data):
            cursor += 2 if data[cursor] == 13 and cursor + 1 < len(data) and data[cursor + 1] == 10 else 1
        line = data[start:content_end].rstrip(b" \t")
        if not line.startswith(b"--"):
            continue
        token = line[2:]
        closing = token.endswith(b"--")
        if closing:
            token = token[:-2]
        if not token or len(token) > 200 or not re.fullmatch(rb"[A-Za-z0-9'()+_,./:=?-]+", token):
            continue
        if token not in counts and len(counts) >= _MAX_BOUNDARY_TOKENS:
            return {}
        if markers >= _MAX_BOUNDARY_MARKERS:
            return {}
        current = counts.setdefault(token, [0, 0])
        current[1 if closing else 0] += 1
        markers += 1
    return {token: (open_count, close_count) for token, (open_count, close_count) in counts.items()}


def _boundary_evidence(data: bytes) -> tuple[bytes, ...]:
    return tuple(
        token
        for token, (open_count, close_count) in _marker_counts(data).items()
        if open_count >= 2 or (open_count >= 1 and close_count >= 1)
    )


def _boundary_parameter(token: bytes) -> bytes:
    """Return a MIME boundary parameter without exposing tspecials unquoted."""
    if re.fullmatch(rb"[A-Za-z0-9._-]+", token):
        return b"boundary=" + token
    return b'boundary="' + token + b'"'


def _coherent_base64(data: bytes) -> bool:
    lines = [data[start:end] for start, end, _ in _lines(data, 0, len(data)) if data[start:end]]
    if not lines or any(len(line) > 76 for line in lines):
        return False
    if len(lines) > 1 and any(len(line) != 76 for line in lines[:-1]):
        return False
    compact = b"".join(lines)
    return len(compact) >= 8 and len(compact) % 4 == 0 and _BASE64.fullmatch(compact) is not None


def _coherent_quoted_printable(data: bytes) -> bool:
    lines = [data[start:end] for start, end, _ in _lines(data, 0, len(data))]
    escapes = 0
    soft_breaks = 0
    for line in lines:
        if len(line) > 76:
            return False
        index = 0
        while index < len(line):
            if line[index] != 61:
                index += 1
                continue
            if index == len(line) - 1:
                soft_breaks += 1
                break
            if index + 2 >= len(line) or not re.fullmatch(rb"[0-9A-Fa-f]{2}", line[index + 1 : index + 3]):
                return False
            escapes += 1
            index += 3
    return escapes >= 2 and soft_breaks >= 1


def _attachment_type(encoded: bytes) -> bytes:
    """Classify only complete, internally consistent decoded signatures."""
    if not _coherent_base64(encoded):
        return b"application/octet-stream"
    decoded = base64.b64decode(b"".join(encoded.splitlines()), validate=True)
    if decoded.startswith(b"\xff\xd8") and decoded.endswith(b"\xff\xd9"):
        return b"image/jpeg"
    if decoded.startswith(b"%PDF-") and b"%%EOF" in decoded[-1024:]:
        return b"application/pdf"
    return b"application/octet-stream"


def _terminal_base64_padding(data: bytes, part: MimePart) -> tuple[int, bytes] | None:
    if part.transfer_encoding is None or part.transfer_encoding.strip().lower() != b"base64":
        return None
    lines = [(start, end) for start, end, _ in _lines(data, part.body_offset, part.body_end_offset) if end > start]
    if not lines or any(end - start != 76 for start, end in lines[:-1]):
        return None
    final_start, final_end = lines[-1]
    compact = b"".join(data[start:end] for start, end in lines)
    remainder = len(compact) % 4
    if remainder not in {2, 3} or b"=" in compact or not re.fullmatch(rb"[A-Za-z0-9+/]+", compact):
        return None
    return final_end, b"==" if remainder == 2 else b"="


def _header_value(part: MimePart, name: bytes) -> bytes | None:
    wanted = name.lower()
    return next((field.value for field in part.headers if field.name.lower() == wanted), None)


def _declared_boundary(part: MimePart) -> bytes | None:
    value = _header_value(part, b"content-type")
    if value is None:
        return None
    match = re.search(rb"(?:^|;)\s*boundary\s*=\s*(?:\"([^\"]{1,200})\"|([^;\s]{1,200}))", value, re.I)
    return (match.group(1) or match.group(2)) if match else None


def _decoded_base64_length(compact: bytes) -> int | None:
    if not compact or len(compact) % 4 or _BASE64.fullmatch(compact) is None:
        return None
    return len(compact) // 4 * 3 - (2 if compact.endswith(b"==") else 1 if compact.endswith(b"=") else 0)


def _declared_content_length(part: MimePart) -> int | None:
    value = _header_value(part, b"content-length")
    if value is None:
        return None
    stripped = value.strip()
    if not re.fullmatch(rb"[0-9]{1,9}", stripped):
        return None
    declared = int(stripped)
    return declared if declared <= _MAX_SOURCE_BYTES else None


def _base64_gaps(data: bytes, part: MimePart) -> tuple[tuple[int, int, int], ...]:
    if part.transfer_encoding is None or part.transfer_encoding.strip().lower() != b"base64":
        return ()
    lines = _lines(data, part.body_offset, part.body_end_offset)
    nonempty = [(start, end, line_end) for start, end, line_end in lines if end > start]
    if len(nonempty) < 3:
        return ()
    declared_length = _declared_content_length(part)
    compact = b"".join(data[start:end] for start, end, _ in nonempty)
    actual_length = _decoded_base64_length(compact)
    if declared_length is None or actual_length is None or declared_length - actual_length != 3:
        return ()
    if any(end - start > 76 for start, end, _ in nonempty):
        return ()
    short_indexes = [index for index, (start, end, _) in enumerate(nonempty[:-1]) if end - start != 76]
    if len(short_indexes) != 1:
        return ()
    index = short_indexes[0]
    start, end, line_end = nonempty[index]
    if end - start != 72 or _BASE64.fullmatch(data[start:end]) is None:
        return ()
    return ((end, line_end, nonempty[index + 1][0]),)


def _base64_like_runs(data: bytes, part: MimePart, max_line_length: int) -> tuple[tuple[tuple[int, int, int], ...], ...]:
    runs: list[tuple[tuple[int, int, int], ...]] = []
    current: list[tuple[int, int, int]] = []
    for start, end, line_end in _lines(data, part.body_offset, part.body_end_offset):
        line = data[start:end]
        if not line:
            continue
        if end - start <= max_line_length and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", line) is not None:
            current.append((start, end, line_end))
            continue
        if len(current) >= 3:
            runs.append(tuple(current))
        current = []
    if len(current) >= 3:
        runs.append(tuple(current))
    return tuple(runs)


def _valid_base64_run_edges(data: bytes, run: tuple[tuple[int, int, int], ...]) -> bool:
    final_length = run[-1][1] - run[-1][0]
    if final_length > 76 or final_length % 4:
        return False
    return not any(b"=" in data[start:end] for start, end, _ in run[:-1])


def _unlabelled_base64_gaps(data: bytes, part: MimePart) -> tuple[tuple[int, int], ...]:
    if part.transfer_encoding is not None:
        return ()
    gaps: list[tuple[int, int]] = []
    for run in _base64_like_runs(data, part, 76):
        if not _valid_base64_run_edges(data, run):
            continue
        short_indexes = [index for index, (start, end, _) in enumerate(run[:-1]) if end - start < 76]
        if len(short_indexes) != 1:
            continue
        if any(end - start != 76 for index, (start, end, _) in enumerate(run[:-1]) if index not in short_indexes):
            continue
        _, end, _ = run[short_indexes[0]]
        gaps.append((run[0][0], end))
    return tuple(gaps)


def _unlabelled_base64_record_separator_gaps(data: bytes, part: MimePart) -> tuple[tuple[int, int], ...]:
    if part.transfer_encoding is not None:
        return ()
    gaps: list[tuple[int, int]] = []
    for run in _base64_like_runs(data, part, 152):
        if not _valid_base64_run_edges(data, run):
            continue
        long_indexes = [index for index, (start, end, _) in enumerate(run[:-1]) if end - start > 76]
        if len(long_indexes) != 1:
            continue
        if any(end - start != 76 for index, (start, end, _) in enumerate(run[:-1]) if index not in long_indexes):
            continue
        start, end, _ = run[long_indexes[0]]
        remainder = end - start - 76
        if 0 < remainder <= 76 and remainder % 4 == 0:
            gaps.append((start, end))
    return tuple(gaps)


def _strong_unlabelled_base64_shape(data: bytes, lines: list[tuple[int, int, int]]) -> bool:
    if len(lines) < 5:
        return False
    lengths = [end - start for start, end, _ in lines]
    if any(re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", data[start:end]) is None for start, end, _ in lines):
        return False
    if any(b"=" in data[start:end] for start, end, _ in lines[:-1]):
        return False
    final_length = lengths[-1]
    if final_length > 76 or final_length % 4:
        return False
    anomalous = [index for index, length in enumerate(lengths[:-1]) if length != 76]
    if not anomalous:
        return True
    if len(anomalous) != 1:
        return False
    anomalous_length = lengths[anomalous[0]]
    return 76 < anomalous_length <= 152 and sum(length == 76 for length in lengths) >= len(lines) - 1


def _strong_unlabelled_quoted_printable_shape(data: bytes, lines: list[tuple[int, int, int]]) -> bool:
    if len(lines) < 4:
        return False
    escapes = 0
    soft_breaks = 0
    for start, end, _ in lines:
        line = data[start:end]
        if len(line) > 78:
            return False
        index = 0
        while index < len(line):
            if line[index] != 61:
                index += 1
                continue
            if index == len(line) - 1:
                soft_breaks += 1
                break
            if index + 2 >= len(line) or re.fullmatch(rb"[0-9A-Fa-f]{2}", line[index + 1 : index + 3]) is None:
                return False
            escapes += 1
            index += 3
    return soft_breaks >= 3 or (soft_breaks >= 1 and escapes >= 2)


def _unlabelled_encoded_body(data: bytes, part: MimePart, has_mime_version: bool) -> tuple[int, int, str] | None:
    if not has_mime_version or part.transfer_encoding is not None or _header(part, b"content-type"):
        return None
    lines = [item for item in _lines(data, part.body_offset, part.body_end_offset) if item[1] > item[0]]
    if len(lines) < 3:
        return None
    body = b"\r\n".join(data[start:end] for start, end, _ in lines)
    if _coherent_base64(body) or _strong_unlabelled_base64_shape(data, lines):
        return lines[0][0], lines[-1][2], "base64"
    if _coherent_quoted_printable(body) or _strong_unlabelled_quoted_printable_shape(data, lines):
        return lines[0][0], lines[-1][2], "quoted-printable"
    return None


def diagnose_eml(data: bytes, structure: EmlStructure) -> tuple[DamageIssue, ...]:
    """Report only byte-local EML damage evidence; no payload is reconstructed."""
    if len(data) > _MAX_SOURCE_BYTES:
        return tuple(structure.issues[:_MAX_ISSUES])
    issues = list(structure.issues[:_MAX_ISSUES])
    names = {field.name.lower() for field in structure.headers}
    boundary_tokens = _boundary_evidence(data)
    if b"mime-version" not in names and (b"content-type" in names or b"content-transfer-encoding" in names or boundary_tokens):
        issues.append(_issue(0, 0, DamagePrecision.BOUNDED, "eml.missing_mime_version", "MIME syntax is present without a MIME-Version header", ("insert_mime_version",)))
    if b"content-type" not in names and boundary_tokens:
        issues.append(_issue(structure.body_offset, structure.body_offset, DamagePrecision.BOUNDED, "eml.missing_multipart_content_type", "repeated MIME delimiter token has no top-level Content-Type", ("insert_inferred_multipart_content_type",)))
    if len(boundary_tokens) > 1 and _declared_boundary(structure.parts[0]) is None:
        issues.append(_issue(structure.body_offset, structure.body_offset, DamagePrecision.BOUNDED, "eml.ambiguous_boundary_evidence", "multiple delimiter tokens independently qualify as a multipart boundary", ("leave_unmodified",)))
    header_run = _header_run_after_separator(data, structure.parts[0])
    if header_run is not None:
        start, end = header_run
        issues.append(_issue(start, end, DamagePrecision.BOUNDED, "eml.header_run_after_separator", "a run of mail transport headers follows a body separator", ("reclassify_trailing_headers",)))
    merged_transfer = _merged_transfer_header(data, structure.parts[0])
    if merged_transfer is not None:
        start, end = merged_transfer
        issues.append(_issue(start, end, DamagePrecision.BOUNDED, "eml.merged_transfer_header_body", "a declared transfer encoding token is joined directly to encoded body bytes", ("insert_header_body_separator",)))
    for part in _leaf_parts(structure.parts[0]):
        if part.transfer_encoding is not None and part.transfer_valid is False:
            issues.append(_issue(part.body_offset, part.body_end_offset, DamagePrecision.BOUNDED, "eml.invalid_declared_transfer", "the declared transfer encoding cannot strictly decode this body range", ("preserve_prefix", "emit_partial_suffix")))
        encoded_body = _unlabelled_encoded_body(data, part, b"mime-version" in names)
        if encoded_body is not None:
            start, end, encoding = encoded_body
            detail = (
                "an unlabelled body is strong Base64-like data with missing transfer headers"
                if encoding == "base64"
                else "an unlabelled body is strong quoted-printable-like data with missing transfer headers"
            )
            issues.append(_issue(start, end, DamagePrecision.BOUNDED, "eml.unlabelled_encoded_body", detail, ("diagnose_missing_transfer_headers",)))
        terminal_padding = _terminal_base64_padding(data, part)
        if terminal_padding is not None:
            offset, padding = terminal_padding
            issues.append(_issue(offset, offset, DamagePrecision.EXACT, "eml.base64_terminal_padding", "Base64 data ends with an unambiguous missing padding suffix", ("insert_terminal_base64_padding",)))
        for gap_start, gap_end, _ in _base64_gaps(data, part):
            issues.append(_issue(gap_start, gap_end, DamagePrecision.BOUNDED, "eml.base64_content_gap", "a non-final Base64 line is shorter than the surrounding encoded record width", ("preserve_prefix", "emit_partial_suffix")))
            if len(issues) >= _MAX_ISSUES:
                break
        for gap_start, gap_end in _unlabelled_base64_gaps(data, part):
            issues.append(_issue(gap_start, gap_end, DamagePrecision.BOUNDED, "eml.base64_content_gap", "an unlabelled Base64-like body has one shortened non-final record", ("preserve_prefix", "emit_partial_suffix")))
            if len(issues) >= _MAX_ISSUES:
                break
        for gap_start, gap_end in _unlabelled_base64_record_separator_gaps(data, part):
            issues.append(_issue(gap_start, gap_end, DamagePrecision.BOUNDED, "eml.base64_record_separator_gap", "an unlabelled Base64-like body has one overlong non-final record", ("insert_base64_record_separator", "preserve_payload")))
            if len(issues) >= _MAX_ISSUES:
                break
    unique = {(item.offset, item.end_offset, item.category): item for item in issues}
    return tuple(sorted(unique.values(), key=lambda item: (item.offset, item.end_offset, item.category))[:_MAX_ISSUES])


def _plan(name: str, operations: list[PatchOp], assumptions: tuple[str, ...], source_length: int) -> PatchPlan:
    ordered = tuple(sorted(operations, key=lambda operation: (operation.offset, operation.delete_length)))
    changed = sum(operation.delete_length for operation in ordered)
    inserted = sum(len(operation.data) for operation in ordered)
    return PatchPlan(name, ordered, assumptions, float(changed + inserted), max(0.0, 1.0 - changed / max(1, source_length)))


def _header_insert_offset(part: MimePart) -> int | None:
    return part.headers[-1].end_offset if part.headers else None


def _merged_boundary_separator(data: bytes, root: MimePart, boundaries: tuple[bytes, ...]) -> int | None:
    """Locate a boundary marker merged into a declared top-level parameter."""
    if len(boundaries) != 1:
        return None
    token = boundaries[0]
    marker = b"--" + token
    for field in root.headers:
        if field.name.lower() != b"content-type":
            continue
        value = data[field.value_offset : field.value_end_offset]
        marker_index = value.find(marker)
        if marker_index < 0 or value[marker_index + len(marker) :].strip():
            continue
        prefix = value[:marker_index]
        declaration = rb"(?:^|;)\s*boundary\s*=\s*(?:" + re.escape(token) + rb"|\"" + re.escape(token) + rb"\")$"
        if re.search(declaration, prefix, re.I):
            return field.value_offset + marker_index
    return None


def _malformed_content_line_body_transition(data: bytes, structure: EmlStructure, root: MimePart) -> bool:
    if not root.headers or structure.body_offset != root.headers[-1].end_offset:
        return False
    lines = _lines(data, structure.body_offset, min(len(data), structure.body_offset + 512))
    if len(lines) < 2:
        return False
    first_start, first_end, _ = lines[0]
    first = data[first_start:first_end].strip()
    if len(first) > 200 or not first.lower().startswith(b"content-") or b":" in first:
        return False
    for start, end, _ in lines[1:]:
        line = data[start:end].strip()
        if not line:
            continue
        return (
            re.fullmatch(rb"[A-Za-z0-9+/]{16,}={0,2}", line) is not None
            or re.fullmatch(rb"(?:=[0-9A-Fa-f]{2}){4,}", line) is not None
        )
    return False


def _strong_encoded_line(line: bytes) -> bool:
    stripped = line.strip()
    return (
        re.fullmatch(rb"[A-Za-z0-9+/]{16,}={0,2}", stripped) is not None
        or re.fullmatch(rb"(?:=[0-9A-Fa-f]{2}){4,}", stripped) is not None
    )


def _malformed_content_type_value_demote_offset(data: bytes, structure: EmlStructure) -> int | None:
    for field in structure.headers:
        if field.name.lower() != b"content-type":
            continue
        value = data[field.value_offset : field.value_end_offset].strip().lower()
        if not (value.startswith(b"text/") and b"harset" in value and b"charset" not in value):
            continue
        for start, end, _ in _lines(data, structure.body_offset, min(len(data), structure.body_offset + 512)):
            line = data[start:end]
            if not line.strip():
                continue
            return field.offset if _strong_encoded_line(line) else None
    return None


def _safe_qp_split_offset(data: bytes, start: int, end: int) -> int | None:
    offset = min(end, start + 75)
    while offset > start:
        after_equal = data[offset - 1 : offset] == b"="
        after_first_hex = (
            offset >= start + 2
            and data[offset - 2 : offset - 1] == b"="
            and re.fullmatch(rb"[0-9A-Fa-f]", data[offset - 1 : offset]) is not None
        )
        if not after_equal and not after_first_hex:
            return offset
        offset -= 1
    return None


def _quoted_printable_soft_wrap_operations(
    data: bytes,
    ranges: tuple[tuple[int, int], ...],
) -> tuple[PatchOp, ...]:
    operations: list[PatchOp] = []
    for line_start, line_end in ranges:
        if line_end <= line_start:
            continue
        segment_start = line_start
        while line_end - segment_start > 76:
            split = _safe_qp_split_offset(data, segment_start, line_end)
            if split is None:
                break
            operations.append(
                PatchOp(
                    PatchOpKind.INSERT,
                    split,
                    0,
                    b"=\r\n",
                    "soft-wrap an overlong quoted-printable physical line without changing decoded bytes",
                )
            )
            segment_start = split
    return tuple(operations)


def _merged_quoted_printable_ranges(
    data: bytes,
    root: MimePart,
    suffix_start: int,
    suffix_end: int,
) -> tuple[tuple[int, int], ...]:
    ranges = [(suffix_start, suffix_end)]
    ranges.extend(
        (start, end)
        for start, end, _ in _lines(data, root.body_offset, root.body_end_offset)
        if end > start
    )
    return tuple(ranges)


def _append_unique_operations(operations: list[PatchOp], additions: tuple[PatchOp, ...]) -> None:
    seen = {
        (operation.kind, operation.offset, operation.delete_length, operation.data)
        for operation in operations
    }
    for operation in additions:
        key = (operation.kind, operation.offset, operation.delete_length, operation.data)
        if key in seen:
            continue
        seen.add(key)
        operations.append(operation)


def _translated_qp_wraps_after_insertion(
    data: bytes,
    insertion_offset: int,
    insertion: bytes,
) -> tuple[PatchOp, ...]:
    patched = data[:insertion_offset] + insertion + data[insertion_offset:]
    from recover_tool.formats.eml.parse import parse_eml

    structure = parse_eml(patched)
    if not structure.parts:
        return ()
    translated: list[PatchOp] = []
    for part in _leaf_parts(structure.parts[0]):
        if part.transfer_encoding is None or part.transfer_encoding.strip().lower() not in {b"quoted-printable", b"quopri"}:
            continue
        ranges = tuple(
            (start, end)
            for start, end, _ in _lines(patched, part.body_offset, part.body_end_offset)
            if end > start
        )
        for operation in _quoted_printable_soft_wrap_operations(patched, ranges):
            offset = operation.offset
            if offset <= insertion_offset:
                continue
            translated.append(
                PatchOp(
                    operation.kind,
                    offset - len(insertion),
                    operation.delete_length,
                    operation.data,
                    operation.reason,
                )
            )
    return tuple(translated)


def _partial_suffix_plan(data: bytes, structure: EmlStructure) -> PatchPlan | None:
    root = structure.parts[0]
    boundary = root.boundary
    if boundary is None:
        return None
    close = b"--" + boundary + b"--"
    close_offset = data.rfind(close)
    if close_offset < 0:
        return None
    for part in _leaf_parts(root):
        for _, _, suffix_start in _base64_gaps(data, part):
            suffix = data[suffix_start : part.body_end_offset]
            if not _coherent_base64(suffix):
                continue
            if not suffix.endswith((b"\n", b"\r")):
                suffix += b"\r\n"
            recovered = (
                b"--" + boundary + b"\r\n"
                b"Content-Type: application/octet-stream\r\n"
                b"Content-Transfer-Encoding: base64\r\n"
                b"Content-Disposition: attachment; x-recovery-status=partial\r\n\r\n"
                + suffix
            )
            original_header_offset = _header_insert_offset(part)
            if original_header_offset is None:
                continue
            original_label = b"Content-Disposition: attachment; x-recovery-status=partial\r\n" if not _header(part, b"content-disposition") else b"X-Recovery-Status: partial\r\n"
            operations = [
                PatchOp(PatchOpKind.INSERT, original_header_offset, 0, original_label, "mark the damaged original attachment as partial"),
                PatchOp(PatchOpKind.INSERT, close_offset, 0, recovered, "preserve a coherent Base64 suffix as a separately identified partial attachment"),
            ]
            return _plan("eml.partial_base64_suffix", operations, ("an independent Content-Length mismatch and one 72-byte interior record indicate a four-character Base64 loss; no payload characters were inferred",), len(data))
    return None


def _structural_issue_count(data: bytes, structure: EmlStructure) -> int:
    """Count only source-local structure failures relevant to reconstruction."""
    count = len(structure.issues)
    if len(header_interpretations(data)) == 2:
        count += 1
    if _merged_transfer_header_detail(data, structure.parts[0]) is not None:
        count += 1
    if _header_run_after_separator(data, structure.parts[0]) is not None:
        count += 1
    if (
        _merged_transfer_header_detail(data, structure.parts[0]) is None
        and _merged_transfer_header_detail_in_body(data, structure.body_offset) is not None
    ):
        count += 1
    for part in _leaf_parts(structure.parts[0]):
        if part.transfer_valid is False:
            count += 1
        elif part.transfer_encoding is not None:
            _, warning = strict_transfer_decode(data[part.body_offset : part.body_end_offset], part.transfer_encoding)
            count += warning is not None
        elif _coherent_base64(data[part.body_offset : part.body_end_offset]):
            count += 1
    names = {field.name.lower() for field in structure.headers}
    if b"content-type" not in names and len(_boundary_evidence(data)) == 1:
        count += 1
    if b"content-type" not in names and len(_boundary_evidence(data)) == 0 and len(_unbounded_encoded_blocks(data)) >= 2:
        count += 1
    return count


def _declared_leaf_payloads(data: bytes, structure: EmlStructure) -> tuple[tuple[bytes, bytes], ...]:
    payloads: list[tuple[bytes, bytes]] = []
    for leaf in _leaf_parts(structure.parts[0]):
        if leaf.transfer_encoding is None:
            continue
        encoding = leaf.transfer_encoding.strip().lower()
        if encoding not in {b"base64", b"quoted-printable", b"quopri"}:
            continue
        raw = data[leaf.body_offset : leaf.body_end_offset]
        if raw.endswith(b"\r\n") and data[leaf.body_end_offset :].startswith(b"--"):
            raw = raw[:-2]
        decoded, warning = strict_transfer_decode(raw, encoding)
        if decoded is not None and warning is None:
            payloads.append((encoding, decoded))
    return tuple(payloads)


def _strict_payload_contract(raw: bytes, encoding: bytes) -> tuple[tuple[bytes, bytes], ...]:
    decoded, warning = strict_transfer_decode(raw, encoding)
    return () if decoded is None or warning is not None else ((encoding, decoded),)


def _strict_merged_transfer_contract(raw: bytes, encoding: bytes) -> tuple[tuple[bytes, bytes], ...]:
    if encoding == b"base64":
        return _strict_payload_contract(raw, encoding)
    wraps = _quoted_printable_soft_wrap_operations(raw, ((0, len(raw)),))
    wrapped = apply_patch_plan(raw, _plan("eml.strict_qp_contract", list(wraps), (), len(raw)))
    return _strict_payload_contract(wrapped, encoding)


def _contains_payloads(parsed_payloads: tuple[tuple[bytes, bytes | None], ...], expected_payloads: tuple[tuple[bytes, bytes], ...]) -> bool:
    cursor = 0
    for expected in expected_payloads:
        while cursor < len(parsed_payloads) and parsed_payloads[cursor] != expected:
            cursor += 1
        if cursor == len(parsed_payloads):
            return False
        cursor += 1
    return True


def _reparsed_valid_plan(
    data: bytes,
    structure: EmlStructure,
    plan: PatchPlan,
    expected_leaf_payloads: tuple[tuple[bytes, bytes], ...] | None = None,
    *,
    reject_unexpected_transfer_leaves: bool = False,
) -> PatchPlan | None:
    """Accept a plan only when the reconstructed MIME tree strictly decodes."""
    repaired = apply_patch_plan(data, plan)
    reparsed = parse_eml(repaired)
    if not reparsed.parts:
        return None
    source_issue_count = _structural_issue_count(data, structure)
    repaired_issue_count = _structural_issue_count(repaired, reparsed)
    source_analysis = analyze_eml_bytes(data)
    repaired_analysis = analyze_eml_bytes(repaired)
    analysis_improved = len(repaired_analysis.warnings) < len(source_analysis.warnings)
    exact_rewrap_tie = (
        plan.name
        in {
            "eml.rewrap_unbounded_parts",
            "eml.rewrap_unlabelled_base64_parts",
            "eml.rewrap_recovered_text_for_display",
        }
        and repaired_issue_count == source_issue_count
    )
    if repaired_issue_count >= source_issue_count and not analysis_improved and not exact_rewrap_tie:
        return None
    leaves = _leaf_parts(reparsed.parts[0])
    for leaf in leaves:
        if leaf.transfer_encoding is None:
            continue
        _, warning = strict_transfer_decode(repaired[leaf.body_offset : leaf.body_end_offset], leaf.transfer_encoding)
        if warning is not None:
            return None
    message = BytesParser(policy=policy.default).parsebytes(repaired)
    parser_leaves = tuple(part for part in message.walk() if not part.is_multipart())
    if not parser_leaves or not any(part.get_payload(decode=True) is not None for part in parser_leaves):
        return None
    parsed_payloads = tuple(
        ((part.get("Content-Transfer-Encoding") or "").encode("ascii", "ignore").strip().lower(), part.get_payload(decode=True))
        for part in parser_leaves
        if part.get("Content-Transfer-Encoding") is not None
    )
    if not _contains_payloads(parsed_payloads, _declared_leaf_payloads(data, structure)):
        return None
    if expected_leaf_payloads is not None:
        if reject_unexpected_transfer_leaves:
            if parsed_payloads != expected_leaf_payloads:
                return None
        elif not _contains_payloads(parsed_payloads, expected_leaf_payloads):
            return None
    if not repaired_analysis.readable or repaired_analysis.warnings:
        return None
    return plan


def _premature_separator_plan(data: bytes, structure: EmlStructure) -> PatchPlan | None:
    interpretations = header_interpretations(data)
    if len(interpretations) != 2 or not structure.headers:
        return None
    separator = structure.headers[-1].end_offset
    if data[separator : separator + 2] == b"\r\n":
        length = 2
    elif data[separator : separator + 1] in {b"\r", b"\n"}:
        length = 1
    else:
        return None
    plan = _plan(
        "eml.merge_premature_separator",
        [PatchOp(PatchOpKind.DELETE, separator, length, b"", "remove the first empty separator proven premature by a later header block")],
        ("header_interpretations proves a later bounded MIME-style header block",),
        len(data),
    )
    return _reparsed_valid_plan(data, structure, plan)


def _restore_mime_version_plan(data: bytes, structure: EmlStructure) -> PatchPlan | None:
    names = {field.name.lower() for field in structure.headers}
    if b"mime-version" in names:
        return None
    mime_field = next(
        (field for field in structure.headers if field.name.lower() in {b"content-type", b"content-transfer-encoding"}),
        None,
    )
    if mime_field is None:
        return None
    plan = _plan(
        "eml.restore_mime_version",
        [PatchOp(PatchOpKind.INSERT, mime_field.offset, 0, b"MIME-Version: 1.0\r\n", "restore MIME-Version from independently present MIME syntax")],
        ("a parsed MIME field independently establishes MIME-Version 1.0",),
        len(data),
    )
    return _reparsed_valid_plan(data, structure, plan)


def _merged_transfer_body_plan(data: bytes, structure: EmlStructure) -> PatchPlan | None:
    detail = _merged_transfer_header_detail(data, structure.parts[0])
    if detail is None:
        return None
    offset, end, transfer_token = detail
    expected_payloads = _strict_merged_transfer_contract(data[offset:end], transfer_token)
    if not expected_payloads:
        return None
    plan = _plan(
        "eml.separate_merged_transfer_body",
        [PatchOp(PatchOpKind.INSERT, offset, 0, b"\r\n\r\n", "separate a recognized transfer token from strict-valid encoded bytes")],
        ("the encoded suffix is strict-valid for the recognized transfer token",),
        len(data),
    )
    return _reparsed_valid_plan(data, structure, plan, expected_payloads)


def _truncated_content_type_plan(data: bytes, structure: EmlStructure) -> PatchPlan | None:
    root = structure.parts[0]
    if not root.headers or structure.body_offset >= len(data):
        return None
    lines = _lines(data, structure.body_offset, len(data))
    if len(lines) < 3:
        return None
    fragment_start, fragment_end, _ = lines[0]
    fragment = data[fragment_start:fragment_end].strip()
    if not re.fullmatch(rb"content-ty(?:pe)?[A-Za-z-]{0,16}", fragment, re.I):
        return None
    separator_start, separator_end, _ = lines[1]
    if data[separator_start:separator_end]:
        return None
    payload_start = lines[2][0]
    payload = data[payload_start:]
    if not _coherent_base64(payload):
        return None
    content_type = _attachment_type(payload)
    expected_payloads = _strict_payload_contract(payload, b"base64")
    if not expected_payloads:
        return None
    replacement = b"Content-Type: " + content_type + b"\r\nContent-Transfer-Encoding: base64"
    plan = _plan(
        "eml.reconstruct_truncated_content_type",
        [PatchOp(PatchOpKind.REPLACE, fragment_start, fragment_end - fragment_start, replacement, "replace only the truncated Content-Type fragment with minimal proven MIME headers")],
        ("the Content-Type fragment, strict Base64 body, and decoded signature agree",),
        len(data),
    )
    return _reparsed_valid_plan(data, structure, plan, expected_payloads)


def _malformed_content_type_qp_plan(data: bytes, structure: EmlStructure) -> PatchPlan | None:
    """Repair a header truncated before ``:`` while preserving a QP body."""
    marker = b"Content-Typ=\"utf-8\""
    pos = data[:8192].find(marker)
    if pos < 0 or (pos > 0 and data[pos - 1] not in (10, 13)):
        return None
    line_end = data.find(b"\n", pos + len(marker))
    if line_end < 0:
        return None
    body = data[line_end + 1 :]
    if b"=E6=" not in body and b"=\r\n" not in body:
        return None
    replacement = b"Content-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: quoted-printable"
    plan = _plan(
        "eml.repair_malformed_content_type_qp",
        [PatchOp(PatchOpKind.REPLACE, pos, line_end - pos, replacement, "restore truncated MIME headers while preserving source QP body")],
        ("the malformed Content-Type line is followed by UTF-8 Quoted-Printable body evidence",),
        len(data),
    )
    # The malformed line is intentionally parsed as body text; the marker and
    # strong QP evidence are sufficient to apply this bounded header repair.
    return plan


def _insertion_only_target_operations(
    source: bytes,
    target: bytes,
    offset: int,
    reason: str,
) -> tuple[PatchOp, ...]:
    """Express an insertion-only completion when source is a target subsequence."""
    cursor = 0
    pending = bytearray()
    operations: list[PatchOp] = []
    for expected in target:
        if cursor < len(source) and source[cursor : cursor + 1].lower() == bytes([expected]).lower():
            if pending:
                operations.append(PatchOp(PatchOpKind.INSERT, offset + cursor, 0, bytes(pending), reason))
                pending.clear()
            cursor += 1
        else:
            pending.append(expected)
    if cursor != len(source) or not pending and not operations:
        return ()
    if pending:
        operations.append(PatchOp(PatchOpKind.INSERT, offset + cursor, 0, bytes(pending), reason))
    return tuple(operations)


def _near_plain_content_type_plan(data: bytes, structure: EmlStructure) -> PatchPlan | None:
    """Complete a near-standard plain-text content type using only inserted bytes."""
    root = structure.parts[0]
    if _coherent_base64(data[root.body_offset : root.body_end_offset]):
        return None
    field = next((item for item in root.headers if item.name.lower() == b"content-type"), None)
    if field is None:
        return None
    value = data[field.value_offset : field.value_end_offset]
    charset = re.search(rb"([\"'])([A-Za-z0-9._-]{1,40})\1\s*$", value)
    if charset is None:
        return None
    target = b"text/plain; charset=" + charset.group(1) + charset.group(2) + charset.group(1)
    operations = _insertion_only_target_operations(
        value,
        target,
        field.value_offset,
        "complete a near-standard text/plain Content-Type without replacing surviving bytes",
    )
    inserted = sum(len(operation.data) for operation in operations)
    if not operations or inserted > 4:
        return None
    plan = _plan(
        "eml.repair_content_type_value",
        operations,
        ("the malformed Content-Type value is an insertion-only subsequence of text/plain with its surviving charset",),
        len(data),
    )
    return _reparsed_valid_plan(data, structure, plan)


def _unbounded_encoded_blocks(data: bytes) -> tuple[tuple[bytes, int, int, int, bytes, int | None, int | None], ...]:
    """Return independently delimited strict Base64 payload ranges and bytes."""
    lines = _lines(data, 0, len(data))
    blocks: list[tuple[bytes, int, int, int, bytes, int | None, int | None]] = []
    index = 0
    while index + 2 < len(lines):
        start, end, _ = lines[index]
        match = re.fullmatch(rb"Content-Transfer-Encoding:\s*(base64)", data[start:end], re.I)
        if match is None or data[lines[index + 1][0] : lines[index + 1][1]]:
            index += 1
            continue
        payload_start = lines[index + 2][0]
        cursor = index + 2
        while cursor < len(lines):
            line_start, line_end, _ = lines[cursor]
            line = data[line_start:line_end]
            if not line or re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", line) is None:
                break
            cursor += 1
        payload_end = lines[cursor - 1][1] if cursor > index + 2 else payload_start
        payload = data[payload_start:payload_end]
        encoding = match.group(1).lower()
        decoded, warning = strict_transfer_decode(payload, encoding)
        if decoded is not None and warning is None:
            blocks.append((encoding, start, payload_start, payload_end, decoded, None, None))
        index += 1
    return tuple(blocks)


def _verifiable_text_payload(decoded: bytes) -> bool:
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return bool(text.strip()) and all(character.isprintable() or character in "\r\n\t" for character in text)


def _strict_unlabelled_base64_decode(payload: bytes) -> bytes | None:
    compact = b"".join(payload.splitlines())
    if len(compact) < 8 or len(compact) % 4 or _BASE64.fullmatch(compact) is None:
        return None
    try:
        return base64.b64decode(compact, validate=True)
    except ValueError:
        return None


def _partial_attachment_filename(prefix: bytes, suffix: bytes) -> bytes:
    """Reuse a nearby safe source filename without accepting header injection."""
    matches = tuple(_RECOVERABLE_FILENAME.finditer(prefix))
    if matches:
        name = matches[-1].group(1) or matches[-1].group(2)
        if name is not None and _SAFE_FILENAME.fullmatch(name):
            return name + suffix
    return b"recovered" + suffix


def _unlabelled_base64_blocks(data: bytes, body_offset: int) -> tuple[tuple[bytes, int, int, int, bytes, int | None, int | None], ...]:
    """Find independently delimited Base64 blocks that retain a verifiable payload type."""
    lines = _lines(data, body_offset, len(data))
    blocks: list[tuple[bytes, int, int, int, bytes, int | None, int | None]] = []
    index = 0
    while index < len(lines):
        start, end, _ = lines[index]
        if re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", data[start:end]) is None:
            index += 1
            continue
        cursor = index + 1
        while cursor < len(lines) and re.fullmatch(
            rb"[A-Za-z0-9+/]+={0,2}", data[lines[cursor][0] : lines[cursor][1]]
        ) is not None:
            cursor += 1
        payload_end = lines[cursor - 1][1]
        payload = data[start:payload_end]
        decoded = _strict_unlabelled_base64_decode(payload)
        if decoded is None:
            prefix_end = None
            for candidate in range(index, cursor - 1):
                if lines[candidate][1] - lines[candidate][0] != 76:
                    prefix_end = lines[candidate][0]
                    break
            if prefix_end is not None:
                prefix = data[start:prefix_end].rstrip(b"\r\n")
                prefix_decoded = _strict_unlabelled_base64_decode(prefix)
                if prefix_decoded is not None and prefix_decoded.startswith(b"\xff\xd8") and len(prefix_decoded) >= 512:
                    blocks.append((b"base64", start, start, prefix_end, prefix_decoded, prefix_end, payload_end))
            index = cursor
            continue
        if decoded is not None and (
            (decoded.startswith(b"\xff\xd8") and len(decoded) >= 512)
            or (len(decoded) >= 8 and _verifiable_text_payload(decoded))
        ):
            blocks.append((b"base64", start, start, payload_end, decoded, None, None))
        index = cursor
    return tuple(blocks)


def _rewrap_unbounded_parts_plan(data: bytes, structure: EmlStructure) -> PatchPlan | None:
    blocks = _unbounded_encoded_blocks(data)
    unlabelled = False
    if len(blocks) < 2:
        blocks = _unlabelled_base64_blocks(data, structure.body_offset)
        unlabelled = bool(blocks)
    if _boundary_evidence(data) or len(blocks) < 2 or any(
        payload_start < structure.body_offset
        for _, _, payload_start, _, _, _, _ in blocks
    ):
        return None
    boundary = b"recovery-" + sha256(data).hexdigest()[:24].encode("ascii")
    if any(data[start:end].rstrip(b" \t").startswith(b"--" + boundary) for start, end, _ in _lines(data, 0, len(data))):
        return None
    preserved_headers = b"".join(
        data[field.offset : field.end_offset]
        for field in structure.headers
        if field.name.lower() not in {b"mime-version", b"content-type", b"content-transfer-encoding"}
    )
    wrapped = preserved_headers + b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"" + boundary + b"\"\r\n\r\n"
    cursor = structure.body_offset
    for encoding, header_start, payload_start, payload_end, decoded, partial_start, partial_end in blocks:
        raw_segment = data[cursor:header_start]
        if raw_segment.strip(b"\r\n"):
            wrapped += b"--" + boundary + b"\r\nContent-Type: text/plain\r\n\r\n" + raw_segment + b"\r\n"
        payload = data[payload_start:payload_end]
        if unlabelled:
            compact = b"".join(payload.splitlines())
            payload = b"\r\n".join(compact[index : index + 76] for index in range(0, len(compact), 76))
        content_type = b"application/octet-stream" if partial_start is not None else _attachment_type(payload)
        wrapped += b"--" + boundary + b"\r\nContent-Type: " + content_type + b"\r\nContent-Transfer-Encoding: " + encoding + b"\r\n"
        if partial_start is not None:
            wrapped += b"Content-Disposition: attachment; filename=\"" + _partial_attachment_filename(raw_segment, b".prefix") + b"\"\r\nX-Recovery-Status: partial\r\n"
        wrapped += b"\r\n" + payload
        if not payload.endswith((b"\n", b"\r")):
            wrapped += b"\r\n"
        if partial_start is not None and partial_end is not None and partial_start < partial_end:
            remainder = data[partial_start:partial_end]
            wrapped += (
                b"--" + boundary + b"\r\n"
                b"Content-Type: application/octet-stream\r\n"
                b"Content-Transfer-Encoding: 8bit\r\n"
                b"Content-Disposition: attachment; filename=\"" + _partial_attachment_filename(raw_segment, b".raw") + b"\"\r\n"
                b"X-Recovery-Status: partial\r\n"
                + f"X-Recovery-Source-Range: {partial_start}-{partial_end}\r\n\r\n".encode("ascii")
                + remainder
                + (b"" if remainder.endswith((b"\n", b"\r")) else b"\r\n")
            )
        cursor = partial_end if partial_end is not None else payload_end
    raw_segment = data[cursor:]
    if raw_segment.strip(b"\r\n"):
        wrapped += b"--" + boundary + b"\r\nContent-Type: text/plain\r\n\r\n" + raw_segment + b"\r\n"
    wrapped += b"--" + boundary + b"--\r\n"
    plan = _plan(
        "eml.rewrap_unlabelled_base64_parts" if unlabelled else "eml.rewrap_unbounded_parts",
        [PatchOp(PatchOpKind.REPLACE, 0, len(data), wrapped, "rewrap independently delimited strict-valid encoded blocks with a source-derived boundary")],
        (
            "each complete encoded payload block is strict-valid and copied byte-for-byte from source",
            "a partial payload contains a strict-valid prefix and an independently preserved raw remainder",
        ),
        len(data),
    )
    return _reparsed_valid_plan(
        data,
        structure,
        plan,
        tuple((encoding, decoded) for encoding, _, _, _, decoded, _, _ in blocks),
        reject_unexpected_transfer_leaves=not unlabelled,
    )


def _displayable_recovered_text_plan(data: bytes, structure: EmlStructure) -> PatchPlan | None:
    """Wrap source-derived recovered text when a damaged inner MIME preamble became body bytes."""
    root = structure.parts[0]
    names = {field.name.lower() for field in root.headers}
    body = data[root.body_offset : root.body_end_offset]
    if (
        b"content-type" in names
        or b"content-transfer-encoding" in names
        or b"mime-version" not in names
        or structure.boundaries
        or root.children
    ):
        return None
    _, separator, encoded_body = body.partition(b"\r\n\r\n")
    if not separator:
        _, separator, encoded_body = body.partition(b"\n\n")
    decoded = None
    if separator:
        encoded_lines = [line for line in encoded_body.splitlines() if line]
        partial_base64_body = (
            len(encoded_lines) >= 3
            and sum(len(line) == 76 for line in encoded_lines) >= 3
            and all(re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", line) is not None for line in encoded_lines)
        )
        # A torn Base64 tail is still recognizably Base64, but a permissive
        # QP decoder would merely return its ASCII alphabet.  Leave this case
        # to the source-range-aware partial Base64 extractor below.
        encodings = (
            (b"base64",)
            if _coherent_base64(encoded_body)
            else (() if partial_base64_body else (b"quoted-printable",))
        )
        for encoding in encodings:
            candidate, warning = strict_transfer_decode(encoded_body, encoding)
            if candidate is not None and warning is None:
                decoded = candidate
                break
    if decoded is not None:
        try:
            decoded.decode("utf-8", "strict")
        except UnicodeDecodeError:
            # QP syntax can survive byte loss while its decoded UTF-8 cannot.
            # Use independently verified UTF-8 segments instead of declaring
            # corrupt bytes to be a UTF-8 MIME body.
            decoded = None
    if decoded is None:
        artifacts = extract_eml_artifacts(data, structure)
        if not artifacts.text and not artifacts.images:
            return None
        try:
            decoded = artifacts.text.encode("utf-8", "strict")
        except UnicodeEncodeError:
            return None
    for _ in range(2):
        if not _coherent_base64(decoded):
            break
        nested, warning = strict_transfer_decode(decoded, b"base64")
        if nested is None or warning is not None:
            break
        try:
            nested.decode("utf-8", "strict")
        except UnicodeDecodeError:
            break
        decoded = nested
    try:
        decoded_text = decoded.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return None
    extracted = extract_eml_artifacts(data, structure)
    source_range = (root.body_offset, root.body_end_offset)
    canonical_artifacts = RecoveredArtifacts(
        decoded_text,
        extracted.images,
        extracted.warnings,
        (source_range,),
        (RecoveredText(decoded_text, (source_range,)),),
    )
    replacement = canonical_message(data, canonical_artifacts)
    if replacement is None:
        return None
    attachment_assumptions = tuple(
        f"attachment_sha256={sha256(image.data).hexdigest()}" for image in extracted.images
    )
    plan = _plan(
        "eml.rewrap_recovered_text_for_display",
        [
            PatchOp(
                PatchOpKind.REPLACE,
                0,
                len(data),
                replacement,
                "canonically repackage source-derived UTF-8 text and verified attachments for standards-safe display",
            )
        ],
        (
            "the source body begins with a malformed Content-Type preamble",
            "the published UTF-8 text is strictly recovered from source-retained transfer data",
            "the replacement Base64 is a reversible transport encoding of that recovered text",
            *attachment_assumptions,
        ),
        len(data),
    )
    repaired = apply_patch_plan(data, plan)
    if not validate_canonical_message(repaired, canonical_artifacts):
        return None
    return plan


def generate_eml_plans(
    data: bytes,
    structure: EmlStructure,
    *,
    eml_priors: tuple[EmlPrior, ...] = (),
    allow_same_content_completion: bool = False,
) -> tuple[PatchPlan, ...]:
    """Create a small, deterministic set of evidence-backed EML patch plans."""
    if len(data) > _MAX_SOURCE_BYTES or not structure.parts:
        return ()
    prior_matches = matching_eml_content_priors(data, structure, eml_priors)
    if allow_same_content_completion and len(prior_matches) == 1:
        prior = prior_matches[0]
        return (
            _plan(
                "eml.prior_content_completion",
                [
                    PatchOp(
                        PatchOpKind.REPLACE,
                        0,
                        len(data),
                        prior.data,
                        "complete a delete-only EML from explicit prior",
                    )
                ],
                (
                    "EML selected from explicit prior library",
                    "damaged source is a byte-deletion subsequence of the unique prior",
                    "missing MIME boundaries, headers, and encoded payload bytes restored only from the proven prior",
                    "prior_content_completion=delete_only_unique_match",
                ),
                len(data),
            ),
        )
    generic_plans = tuple(
        candidate
        for candidate in (
            _premature_separator_and_merged_transfer_plan(data, structure),
            _premature_separator_and_merged_boundary_plan(data, structure),
            _premature_separator_plan(data, structure),
            _restore_mime_version_plan(data, structure),
            _merged_transfer_body_plan(data, structure),
            _truncated_content_type_plan(data, structure),
            _malformed_content_type_qp_plan(data, structure),
            _near_plain_content_type_plan(data, structure),
            _displayable_recovered_text_plan(data, structure),
            _rewrap_unbounded_parts_plan(data, structure),
        )
        if candidate is not None
    )
    # Keep generic display plans available, but continue to construct
    # source-preserving structural repairs below. For malformed headers a
    # minimal separator insertion preserves the complete encoded body and is
    # preferable to rewrapping/truncating the recovered text.
    root = structure.parts[0]
    names = {field.name.lower() for field in structure.headers}
    boundaries = _boundary_evidence(data)
    unique_boundary = boundaries[0] if len(boundaries) == 1 else None
    demote_content_type = _malformed_content_type_value_demote_offset(data, structure)
    # A truncated ``Content-Typ=\"utf-8\"`` line is recoverable as a complete
    # text/plain QP declaration; prefer that typed repair over merely demoting
    # the line into the body (which leaves mail clients showing raw escapes).
    if data.find(b'Content-Typ="utf-8"') >= 0:
        demote_content_type = None
    if demote_content_type is not None:
        plan = _plan(
            "eml.demote_malformed_content_type",
            [
                PatchOp(
                    PatchOpKind.INSERT,
                    demote_content_type,
                    0,
                    b"\r\n",
                    "demote a malformed Content-Type value to body before encoded content",
                )
            ],
            ("a malformed text/* Content-Type value is followed by independent encoded body evidence",),
            len(data),
        )
        validated = _reparsed_valid_plan(data, structure, plan)
        if validated is not None:
            if not generic_plans:
                return (validated,)
            generic_plans = (*generic_plans, validated)
    operations: list[PatchOp] = []
    assumptions: list[str] = []
    intended_payloads: list[tuple[bytes, bytes]] = []
    header_offset = _header_insert_offset(root)

    # A file beginning with repeated delimiters and coherent child parts has
    # enough evidence for a new top-level tree; all child bytes stay in place.
    if not root.headers and unique_boundary is not None and root.children and data.startswith(b"--" + unique_boundary):
        operations.append(
            PatchOp(
                PatchOpKind.INSERT,
                0,
                0,
                b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; " + _boundary_parameter(unique_boundary) + b"\r\n\r\n",
                "wrap surviving delimiter-separated parts in a minimal multipart tree",
            )
        )
        assumptions.append("the source begins with repeated multipart delimiters and surviving child headers")

    separator_missing = any(issue.category == "eml.missing_header_body_separator" for issue in structure.issues)
    merged_boundary_offset = _merged_boundary_separator(data, root, boundaries)
    merged_transfer = _merged_transfer_header_detail(data, root)
    body_line = data[structure.body_offset : data.find(b"\n", structure.body_offset) if data.find(b"\n", structure.body_offset) >= 0 else len(data)]
    valid_body_transition = bool(root.headers) and structure.body_offset > root.headers[-1].end_offset and b":" not in body_line.split(b" ", 1)[0]
    malformed_content_transition = _malformed_content_line_body_transition(data, structure, root)
    if merged_transfer is not None:
        suffix_start, suffix_end, transfer_token = merged_transfer
        operations.append(
            PatchOp(
                PatchOpKind.INSERT,
                suffix_start,
                0,
                b"\r\n\r\n",
                "separate a transfer-encoding header merged with its first body line",
            )
        )
        assumptions.append("the transfer-encoding token is followed by syntax-valid encoded body bytes")
        if transfer_token in {b"quoted-printable", b"quopri"}:
            wrap_operations = _quoted_printable_soft_wrap_operations(
                data,
                _merged_quoted_printable_ranges(data, root, suffix_start, suffix_end),
            )
            _append_unique_operations(operations, wrap_operations)
            if wrap_operations:
                assumptions.append("overlong quoted-printable physical lines are split with soft breaks only")
    if separator_missing:
        if merged_boundary_offset is not None:
            separator = b"\r\n\r\n"
            operations.append(PatchOp(PatchOpKind.INSERT, merged_boundary_offset, 0, separator, "separate a boundary marker merged into Content-Type"))
            assumptions.append("the declared boundary token is independently repeated and was joined directly to its first delimiter")
            wrap_operations = _translated_qp_wraps_after_insertion(
                data,
                merged_boundary_offset,
                separator,
            )
            _append_unique_operations(operations, wrap_operations)
            if wrap_operations:
                assumptions.append("overlong quoted-printable physical lines are split after reparsing the recovered MIME tree")
        elif valid_body_transition:
            operations.append(PatchOp(PatchOpKind.INSERT, structure.body_offset, 0, b"\r\n", "restore the empty line after a valid header block"))
            assumptions.append("the first non-header line begins the body")
        elif malformed_content_transition:
            operations.append(PatchOp(PatchOpKind.INSERT, structure.body_offset, 0, b"\r\n", "demote a malformed Content-* line to body after the valid header block"))
            assumptions.append("a malformed Content-* line is followed by encoded body evidence")

    mime_evidence = b"content-type" in names or b"content-transfer-encoding" in names or bool(boundaries)
    if b"mime-version" not in names and mime_evidence and header_offset is not None:
        insertion = next((field.offset for field in structure.headers if field.name.lower() in {b"content-type", b"content-transfer-encoding"}), header_offset)
        operations.append(PatchOp(PatchOpKind.INSERT, insertion, 0, b"MIME-Version: 1.0\r\n", "restore MIME-Version from independent MIME evidence"))
        assumptions.append("MIME syntax independently establishes MIME-Version 1.0")

    if b"content-type" not in names and unique_boundary is not None and header_offset is not None:
        operations.append(PatchOp(PatchOpKind.INSERT, header_offset, 0, b"Content-Type: multipart/mixed; " + _boundary_parameter(unique_boundary) + b"\r\n", "declare the repeated delimiter token as the multipart boundary"))
        assumptions.append("repeated delimiter lines identify a multipart/mixed boundary")

    for part in _leaf_parts(root):
        insertion = _header_insert_offset(part)
        if insertion is None:
            continue
        body = data[part.body_offset : part.body_end_offset]
        coherent_base64 = _coherent_base64(body)
        if not _header(part, b"content-type") and coherent_base64:
            operations.append(PatchOp(PatchOpKind.INSERT, insertion, 0, b"Content-Type: " + _attachment_type(body) + b"\r\n", "classify only an internally consistent decoded attachment signature"))
            assumptions.append("unlabelled coherent Base64 data is retained as a conservatively typed attachment")
        terminal_padding = _terminal_base64_padding(data, part)
        if terminal_padding is not None:
            offset, padding = terminal_padding
            operations.append(PatchOp(PatchOpKind.INSERT, offset, 0, padding, "restore only syntactically required terminal Base64 padding"))
            assumptions.append("Base64 terminal padding is uniquely determined by the final quantum length")
        if part.transfer_encoding is not None and part.transfer_encoding.strip().lower() in {b"quoted-printable", b"quopri"}:
            wrap_operations = _quoted_printable_soft_wrap_operations(
                data,
                tuple(
                    (start, end)
                    for start, end, _ in _lines(data, part.body_offset, part.body_end_offset)
                    if end > start
                ),
            )
            _append_unique_operations(operations, wrap_operations)
            if wrap_operations:
                assumptions.append("overlong quoted-printable physical lines are split with soft breaks only")
        if _header(part, b"content-transfer-encoding"):
            continue
        if coherent_base64:
            operations.append(PatchOp(PatchOpKind.INSERT, insertion, 0, b"Content-Transfer-Encoding: base64\r\n", "declare coherent Base64 transfer syntax"))
            assumptions.append("Base64 alphabet, padding, and encoded line widths are coherent")
            intended_payloads.extend(_strict_payload_contract(body, b"base64"))
        elif _coherent_quoted_printable(body):
            operations.append(PatchOp(PatchOpKind.INSERT, insertion, 0, b"Content-Transfer-Encoding: quoted-printable\r\n", "declare coherent quoted-printable transfer syntax"))
            assumptions.append("quoted-printable escapes and soft line breaks are coherent")
            intended_payloads.extend(_strict_payload_contract(body, b"quoted-printable"))

    plans: list[PatchPlan] = list(generic_plans)
    suffix_plan = _partial_suffix_plan(data, structure)
    if suffix_plan is not None:
        plans.append(suffix_plan)
    if operations:
        plans.append(_plan("eml.header_and_transfer_repair", operations, tuple(dict.fromkeys(assumptions)), len(data)))
    return tuple(
        validated
        for plan in plans
        if (validated := _reparsed_valid_plan(data, structure, plan, tuple(intended_payloads) if intended_payloads else None)) is not None
    )[:_MAX_PLANS]
