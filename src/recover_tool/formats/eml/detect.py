from __future__ import annotations

from recover_tool.core.model import Evidence, FileType, FormatEvidence
from recover_tool.formats.eml.analysis import analyze_eml_bytes
from recover_tool.formats.eml.parse import parse_eml


def _top_header_name_ratio(data: bytes) -> tuple[int, int]:
    total = 0
    invalid = 0
    for line in data.splitlines():
        if not line:
            break
        if line[:1] in (b" ", b"\t"):
            continue
        colon = line.find(b":")
        if colon > 0:
            total += 1
            name = line[:colon]
            if not name or any(byte not in b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz" for byte in name):
                invalid += 1
    return invalid, total


def _all_parts(root):
    parts = []
    pending = [root]
    while pending:
        part = pending.pop()
        parts.append(part)
        pending.extend(part.children)
    return parts


def _body_only_record_structure(data: bytes) -> bool:
    record_lines = sum(1 for line in data.splitlines() if line.lstrip().startswith(b"\\par "))
    return 2 <= record_lines <= 32


def detect_eml(data: bytes) -> FormatEvidence:
    """Score independent EML signals without relying on names or filesystem metadata."""
    structure = parse_eml(data)
    signals = analyze_eml_bytes(data)
    evidence: list[Evidence] = []
    conflicts: list[Evidence] = []
    headers = structure.headers
    valid_headers = len(headers)
    if valid_headers >= 2 and structure.body_offset > 0 and not any(issue.category == "eml.missing_header_body_separator" for issue in structure.issues):
        evidence.append(Evidence("eml.headers", 0.25, 0, "coherent RFC header block"))
    names = {header.name.lower() for header in headers}
    if {b"from", b"date", b"message-id"}.issubset(names):
        evidence.append(Evidence("eml.identity_headers", 0.15, 0, "From, Date, and Message-ID headers"))
    if {b"from", b"to", b"date", b"subject", b"message-id"}.issubset(names):
        evidence.append(
            Evidence(
                "eml.identity_header_cluster",
                0.55,
                0,
                "complete sender, recipient, date, subject, and message identity header cluster",
            )
        )
    if b"mime-version" in names or b"content-type" in names or b"content-transfer-encoding" in names:
        if valid_headers >= 2:
            evidence.append(Evidence("eml.mime_headers", 0.15, 0, "MIME-related headers"))
    root = structure.parts[0]
    if structure.boundaries and structure.closed_boundaries:
        evidence.append(Evidence("eml.multipart_boundary", 0.20, root.body_offset, "repeated boundary with close delimiter"))
    transfer_parts = _all_parts(root)
    if any(part.transfer_valid is True for part in transfer_parts):
        evidence.append(Evidence("eml.transfer_encoding", 0.15, root.body_offset, "valid transfer-encoding body"))
    coherent_leaves = [part for part in transfer_parts if not part.children and part.headers and (part.content_type is not None or part.transfer_encoding is not None)]
    if len(coherent_leaves) >= 2:
        evidence.append(Evidence("eml.multipart_parts", 0.10, root.body_offset, "multiple coherent MIME parts"))
    if data and data.count(b"\x00") / len(data) > 0.01:
        conflicts.append(Evidence("eml.binary_nul_ratio", -0.25, 0, "NUL bytes exceed one percent"))
    if data.startswith(b"From:") and valid_headers == 1 and names == {b"from"} and any(issue.category == "eml.missing_header_body_separator" for issue in structure.issues):
        conflicts.append(Evidence("eml.isolated_from_literal", -0.25, 0, "isolated From literal lacks header grammar"))
    if any(issue.category in {"eml.unclosed_boundary", "eml.impossible_boundary_nesting"} for issue in structure.issues):
        conflicts.append(Evidence("eml.impossible_boundary_nesting", -0.20, 0, "multipart boundary is not closed"))
    body_signal = signals.decoded_text_bytes >= 64 and signals.nul_ratio <= 0.01
    body_only_signal = signals.body_offset == 0 and _body_only_record_structure(data)
    separator_damage = any(issue.category == "eml.missing_header_body_separator" for issue in structure.issues)
    semantic_identity_headers = {b"from", b"to", b"date", b"subject", b"message-id"}
    mime_headers = {b"mime-version", b"content-type", b"content-transfer-encoding"}
    structured_body_signal = (
        signals.body_offset > 0
        and valid_headers >= 2
        and not separator_damage
        and bool(names & semantic_identity_headers)
        and bool(names & mime_headers)
    )
    if body_signal and (structured_body_signal or body_only_signal):
        evidence.append(Evidence("eml.body_text_bytes", 0.45, signals.body_offset, "decoded body survives header damage"))
    if signals.roundtrip_integrity and body_signal and (structured_body_signal or body_only_signal):
        evidence.append(Evidence("eml.roundtrip_integrity", 0.25, 0, "parsed body round-trips cleanly"))
    invalid_headers, header_names = _top_header_name_ratio(data)
    if header_names and invalid_headers / header_names > 0.30:
        conflicts.append(Evidence("eml.invalid_header_names", -0.20, 0, "too many invalid header names"))
    score = max(0.0, min(1.0, sum(item.weight for item in evidence) + sum(item.weight for item in conflicts)))
    coverage = min(1.0, (structure.body_offset + sum(part.end_offset - part.offset for part in root.children)) / max(1, len(data)))
    return FormatEvidence(FileType.EML, score, tuple(evidence), tuple(conflicts), coverage)
