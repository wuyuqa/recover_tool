from __future__ import annotations

from recover_tool.core.model import Evidence, FileType, FormatEvidence
from recover_tool.formats.eml.parse import parse_eml


def detect_eml(data: bytes) -> FormatEvidence:
    """Score independent EML signals without relying on names or filesystem metadata."""
    structure = parse_eml(data)
    evidence: list[Evidence] = []
    conflicts: list[Evidence] = []
    headers = structure.headers
    valid_headers = len(headers)
    header_lines = max(1, sum(1 for line in data.splitlines() if b":" in line[:128]))
    if valid_headers >= 2 and structure.body_offset > 0 and not any(issue.category == "eml.missing_header_body_separator" for issue in structure.issues):
        evidence.append(Evidence("eml.headers", 0.25, 0, "coherent RFC header block"))
    names = {header.name.lower() for header in headers}
    if {b"from", b"date", b"message-id"}.issubset(names):
        evidence.append(Evidence("eml.identity_headers", 0.15, 0, "From, Date, and Message-ID headers"))
    if b"mime-version" in names or b"content-type" in names or b"content-transfer-encoding" in names:
        if valid_headers >= 2:
            evidence.append(Evidence("eml.mime_headers", 0.15, 0, "MIME-related headers"))
    root = structure.parts[0]
    if structure.boundaries and structure.closed_boundaries:
        evidence.append(Evidence("eml.multipart_boundary", 0.20, root.body_offset, "repeated boundary with close delimiter"))
    transfer_parts = (root,) + root.children
    if any(part.transfer_valid is True for part in transfer_parts):
        evidence.append(Evidence("eml.transfer_encoding", 0.15, root.body_offset, "valid transfer-encoding body"))
    if len(root.children) >= 2:
        evidence.append(Evidence("eml.multipart_parts", 0.10, root.body_offset, "multiple coherent MIME parts"))
    if data and data.count(b"\x00") / len(data) > 0.01:
        conflicts.append(Evidence("eml.binary_nul_ratio", -0.25, 0, "NUL bytes exceed one percent"))
    if data.startswith(b"From:") and valid_headers == 1 and structure.body_offset == 0:
        conflicts.append(Evidence("eml.isolated_from_literal", -0.25, 0, "isolated From literal lacks header grammar"))
    if any(issue.category == "eml.unclosed_boundary" for issue in structure.issues):
        conflicts.append(Evidence("eml.impossible_boundary_nesting", -0.20, 0, "multipart boundary is not closed"))
    if header_lines and (header_lines - valid_headers) / header_lines > 0.30:
        conflicts.append(Evidence("eml.invalid_header_names", -0.20, 0, "too many invalid header names"))
    score = max(0.0, min(1.0, sum(item.weight for item in evidence) + sum(item.weight for item in conflicts)))
    coverage = min(1.0, (structure.body_offset + sum(part.end_offset - part.offset for part in root.children)) / max(1, len(data)))
    return FormatEvidence(FileType.EML, score, tuple(evidence), tuple(conflicts), coverage)
