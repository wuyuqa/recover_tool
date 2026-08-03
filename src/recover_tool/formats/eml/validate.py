from __future__ import annotations

from pathlib import Path

from recover_tool.core.model import ValidationResult
from recover_tool.formats.eml.analysis import analyze_eml_bytes

_MAX_SOURCE_BYTES = 16 << 20


def validate_eml(path: Path) -> ValidationResult:
    """Parse an EML strictly enough to reject defects and invalid transfer payloads."""
    metrics: dict[str, float | int | str | bool] = {
        "header_count": 0,
        "part_count": 0,
        "decoded_text_bytes": 0,
        "attachment_count": 0,
        "decoded_attachment_bytes": 0,
        "defect_count": 0,
        "roundtrip_part_count": 0,
        "roundtrip_header_count": 0,
        "roundtrip_integrity": False,
        "semantic_payload_bytes": 0,
        "text_payload_bytes": 0,
        "image_payload_bytes": 0,
        "issue_count": 0,
    }
    try:
        source = Path(path).read_bytes()
    except OSError as error:
        return ValidationResult(False, 0.0, 0.0, (f"read_error:{type(error).__name__}",), metrics)
    if len(source) > _MAX_SOURCE_BYTES:
        return ValidationResult(False, 0.0, 0.0, ("source_size_limit",), metrics)
    try:
        analysis = analyze_eml_bytes(source)
    except (ValueError, TypeError, UnicodeError) as error:
        return ValidationResult(False, 0.0, 0.0, (f"validation_error:{type(error).__name__}",), metrics)

    metrics.update(
        header_count=analysis.header_count,
        part_count=analysis.part_count,
        decoded_text_bytes=analysis.decoded_text_bytes,
        attachment_count=analysis.attachment_count,
        decoded_attachment_bytes=analysis.decoded_attachment_bytes,
        roundtrip_part_count=analysis.roundtrip_part_count,
        roundtrip_header_count=analysis.roundtrip_header_count,
        roundtrip_integrity=analysis.roundtrip_integrity,
        defect_count=len(analysis.warnings),
        text_payload_bytes=analysis.decoded_text_bytes,
        image_payload_bytes=analysis.image_payload_bytes,
        semantic_payload_bytes=analysis.decoded_text_bytes + analysis.image_payload_bytes,
        issue_count=len(analysis.warnings),
    )
    structural_score = max(0.0, 1.0 - 0.15 * len(analysis.warnings))
    decoded_total = analysis.decoded_text_bytes + analysis.decoded_attachment_bytes
    content_yield = min(1.0, decoded_total / max(1, len(source)))
    return ValidationResult(not analysis.warnings and analysis.readable, structural_score, content_yield, analysis.warnings, metrics)
