from __future__ import annotations

import base64
from email import policy
from email.parser import BytesParser
from pathlib import Path
import quopri
import re

from recover_tool.core.model import ValidationResult

_MAX_SOURCE_BYTES = 16 << 20
_BASE64 = re.compile(rb"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")


def _physical_lines(raw: bytes) -> list[bytes]:
    lines = raw.splitlines(keepends=True) or [raw]
    return [line[:-2] if line.endswith(b"\r\n") else line[:-1] if line.endswith((b"\r", b"\n")) else line for line in lines]


def _strict_payload(part) -> tuple[bytes | None, str | None]:
    payload = part.get_payload(decode=False)
    if isinstance(payload, list):
        return None, None
    raw = payload.encode("ascii", "surrogateescape") if isinstance(payload, str) else bytes(payload or b"")
    encoding = (part.get("Content-Transfer-Encoding") or "").strip().lower()
    if encoding == "base64":
        physical_lines = _physical_lines(raw)
        if any(len(line) > 76 for line in physical_lines):
            return None, "strict_base64_line_length"
        compact = b"".join(raw.splitlines())
        if not compact or len(compact) % 4 or _BASE64.fullmatch(compact) is None:
            return None, "strict_base64_decode"
        try:
            return base64.b64decode(compact, validate=True), None
        except ValueError:
            return None, "strict_base64_decode"
    if encoding in {"quoted-printable", "quopri"}:
        physical_lines = _physical_lines(raw)
        for line_index, line in enumerate(physical_lines):
            if len(line) > 76:
                return None, "strict_quoted_printable_line_length"
            if line.endswith((b" ", b"\t")):
                return None, "strict_quoted_printable_trailing_whitespace"
            index = 0
            while index < len(line):
                byte = line[index]
                if byte != 61:
                    if byte < 32 and byte != 9 or byte == 127 or byte > 126:
                        return None, "strict_quoted_printable_literal_byte"
                    index += 1
                    continue
                if index == len(line) - 1:
                    if line_index == len(physical_lines) - 1:
                        return None, "strict_quoted_printable_decode"
                    break
                if index + 2 >= len(line) or not re.fullmatch(rb"[0-9A-Fa-f]{2}", line[index + 1 : index + 3]):
                    return None, "strict_quoted_printable_decode"
                index += 3
        return quopri.decodestring(raw), None
    try:
        decoded = part.get_payload(decode=True)
    except (TypeError, ValueError):
        return None, "payload_decode"
    return (raw if decoded is None else decoded), None


def _is_attachment(part) -> bool:
    disposition = (part.get_content_disposition() or "").lower()
    return disposition == "attachment" or bool(part.get_filename()) or part.get_content_maintype() != "text"


def _defect_messages(parts, prefix: str) -> list[str]:
    messages: list[str] = []
    for part in parts:
        messages.extend(f"{prefix}:{type(defect).__name__}" for defect in part.defects)
        for header in part.values():
            messages.extend(f"{prefix}:header:{type(defect).__name__}" for defect in getattr(header, "defects", ()))
    return messages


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
    }
    try:
        source = Path(path).read_bytes()
    except OSError as error:
        return ValidationResult(False, 0.0, 0.0, (f"read_error:{type(error).__name__}",), metrics)
    if len(source) > _MAX_SOURCE_BYTES:
        return ValidationResult(False, 0.0, 0.0, ("source_size_limit",), metrics)
    try:
        message = BytesParser(policy=policy.default).parsebytes(source)
        parts = tuple(message.walk())
        metrics["part_count"] = len(parts)
        metrics["header_count"] = sum(len(part.items()) for part in parts)
        warnings = _defect_messages(parts, "defect")
        readable = False
        for part in parts:
            if part.is_multipart():
                continue
            decoded, warning = _strict_payload(part)
            if warning is not None:
                warnings.append(warning)
                continue
            if decoded is None:
                continue
            if _is_attachment(part):
                metrics["attachment_count"] = int(metrics["attachment_count"]) + 1
                metrics["decoded_attachment_bytes"] = int(metrics["decoded_attachment_bytes"]) + len(decoded)
                readable = readable or bool(decoded)
            elif part.get_content_maintype() == "text":
                metrics["decoded_text_bytes"] = int(metrics["decoded_text_bytes"]) + len(decoded)
                readable = readable or bool(decoded)
        roundtrip = BytesParser(policy=policy.default).parsebytes(message.as_bytes(policy=policy.SMTP))
        roundtrip_parts = tuple(roundtrip.walk())
        metrics["roundtrip_part_count"] = len(roundtrip_parts)
        metrics["roundtrip_header_count"] = sum(len(part.items()) for part in roundtrip_parts)
        roundtrip_defects = _defect_messages(roundtrip_parts, "roundtrip_defect")
        warnings.extend(roundtrip_defects)
        metrics["roundtrip_integrity"] = (
            not roundtrip_defects
            and metrics["roundtrip_part_count"] == metrics["part_count"]
            and metrics["roundtrip_header_count"] == metrics["header_count"]
        )
        if not metrics["roundtrip_integrity"]:
            warnings.append("roundtrip_integrity")
        metrics["defect_count"] = len(warnings)
    except (ValueError, TypeError, UnicodeError) as error:
        return ValidationResult(False, 0.0, 0.0, (f"validation_error:{type(error).__name__}",), metrics)

    warnings_tuple = tuple(warnings)
    fatal = bool(warnings_tuple)
    structural_score = max(0.0, 1.0 - 0.15 * len(warnings_tuple))
    decoded_total = int(metrics["decoded_text_bytes"]) + int(metrics["decoded_attachment_bytes"])
    content_yield = min(1.0, decoded_total / max(1, len(source)))
    return ValidationResult(not fatal and readable, structural_score, content_yield, warnings_tuple, metrics)
