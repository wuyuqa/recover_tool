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


def _strict_payload(part) -> tuple[bytes | None, str | None]:
    payload = part.get_payload(decode=False)
    if isinstance(payload, list):
        return None, None
    raw = payload.encode("ascii", "surrogateescape") if isinstance(payload, str) else bytes(payload or b"")
    encoding = (part.get("Content-Transfer-Encoding") or "").strip().lower()
    if encoding == "base64":
        compact = b"".join(raw.splitlines())
        if not compact or len(compact) % 4 or _BASE64.fullmatch(compact) is None:
            return None, "strict_base64_decode"
        try:
            return base64.b64decode(compact, validate=True), None
        except ValueError:
            return None, "strict_base64_decode"
    if encoding in {"quoted-printable", "quopri"}:
        for line in raw.splitlines():
            index = 0
            while index < len(line):
                if line[index] != 61:
                    index += 1
                    continue
                if index == len(line) - 1:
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
        warnings = [f"defect:{type(defect).__name__}" for part in parts for defect in part.defects]
        metrics["defect_count"] = len(warnings)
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
        metrics["roundtrip_part_count"] = len(tuple(roundtrip.walk()))
        roundtrip_defects = [f"roundtrip_defect:{type(defect).__name__}" for part in roundtrip.walk() for defect in part.defects]
        warnings.extend(roundtrip_defects)
        metrics["defect_count"] = int(metrics["defect_count"]) + len(roundtrip_defects)
    except (ValueError, TypeError, UnicodeError) as error:
        return ValidationResult(False, 0.0, 0.0, (f"validation_error:{type(error).__name__}",), metrics)

    warnings_tuple = tuple(warnings)
    fatal = bool(warnings_tuple)
    structural_score = max(0.0, 1.0 - 0.15 * len(warnings_tuple))
    decoded_total = int(metrics["decoded_text_bytes"]) + int(metrics["decoded_attachment_bytes"])
    content_yield = min(1.0, decoded_total / max(1, len(source)))
    return ValidationResult(not fatal and readable, structural_score, content_yield, warnings_tuple, metrics)
