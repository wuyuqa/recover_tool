from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
import quopri
import re

from recover_tool.formats.eml.parse import header_interpretations, parse_eml

_BASE64 = re.compile(rb"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")


@dataclass(frozen=True, slots=True)
class EmlAnalysis:
    body_offset: int
    decoded_text_bytes: int
    decoded_attachment_bytes: int
    roundtrip_integrity: bool
    part_count: int
    header_count: int
    nul_ratio: float
    warnings: tuple[str, ...] = ()
    attachment_count: int = 0
    image_payload_bytes: int = 0
    roundtrip_part_count: int = 0
    roundtrip_header_count: int = 0
    readable: bool = False


def _physical_lines(raw: bytes) -> list[bytes]:
    lines = raw.splitlines(keepends=True) or [raw]
    return [line[:-2] if line.endswith(b"\r\n") else line[:-1] if line.endswith((b"\r", b"\n")) else line for line in lines]


def _strict_payload(part) -> tuple[bytes | None, str | None]:
    payload = part.get_payload(decode=False)
    if isinstance(payload, list):
        return None, None
    if isinstance(payload, str):
        try:
            raw = payload.encode("ascii", "surrogateescape")
        except UnicodeEncodeError:
            return None, "payload_decode"
    else:
        raw = bytes(payload or b"")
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
        except (ValueError, binascii.Error):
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
    if encoding not in {"", "7bit", "8bit", "binary"}:
        return None, "unknown_transfer_encoding"
    try:
        decoded = part.get_payload(decode=True)
    except (TypeError, ValueError):
        return None, "payload_decode"
    return (raw if decoded is None else decoded), None


def strict_transfer_decode(raw: bytes, transfer_encoding: bytes | None) -> tuple[bytes | None, str | None]:
    """Decode parser-retained part bytes only after strict transfer checks."""
    encoding = (transfer_encoding or b"").strip().lower()
    if encoding == b"base64":
        physical_lines = _physical_lines(raw)
        if any(len(line) > 76 for line in physical_lines):
            return None, "strict_base64_line_length"
        compact = b"".join(raw.splitlines())
        if not compact or len(compact) % 4 or _BASE64.fullmatch(compact) is None:
            return None, "strict_base64_decode"
        try:
            return base64.b64decode(compact, validate=True), None
        except (ValueError, binascii.Error):
            return None, "strict_base64_decode"
    if encoding in {b"quoted-printable", b"quopri"}:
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
    if encoding in {b"", b"7bit", b"8bit", b"binary"}:
        return raw, None
    return None, "unknown_transfer_encoding"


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


def analyze_eml_bytes(data: bytes) -> EmlAnalysis:
    structure = parse_eml(data)
    metrics = {
        "decoded_text_bytes": 0,
        "decoded_attachment_bytes": 0,
        "attachment_count": 0,
        "image_payload_bytes": 0,
    }
    message = BytesParser(policy=policy.default).parsebytes(data)
    parts = tuple(message.walk())
    warnings = _defect_messages(parts, "defect")
    interpretations = header_interpretations(data)
    if len(interpretations) == 2:
        structural_fields = {b"received", b"content-type", b"content-transfer-encoding", b"mime-version"}
        original = sum(field.name.lower() in structural_fields for field in interpretations[0].headers)
        alternate = sum(field.name.lower() in structural_fields for field in interpretations[1].headers)
        if alternate > original:
            warnings.append("header_run_after_separator")
    readable = False
    for part in parts:
        if part.is_multipart():
            continue
        decoded, warning = _strict_payload(part)
        if warning:
            warnings.append(warning)
            continue
        if decoded is None:
            continue
        if _is_attachment(part):
            metrics["attachment_count"] += 1
            metrics["decoded_attachment_bytes"] += len(decoded)
            if part.get_content_maintype() == "image":
                metrics["image_payload_bytes"] += len(decoded)
        elif part.get_content_maintype() == "text":
            metrics["decoded_text_bytes"] += len(decoded)
        readable = readable or bool(decoded)
    roundtrip = BytesParser(policy=policy.default).parsebytes(message.as_bytes(policy=policy.SMTP))
    roundtrip_parts = tuple(roundtrip.walk())
    roundtrip_defects = _defect_messages(roundtrip_parts, "roundtrip_defect")
    warnings.extend(roundtrip_defects)
    roundtrip_integrity = (
        not roundtrip_defects
        and len(roundtrip_parts) == len(parts)
        and sum(len(part.items()) for part in roundtrip_parts) == sum(len(part.items()) for part in parts)
    )
    if not roundtrip_integrity:
        warnings.append("roundtrip_integrity")
    return EmlAnalysis(
        structure.body_offset,
        metrics["decoded_text_bytes"],
        metrics["decoded_attachment_bytes"],
        roundtrip_integrity,
        len(parts),
        sum(len(part.items()) for part in parts),
        data.count(b"\x00") / len(data) if data else 0.0,
        tuple(warnings),
        metrics["attachment_count"],
        metrics["image_payload_bytes"],
        len(roundtrip_parts),
        sum(len(part.items()) for part in roundtrip_parts),
        readable and not structure.issues,
    )
