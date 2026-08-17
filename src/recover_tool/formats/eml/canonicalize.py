from __future__ import annotations

import base64
from email import policy
from email.message import EmailMessage, Message
from email.parser import BytesParser

from recover_tool.core.model import RecoveredArtifacts


_COPIED_HEADERS = ("Date", "From", "To", "Cc", "Subject", "Message-ID")


def _safe_header_value(message: Message, name: str) -> str | None:
    value = message.get(name)
    if value is None:
        return None
    decoded = str(value)
    if not decoded or "\ufffd" in decoded or "\x00" in decoded or "\r" in decoded or "\n" in decoded:
        return None
    return decoded


def _strict_base64_parts(message: Message) -> bool:
    for part in message.walk():
        if (part.get("Content-Transfer-Encoding") or "").casefold() != "base64":
            continue
        payload = part.get_payload()
        if not isinstance(payload, str):
            return False
        compact = "".join(payload.split()).encode("ascii", "strict")
        try:
            base64.b64decode(compact, validate=True)
        except (ValueError, UnicodeError):
            return False
    return True


def canonical_message(source: bytes, artifacts: RecoveredArtifacts) -> bytes | None:
    """Repackage only source-supported decoded content as standards-safe MIME."""
    if (
        (not artifacts.text and not artifacts.images)
        or "\ufffd" in artifacts.text
        or "\x00" in artifacts.text
        or any(image.media_type != "image/jpeg" or not image.source_ranges for image in artifacts.images)
    ):
        return None
    parsed_source = BytesParser(policy=policy.default).parsebytes(source)
    message = EmailMessage(policy=policy.SMTP)
    for name in _COPIED_HEADERS:
        value = _safe_header_value(parsed_source, name)
        if value is not None:
            message[name] = value
    if artifacts.text:
        message.set_content(artifacts.text, subtype="plain", charset="utf-8", cte="base64")
    else:
        message.set_content("Recovered source-supported attachments are included.", charset="utf-8", cte="base64")
    for ordinal, image in enumerate(artifacts.images, start=1):
        message.add_attachment(
            image.data,
            maintype="image",
            subtype="jpeg",
            filename=f"recovered-{ordinal}.jpg",
            cte="base64",
        )
    candidate = message.as_bytes(policy=policy.SMTP)
    return candidate if validate_canonical_message(candidate, artifacts) else None


def validate_canonical_message(candidate: bytes, artifacts: RecoveredArtifacts) -> bool:
    """Verify decoded body and attachments against the recovered artifact set."""
    if b"\n" in candidate.replace(b"\r\n", b""):
        return False
    message = BytesParser(policy=policy.default).parsebytes(candidate)
    if message.defects or not _strict_base64_parts(message):
        return False
    text_parts: list[str] = []
    for part in message.walk():
        if part.defects:
            return False
        if part.get_content_type() != "text/plain" or part.get_content_disposition() == "attachment":
            continue
        payload = part.get_payload(decode=True)
        if payload is None or part.get_content_charset() != "utf-8":
            return False
        try:
            text_parts.append(payload.decode("utf-8", "strict"))
        except UnicodeDecodeError:
            return False
    expected_text = artifacts.text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
    actual_text = "".join(text_parts).replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
    if expected_text and actual_text != expected_text:
        return False
    attachments = tuple(
        (part.get_content_type(), part.get_payload(decode=True))
        for part in message.iter_attachments()
    )
    expected_attachments = tuple((image.media_type, image.data) for image in artifacts.images)
    return attachments == expected_attachments
