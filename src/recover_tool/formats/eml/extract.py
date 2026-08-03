from __future__ import annotations

from io import BytesIO

from PIL import Image, UnidentifiedImageError

from recover_tool.core.model import RecoveredArtifact, RecoveredArtifacts, RecoveredText
from recover_tool.formats.eml.analysis import strict_transfer_decode
from recover_tool.formats.eml.model import EmlStructure, MimePart

_MAX_TEXT_BYTES = 4 * 1024 * 1024
_MAX_IMAGES = 16


def _leaves(parts: tuple[MimePart, ...]):
    for part in parts:
        if part.children:
            yield from _leaves(part.children)
        else:
            yield part


def _is_jpeg(data: bytes) -> bool:
    if not (data.startswith(b"\xff\xd8") and data.endswith(b"\xff\xd9")):
        return False
    try:
        with Image.open(BytesIO(data)) as image:
            image.verify()
    except (OSError, SyntaxError, UnidentifiedImageError):
        return False
    return True


def _is_text(part: MimePart) -> bool:
    return bool(part.content_type and part.content_type.split(b";", 1)[0].strip().lower().startswith(b"text/"))


def _charset(part: MimePart) -> str:
    if part.content_type is None:
        return "utf-8"
    for item in part.content_type.split(b";")[1:]:
        key, separator, value = item.partition(b"=")
        if separator and key.strip().lower() == b"charset":
            return value.strip().strip(b'\"').decode("ascii", "ignore") or "utf-8"
    return "utf-8"


def _decode_text(data: bytes, charset: str) -> tuple[str, str | None]:
    try:
        return data.decode(charset, errors="replace"), None
    except LookupError:
        return data.decode("utf-8", errors="replace"), "unknown_charset_utf8_fallback"


def extract_eml_artifacts(source: bytes, structure: EmlStructure) -> RecoveredArtifacts:
    """Extract only independently verified leaf payloads from original EML bytes."""
    text_chunks: list[str] = []
    recovered_text_chunks: list[RecoveredText] = []
    text_source_ranges: list[tuple[int, int]] = []
    text_bytes = 0
    images: list[RecoveredArtifact] = []
    warnings: list[str] = []
    for part in _leaves(structure.parts):
        if part.transfer_valid is False:
            warnings.append("skipped_uncertain_transfer")
            continue
        raw = source[part.body_offset : part.body_end_offset]
        decoded, decode_warning = strict_transfer_decode(raw, part.transfer_encoding)
        if decoded is None:
            warnings.append("skipped_uncertain_transfer" if decode_warning else "skipped_uncertain_part")
            continue
        if _is_text(part):
            remaining = _MAX_TEXT_BYTES - text_bytes
            if remaining <= 0:
                warnings.append("text_limit")
                continue
            selected = decoded[:remaining]
            text, charset_warning = _decode_text(selected, _charset(part))
            text_chunks.append(text)
            source_range = (part.body_offset, part.body_end_offset)
            text_source_ranges.append(source_range)
            recovered_text_chunks.append(RecoveredText(text, (source_range,)))
            if charset_warning is not None:
                warnings.append(charset_warning)
            text_bytes += len(selected)
            if len(selected) < len(decoded):
                warnings.append("text_limit")
            continue
        if len(images) < _MAX_IMAGES and _is_jpeg(decoded):
            images.append(
                RecoveredArtifact(
                    "image", decoded, "image/jpeg", ((part.body_offset, part.body_end_offset),), ()
                )
            )
        elif len(images) >= _MAX_IMAGES and _is_jpeg(decoded):
            warnings.append("image_limit")
    return RecoveredArtifacts(
        "".join(text_chunks),
        tuple(images),
        tuple(warnings),
        tuple(text_source_ranges),
        tuple(recovered_text_chunks),
    )
