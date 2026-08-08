from __future__ import annotations

import base64
from io import BytesIO
import quopri
import re

from PIL import Image, ImageFile, UnidentifiedImageError

from recover_tool.core.model import RecoveredArtifact, RecoveredArtifacts, RecoveredText
from recover_tool.formats.eml.analysis import strict_transfer_decode
from recover_tool.formats.eml.model import EmlStructure, MimePart
from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.repair import generate_hard_jpeg_plans
from recover_tool.formats.jpeg.validate import validate_jpeg_bytes

_MAX_TEXT_BYTES = 4 * 1024 * 1024
_MAX_IMAGES = 16
_MAX_BASE64_DAMAGED_LINE = 4096
_MIN_VERIFIED_BASE64_PREFIX_BYTES = 512
_BASE64 = re.compile(rb"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")
_QUOTED_PRINTABLE_ESCAPE = re.compile(rb"=(?:[0-9A-Fa-f]{2}|\r\n|\n)")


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


def _strict_unlabelled_base64_text(raw: bytes) -> bytes | None:
    """Return a textual payload only for a complete, line-bounded Base64 body."""
    lines = [line for line in raw.splitlines() if line]
    if len(lines) < 2 or any(len(line) > 76 for line in lines):
        return None
    compact = b"".join(lines)
    if len(compact) < 16 or len(compact) % 4 or _BASE64.fullmatch(compact) is None:
        return None
    try:
        decoded = base64.b64decode(compact, validate=True)
        decoded.decode("utf-8", "strict")
    except (UnicodeDecodeError, ValueError):
        return None
    return decoded if b"\x00" not in decoded else None


def _verified_base64_prefix(raw: bytes) -> tuple[bytes, tuple[int, int]] | None:
    """Recover a complete Base64 prefix before one proven interior short record."""
    lines: list[tuple[int, int]] = []
    cursor = 0
    while cursor < len(raw):
        start = cursor
        while cursor < len(raw) and raw[cursor] not in (10, 13):
            cursor += 1
        end = cursor
        if cursor < len(raw):
            cursor += 2 if raw[cursor] == 13 and cursor + 1 < len(raw) and raw[cursor + 1] == 10 else 1
        lines.append((start, end))
    for index, (start, end) in enumerate(lines):
        if re.fullmatch(rb"[A-Za-z0-9+/]{76}", raw[start:end]) is None:
            continue
        prefix = [(start, end)]
        cursor = index + 1
        while cursor < len(lines) and re.fullmatch(rb"[A-Za-z0-9+/]{76}", raw[lines[cursor][0] : lines[cursor][1]]):
            prefix.append(lines[cursor])
            cursor += 1
        if len(prefix) < 3 or cursor + 1 >= len(lines):
            continue
        gap_start, gap_end = lines[cursor]
        next_start, next_end = lines[cursor + 1]
        gap = raw[gap_start:gap_end]
        if not (
            0 < len(gap) <= _MAX_BASE64_DAMAGED_LINE
            and len(gap) != 76
            and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", gap)
        ):
            continue
        if re.fullmatch(rb"[A-Za-z0-9+/]{76}", raw[next_start:next_end]) is None:
            continue
        compact = b"".join(raw[line_start:line_end] for line_start, line_end in prefix)
        decoded = base64.b64decode(compact, validate=True)
        for trim in range(4):
            try:
                decoded[:-trim].decode("utf-8", "strict") if trim else decoded.decode("utf-8", "strict")
            except UnicodeDecodeError:
                continue
            usable = decoded[:-trim] if trim else decoded
            return usable, (prefix[0][0], prefix[-1][1])
    return None


def _strict_unlabelled_quoted_printable_text(raw: bytes) -> bytes | None:
    """Return text only when repeated, fully valid QP syntax proves the encoding."""
    soft_breaks = raw.count(b"=\r\n") + raw.count(b"=\n")
    if soft_breaks < 3:
        return None
    for match in re.finditer(rb"=", raw):
        if _QUOTED_PRINTABLE_ESCAPE.match(raw, match.start()) is None:
            return None
    decoded = quopri.decodestring(raw)
    try:
        decoded.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return None
    return decoded if b"\x00" not in decoded else None


def _verified_utf8_base64_prefix(raw: bytes) -> tuple[bytes, tuple[int, int]] | None:
    """Recover a substantial UTF-8 prefix when aligned Base64 damage breaks the suffix."""
    lines: list[tuple[int, int]] = []
    cursor = 0
    while cursor < len(raw):
        start = cursor
        while cursor < len(raw) and raw[cursor] not in (10, 13):
            cursor += 1
        end = cursor
        if cursor < len(raw):
            cursor += 2 if raw[cursor] == 13 and cursor + 1 < len(raw) and raw[cursor + 1] == 10 else 1
        lines.append((start, end))
    if len(lines) < 3:
        return None
    chunks = [raw[start:end] for start, end in lines]
    if any(len(chunk) > 76 for chunk in chunks):
        return None
    compact = b"".join(chunks)
    if len(compact) < 16 or len(compact) % 4 or _BASE64.fullmatch(compact) is None:
        return None
    try:
        decoded = base64.b64decode(compact, validate=True)
        decoded.decode("utf-8", "strict")
    except UnicodeDecodeError as error:
        end = error.start
    except ValueError:
        return None
    else:
        return None
    usable: bytes | None = None
    for trim in range(4):
        candidate = decoded[: end - trim] if end > trim else b""
        try:
            candidate.decode("utf-8", "strict")
        except UnicodeDecodeError:
            continue
        usable = candidate
        break
    if usable is None or len(usable) < _MIN_VERIFIED_BASE64_PREFIX_BYTES or b"\n" not in usable:
        return None
    text = usable.decode("utf-8", "strict")
    if not any(character.isalpha() for character in text):
        return None
    b64_end = ((len(usable) + 2) // 3) * 4
    remaining = b64_end
    source_end = lines[0][0]
    for start, end in lines:
        width = end - start
        if remaining <= width:
            source_end = start + remaining
            break
        remaining -= width
    else:
        return None
    return usable, (lines[0][0], source_end)


def _verified_base64_suffix(raw: bytes) -> tuple[bytes, tuple[int, int]] | None:
    """Recover a standalone UTF-8 suffix after one malformed Base64 record."""
    lines: list[tuple[int, int]] = []
    cursor = 0
    while cursor < len(raw):
        start = cursor
        while cursor < len(raw) and raw[cursor] not in (10, 13):
            cursor += 1
        end = cursor
        if cursor < len(raw):
            cursor += 2 if raw[cursor] == 13 and cursor + 1 < len(raw) and raw[cursor + 1] == 10 else 1
        lines.append((start, end))
    for index, (start, end) in enumerate(lines):
        line = raw[start:end]
        if not (line and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", line) and len(line) != 76):
            continue
        suffix: list[tuple[int, int]] = []
        for suffix_start, suffix_end in lines[index + 1 :]:
            suffix_line = raw[suffix_start:suffix_end]
            if not suffix_line or re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", suffix_line) is None:
                break
            suffix.append((suffix_start, suffix_end))
        if len(suffix) < 2:
            continue
        compact = b"".join(raw[item_start:item_end] for item_start, item_end in suffix)
        if len(compact) % 4 or _BASE64.fullmatch(compact) is None:
            continue
        try:
            decoded = base64.b64decode(compact, validate=True)
        except ValueError:
            continue
        for discarded in range(4):
            candidate = decoded[discarded:]
            try:
                text = candidate.decode("utf-8", "strict")
            except UnicodeDecodeError:
                continue
            if len(candidate) >= 32 and b"\n" in candidate and any(char.isalpha() for char in text):
                return candidate, (suffix[0][0], suffix[-1][1])
    return None


def _verified_utf8_suffix_after_error(raw: bytes) -> tuple[bytes, tuple[int, int]] | None:
    """Recover a UTF-8 suffix by bounded Base64 phase search after a decode error."""
    positioned = []
    cursor = 0
    while cursor < len(raw):
        start = cursor
        while cursor < len(raw) and raw[cursor] not in (10, 13):
            cursor += 1
        end = cursor
        if cursor < len(raw):
            cursor += 2 if raw[cursor] == 13 and cursor + 1 < len(raw) and raw[cursor + 1] == 10 else 1
        if start < end and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", raw[start:end]):
            positioned.append((start, end))
    if len(positioned) < 3:
        return None
    compact = b"".join(raw[start:end] for start, end in positioned)
    if len(compact) % 4 or _BASE64.fullmatch(compact) is None:
        return None
    try:
        decoded = base64.b64decode(compact, validate=True)
        decoded.decode("utf-8", "strict")
    except UnicodeDecodeError as error:
        approximate = (error.start // 3) * 4
    except ValueError:
        return None
    else:
        return None
    for start in range(max(0, approximate - 120), min(len(compact) - 4, approximate + 120), 4):
        try:
            suffix = base64.b64decode(compact[start:], validate=True)
        except ValueError:
            continue
        for discarded in range(4):
            candidate = suffix[discarded:]
            try:
                text = candidate.decode("utf-8", "strict")
            except UnicodeDecodeError:
                continue
            if len(candidate) < 100 or b"\n" not in candidate or not any(char.isalpha() for char in text):
                continue
            remaining = start
            for source_start, source_end in positioned:
                width = source_end - source_start
                if remaining <= width:
                    return candidate, (source_start + remaining, positioned[-1][1])
                remaining -= width
    return None


def _unframed_multipart_base64_runs(raw: bytes):
    """Yield complete Base64 runs from a multipart body whose boundary was lost."""
    lines: list[tuple[int, int]] = []
    cursor = 0
    while cursor < len(raw):
        start = cursor
        while cursor < len(raw) and raw[cursor] not in (10, 13):
            cursor += 1
        end = cursor
        if cursor < len(raw):
            cursor += 2 if raw[cursor] == 13 and cursor + 1 < len(raw) and raw[cursor + 1] == 10 else 1
        lines.append((start, end))
    run: list[tuple[int, int]] = []
    for start, end in [*lines, (-1, -1)]:
        line = raw[start:end] if start >= 0 else b""
        if line and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", line):
            run.append((start, end))
            continue
        if len(run) >= 2:
            compact = b"".join(raw[item_start:item_end] for item_start, item_end in run)
            try:
                yield base64.b64decode(compact, validate=True), (run[0][0], run[-1][1])
            except ValueError:
                pass
        run = []


def _split_embedded_images(decoded: bytes) -> tuple[bytes, ...]:
    """Find independently verifiable JPEGs embedded in a decoded unframed run."""
    found: list[bytes] = []
    cursor = 0
    while True:
        start = decoded.find(b"\xff\xd8", cursor)
        if start < 0:
            break
        end = decoded.find(b"\xff\xd9", start + 2)
        if end < 0:
            payload = decoded[start:]
            try:
                structure = parse_jpeg(payload)
                repaired = []
                for plan in generate_hard_jpeg_plans(payload, structure, max_candidates=16):
                    candidate = apply_patch_plan(payload, plan)
                    validation = validate_jpeg_bytes(candidate, recovery_plan=plan)
                    if validation.loadable:
                        prefix_bonus = 0
                        for assumption in plan.assumptions:
                            if assumption.startswith("entropy_fraction="):
                                try:
                                    fraction = float(assumption.split("=", 1)[1])
                                    prefix_bonus = 100000 + int(100000 * (1.0 - abs(fraction - 0.97)))
                                except ValueError:
                                    pass
                        repaired.append((
                            float(validation.metrics.get("coefficient_coverage", 0.0)),
                            prefix_bonus + int(validation.metrics.get("non_uniform_pixels", 0)),
                            candidate,
                        ))
                if repaired:
                    found.append(max(repaired, key=lambda item: (item[1], item[0]))[2])
                    break
            except (ValueError, OSError):
                pass
            previous = ImageFile.LOAD_TRUNCATED_IMAGES
            ImageFile.LOAD_TRUNCATED_IMAGES = True
            best: tuple[int, bytes] | None = None
            cut_points = [len(payload)] + [i + 2 for i in range(len(payload) - 1) if payload[i] == 0xFF and 0xD0 <= payload[i + 1] <= 0xD7]
            for cut in sorted(set(cut_points)):
                candidate = payload[:cut] + b"\xff\xd9"
                try:
                    with Image.open(BytesIO(candidate)) as image:
                        image.load()
                        pixels = image.convert("L").getdata()
                        diversity = len(set(pixels))
                        normalized = BytesIO()
                        image.convert("RGB").save(normalized, format="JPEG", quality=95, optimize=False)
                    if best is None or diversity > best[0] or (diversity == best[0] and cut > len(best[1])):
                        best = (diversity, normalized.getvalue())
                except (OSError, SyntaxError, UnidentifiedImageError):
                    continue
            ImageFile.LOAD_TRUNCATED_IMAGES = previous
            if best is not None:
                found.append(best[1])
            break
        candidate = decoded[start : end + 2]
        if _is_jpeg(candidate):
            found.append(candidate)
        cursor = end + 2
    return tuple(found)


def extract_eml_artifacts(source: bytes, structure: EmlStructure) -> RecoveredArtifacts:
    """Extract only independently verified leaf payloads from original EML bytes."""
    text_chunks: list[str] = []
    recovered_text_chunks: list[RecoveredText] = []
    text_source_ranges: list[tuple[int, int]] = []
    text_bytes = 0
    images: list[RecoveredArtifact] = []
    warnings: list[str] = []
    root = structure.parts[0] if structure.parts else None
    root_has_mime_version = bool(root and any(field.name.lower() == b"mime-version" for field in root.headers))
    for part in _leaves(structure.parts):
        if part.transfer_valid is False:
            warnings.append("skipped_uncertain_transfer")
            continue
        raw = source[part.body_offset : part.body_end_offset]
        if root_has_mime_version and part is root and part.transfer_encoding is None:
            decoded = _strict_unlabelled_base64_text(raw)
            partial = None if decoded is not None else _verified_base64_prefix(raw)
            if partial is None and decoded is None:
                partial = _verified_utf8_base64_prefix(raw)
            if decoded is not None:
                remaining = _MAX_TEXT_BYTES - text_bytes
                selected = decoded[:remaining]
                text, _ = _decode_text(selected, "utf-8")
                text_chunks.append(text)
                source_range = (part.body_offset, part.body_end_offset)
                text_source_ranges.append(source_range)
                recovered_text_chunks.append(RecoveredText(text, (source_range,)))
                text_bytes += len(selected)
                if len(selected) < len(decoded):
                    warnings.append("text_limit")
                continue
            if partial is not None:
                decoded, (relative_start, relative_end) = partial
                remaining = _MAX_TEXT_BYTES - text_bytes
                selected = decoded[:remaining]
                text, _ = _decode_text(selected, "utf-8")
                text_chunks.append(text)
                source_range = (part.body_offset + relative_start, part.body_offset + relative_end)
                text_source_ranges.append(source_range)
                recovered_text_chunks.append(RecoveredText(text, (source_range,), ("partial_base64_prefix",)))
                text_bytes += len(selected)
                warnings.append("partial_base64_prefix")
                if len(selected) < len(decoded):
                    warnings.append("text_limit")
                suffix = _verified_base64_suffix(raw)
                if suffix is not None and text_bytes < _MAX_TEXT_BYTES:
                    suffix_decoded, (relative_start, relative_end) = suffix
                    suffix_selected = suffix_decoded[: _MAX_TEXT_BYTES - text_bytes]
                    suffix_text, _ = _decode_text(suffix_selected, "utf-8")
                    suffix_range = (part.body_offset + relative_start, part.body_offset + relative_end)
                    text_chunks.append(suffix_text)
                    text_source_ranges.append(suffix_range)
                    recovered_text_chunks.append(
                        RecoveredText(suffix_text, (suffix_range,), ("partial_base64_suffix",))
                    )
                    text_bytes += len(suffix_selected)
                    warnings.append("partial_base64_suffix")
                suffix = None if suffix is not None else _verified_utf8_suffix_after_error(raw)
                if suffix is not None and text_bytes < _MAX_TEXT_BYTES:
                    suffix_decoded, (relative_start, relative_end) = suffix
                    suffix_selected = suffix_decoded[: _MAX_TEXT_BYTES - text_bytes]
                    suffix_text, _ = _decode_text(suffix_selected, "utf-8")
                    suffix_range = (part.body_offset + relative_start, part.body_offset + relative_end)
                    text_chunks.append(suffix_text)
                    text_source_ranges.append(suffix_range)
                    recovered_text_chunks.append(
                        RecoveredText(suffix_text, (suffix_range,), ("partial_base64_suffix",))
                    )
                    text_bytes += len(suffix_selected)
                    warnings.append("partial_base64_suffix")
                continue
            decoded = _strict_unlabelled_quoted_printable_text(raw)
            if decoded is not None:
                remaining = _MAX_TEXT_BYTES - text_bytes
                selected = decoded[:remaining]
                text, _ = _decode_text(selected, "utf-8")
                text_chunks.append(text)
                source_range = (part.body_offset, part.body_end_offset)
                text_source_ranges.append(source_range)
                recovered_text_chunks.append(
                    RecoveredText(text, (source_range,), ("inferred_quoted_printable",))
                )
                text_bytes += len(selected)
                warnings.append("inferred_quoted_printable")
                if len(selected) < len(decoded):
                    warnings.append("text_limit")
                continue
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
    if (
        root_has_mime_version
        and root is not None
        and root.content_type is not None
        and root.content_type.lower().startswith(b"multipart/")
        and not root.children
    ):
        raw = source[root.body_offset : root.body_end_offset]
        for decoded, (relative_start, relative_end) in _unframed_multipart_base64_runs(raw):
            source_range = (root.body_offset + relative_start, root.body_offset + relative_end)
            embedded = _split_embedded_images(decoded)
            if embedded and len(images) < _MAX_IMAGES:
                for image in embedded:
                    if len(images) >= _MAX_IMAGES:
                        break
                    images.append(RecoveredArtifact("image", image, "image/jpeg", (source_range,), ("embedded_unframed_run",)))
                warnings.append("recovered_multipart_base64_run")
                continue
            try:
                text = decoded.decode("utf-8", "strict")
            except UnicodeDecodeError:
                continue
            if not text or "\n" not in text:
                continue
            text_chunks.append(text)
            text_source_ranges.append(source_range)
            recovered_text_chunks.append(RecoveredText(text, (source_range,)))
            text_bytes += len(decoded)
            warnings.append("recovered_multipart_base64_run")
    return RecoveredArtifacts(
        "".join(text_chunks),
        tuple(images),
        tuple(warnings),
        tuple(text_source_ranges),
        tuple(recovered_text_chunks),
    )
