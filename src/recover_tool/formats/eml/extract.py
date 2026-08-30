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
_MIN_VERIFIED_QP_SEGMENT_BYTES = 32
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


def _is_implicit_plain_text_root(
    part: MimePart,
    root: MimePart | None,
    root_has_mime_version: bool,
    decoded: bytes,
) -> bool:
    """Accept only a legacy non-MIME message body that is provably UTF-8 text."""
    if part is not root or root_has_mime_version or part.content_type is not None or part.transfer_encoding is not None:
        return False
    if b"\x00" in decoded:
        return False
    try:
        decoded.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return False
    return True


def _charset(part: MimePart) -> str:
    if part.content_type is None:
        return "utf-8"
    for item in part.content_type.split(b";")[1:]:
        key, separator, value = item.partition(b"=")
        if separator and key.strip().lower() == b"charset":
            return value.strip().strip(b'\"').decode("ascii", "ignore") or "utf-8"
    return "utf-8"


def _decode_with_invalid_bytes_skipped(data: bytes, charset: str) -> tuple[str, bool]:
    chunks: list[str] = []
    cursor = 0
    skipped = False
    while cursor < len(data):
        try:
            chunks.append(data[cursor:].decode(charset, errors="strict"))
            break
        except UnicodeDecodeError as error:
            if error.start:
                chunks.append(data[cursor : cursor + error.start].decode(charset, errors="strict"))
            advance = error.end if error.end > error.start else error.start + 1
            cursor += advance
            skipped = True
    return "".join(chunks), skipped


def _decode_text(data: bytes, charset: str) -> tuple[str, str | None]:
    try:
        text, skipped = _decode_with_invalid_bytes_skipped(data, charset)
        return text, "invalid_charset_bytes_skipped" if skipped else None
    except LookupError:
        text, skipped = _decode_with_invalid_bytes_skipped(data, "utf-8")
        warning = "unknown_charset_utf8_fallback"
        if skipped:
            warning += ":invalid_bytes_skipped"
        return text, warning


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


def _strict_utf8_text_fragment(data: bytes) -> bool:
    if len(data) < 12 or b"\x00" in data:
        return False
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return False
    return all(character.isprintable() or character in "\r\n\t" for character in text) and sum(
        character.isalpha() for character in text
    ) >= 4


def _longest_utf8_prefix(data: bytes) -> tuple[bytes, int, int] | None:
    best: tuple[bytes, int, int] | None = None
    for start in range(min(3, len(data))):
        try:
            data[start:].decode("utf-8", "strict")
            failure = len(data) - start
        except UnicodeDecodeError as error:
            failure = error.start
        for end in range(start + failure, start, -1):
            candidate = data[start:end]
            if _strict_utf8_text_fragment(candidate):
                if best is None or len(candidate) > len(best[0]):
                    best = (candidate, start, end)
                break
    return best


def _longest_utf8_suffix(data: bytes) -> tuple[bytes, int, int] | None:
    best: tuple[bytes, int, int] | None = None
    for end_trim in range(min(3, len(data))):
        end = len(data) - end_trim
        for start in range(end):
            candidate = data[start:end]
            if _strict_utf8_text_fragment(candidate):
                if best is None or len(candidate) > len(best[0]):
                    best = (candidate, start, end)
                break
    return best


def _verified_base64_damaged_record_segments(
    raw: bytes,
) -> tuple[tuple[bytes, tuple[int, int]], ...]:
    """Recover UTF-8 fragments anchored to both ends of one short Base64 record."""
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
    recovered: list[tuple[bytes, tuple[int, int]]] = []
    for index, (start, end) in enumerate(lines):
        record = raw[start:end]
        if not (
            16 <= len(record) <= 152
            and len(record) != 76
            and re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", record) is not None
            and index >= 3
            and index + 1 < len(lines)
            and all(
                re.fullmatch(rb"[A-Za-z0-9+/]{76}", raw[left:right]) is not None
                for left, right in lines[index - 3 : index]
            )
            and re.fullmatch(
                rb"[A-Za-z0-9+/]{76}", raw[lines[index + 1][0] : lines[index + 1][1]]
            )
            is not None
        ):
            continue
        aligned_end = len(record) - len(record) % 4
        prefix_decoded = base64.b64decode(record[:aligned_end], validate=True)
        prefix = _longest_utf8_prefix(prefix_decoded)
        suffix_phase = len(record) % 4
        suffix_record = record[suffix_phase:]
        suffix_record = suffix_record[: len(suffix_record) - len(suffix_record) % 4]
        suffix_decoded = base64.b64decode(suffix_record, validate=True)
        suffix = _longest_utf8_suffix(suffix_decoded)
        if prefix is not None:
            prefix_data, decoded_start, decoded_end = prefix
            source_start = start + (decoded_start // 3) * 4
            source_end = min(end, start + ((decoded_end + 2) // 3) * 4)
            recovered.append((prefix_data, (source_start, source_end)))
        if suffix is not None and (prefix is None or suffix[0] != prefix[0]):
            suffix_data, decoded_start, decoded_end = suffix
            source_start = start + suffix_phase + (decoded_start // 3) * 4
            source_end = min(end, start + suffix_phase + ((decoded_end + 2) // 3) * 4)
            recovered.append((suffix_data, (source_start, source_end)))
    return tuple(recovered)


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


def _complete_quoted_printable_utf8(raw: bytes) -> tuple[bytes, int] | None:
    """Decode one self-contained QP region, dropping one incomplete tail token if needed."""
    # A torn UTF-8 character can leave up to three incomplete QP byte tokens
    # at a verified interval boundary.  Trim only that bounded tail.
    for end in range(len(raw), max(-1, len(raw) - 24), -1):
        candidate = raw[:end]
        if any(_QUOTED_PRINTABLE_ESCAPE.match(candidate, match.start()) is None for match in re.finditer(rb"=", candidate)):
            continue
        decoded = quopri.decodestring(candidate)
        if b"\x00" in decoded:
            continue
        try:
            text = decoded.decode("utf-8", "strict")
        except UnicodeDecodeError:
            continue
        if len(decoded) >= _MIN_VERIFIED_QP_SEGMENT_BYTES and any(character.isalpha() for character in text):
            return decoded, end
    return None


def _verified_quoted_printable_segments(raw: bytes) -> tuple[tuple[bytes, tuple[int, int], str], ...]:
    """Recover every independently verifiable QP region around bad escapes."""
    body_offset = 0
    separator = re.search(rb"\r?\n\r?\n", raw)
    if separator is not None and (
        b":" in raw[: separator.start()] or raw[: separator.start()].lower().startswith(b"content-")
    ):
        body_offset = separator.end()
        while raw[body_offset : body_offset + 2] == b"\r\n" or raw[body_offset : body_offset + 1] == b"\n":
            body_offset += 2 if raw[body_offset : body_offset + 2] == b"\r\n" else 1
        raw = raw[body_offset:]
    if raw.count(b"=\r\n") + raw.count(b"=\n") < 3:
        return ()
    invalid_offsets = tuple(
        match.start() for match in re.finditer(rb"=", raw) if _QUOTED_PRINTABLE_ESCAPE.match(raw, match.start()) is None
    )
    if not invalid_offsets:
        decoded = _strict_unlabelled_quoted_printable_text(raw)
        if decoded is not None:
            return ((decoded, (body_offset, body_offset + len(raw)), "inferred_quoted_printable"),)
        return _verified_quoted_printable_utf8_resync_segments(raw, body_offset)
    segments: list[tuple[bytes, tuple[int, int], str]] = []
    boundaries = (-1, *invalid_offsets, len(raw))
    for index, (left, right) in enumerate(zip(boundaries, boundaries[1:])):
        starts = (0,) if index == 0 else _qp_segment_starts(raw, left + 1, right)
        recovered: tuple[bytes, int] | None = None
        start = 0
        for start in starts:
            candidate = raw[start:right]
            if candidate.count(b"=\r\n") + candidate.count(b"=\n") < 3:
                continue
            recovered = _complete_quoted_printable_utf8(candidate)
            if recovered is not None:
                break
        if recovered is None:
            continue
        decoded, end = recovered
        warning = (
            "partial_quoted_printable_prefix"
            if index == 0
            else "partial_quoted_printable_suffix"
            if index == len(boundaries) - 2
            else "partial_quoted_printable_segment"
        )
        segments.append((decoded, (body_offset + start, body_offset + start + end), warning))
    return tuple(segments)


def _qp_segment_starts(raw: bytes, start: int, end: int) -> tuple[int, ...]:
    """Return source-retained QP token and physical-line resynchronization points."""
    starts: list[int] = []
    for offset in range(start, end):
        if raw[offset] == ord("="):
            starts.append(offset)
        elif offset > start and raw[offset - 1] in (10, 13):
            starts.append(offset)
    return tuple(starts)


def _verified_quoted_printable_utf8_resync_segments(
    raw: bytes, body_offset: int
) -> tuple[tuple[bytes, tuple[int, int], str], ...]:
    """Resynchronize around source bytes that are QP-shaped but break UTF-8."""
    decoded = quopri.decodestring(raw)
    try:
        decoded.decode("utf-8", "strict")
    except UnicodeDecodeError as error:
        source_offsets = _quoted_printable_decoded_source_offsets(raw)
        if error.start >= len(source_offsets):
            return ()
        error_source_offset = source_offsets[error.start]
    else:
        return ()
    token_offsets = _qp_resync_offsets(raw, error_source_offset)
    prefix: tuple[bytes, int] | None = None
    for end in reversed(token_offsets):
        candidate = raw[:end]
        if candidate.count(b"=\r\n") + candidate.count(b"=\n") < 3:
            continue
        prefix = _complete_quoted_printable_utf8(candidate)
        if prefix is not None:
            break
    if prefix is None:
        return ()
    prefix_data, prefix_end = prefix
    suffix: tuple[bytes, int, int] | None = None
    for start in token_offsets:
        if start <= prefix_end:
            continue
        candidate = raw[start:]
        if candidate.count(b"=\r\n") + candidate.count(b"=\n") < 3:
            continue
        recovered = _complete_quoted_printable_utf8(candidate)
        if recovered is not None:
            decoded, end = recovered
            suffix = (decoded, start, end)
            break
    if suffix is None:
        return ((prefix_data, (body_offset, body_offset + prefix_end), "partial_quoted_printable_prefix"),)
    suffix_data, suffix_start, suffix_end = suffix
    return (
        (prefix_data, (body_offset, body_offset + prefix_end), "partial_quoted_printable_prefix"),
        (
            suffix_data,
            (body_offset + suffix_start, body_offset + suffix_start + suffix_end),
            "partial_quoted_printable_suffix",
        ),
    )


def _quoted_printable_decoded_source_offsets(raw: bytes) -> tuple[int, ...]:
    """Map every QP-decoded byte to the source byte that supplied it."""
    offsets: list[int] = []
    cursor = 0
    while cursor < len(raw):
        if raw[cursor] == ord("=") and raw[cursor + 1 : cursor + 3] == b"\r\n":
            cursor += 3
            continue
        if raw[cursor] == ord("=") and raw[cursor + 1 : cursor + 2] == b"\n":
            cursor += 2
            continue
        if raw[cursor] == ord("=") and _QUOTED_PRINTABLE_ESCAPE.match(raw, cursor) is not None:
            offsets.append(cursor)
            cursor += 3
            continue
        offsets.append(cursor)
        cursor += 1
    return tuple(offsets)


def _qp_resync_offsets(raw: bytes, error_source_offset: int) -> tuple[int, ...]:
    """Bound resynchronization probes near the first strict UTF-8 failure."""
    lower = max(0, error_source_offset - 192)
    upper = min(len(raw), error_source_offset + 192)
    offsets = {match.start() for match in re.finditer(rb"=", raw[lower:upper])}
    offsets = {lower + offset for offset in offsets}
    for match in re.finditer(rb"\r?\n", raw[lower:upper]):
        offsets.add(lower + match.end())
    return tuple(sorted(offsets))


def _verified_quoted_printable_suffix(raw: bytes) -> tuple[bytes, tuple[int, int]] | None:
    """Find a complete QP body after a damaged, unparseable MIME header line."""
    for separator in re.finditer(rb"\r?\n\r?\n", raw):
        start = separator.end()
        decoded = _strict_unlabelled_quoted_printable_text(raw[start:])
        if decoded is not None:
            return decoded, (start, len(raw))
    return None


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
                for middle_decoded, (relative_start, relative_end) in _verified_base64_damaged_record_segments(raw):
                    if text_bytes >= _MAX_TEXT_BYTES:
                        warnings.append("text_limit")
                        break
                    middle_selected = middle_decoded[: _MAX_TEXT_BYTES - text_bytes]
                    middle_text = middle_selected.decode("utf-8", "strict")
                    middle_range = (part.body_offset + relative_start, part.body_offset + relative_end)
                    text_chunks.append(middle_text)
                    text_source_ranges.append(middle_range)
                    recovered_text_chunks.append(
                        RecoveredText(
                            middle_text,
                            (middle_range,),
                            ("partial_base64_damaged_record",),
                        )
                    )
                    text_bytes += len(middle_selected)
                    warnings.append("partial_base64_damaged_record")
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
            quoted_printable_segments = _verified_quoted_printable_segments(raw)
            if quoted_printable_segments:
                for decoded, (relative_start, relative_end), warning in quoted_printable_segments:
                    if text_bytes >= _MAX_TEXT_BYTES:
                        warnings.append("text_limit")
                        break
                    selected = decoded[: _MAX_TEXT_BYTES - text_bytes]
                    text, _ = _decode_text(selected, "utf-8")
                    source_range = (part.body_offset + relative_start, part.body_offset + relative_end)
                    text_chunks.append(text)
                    text_source_ranges.append(source_range)
                    recovered_text_chunks.append(RecoveredText(text, (source_range,), (warning,)))
                    text_bytes += len(selected)
                    warnings.append(warning)
                    if len(selected) < len(decoded):
                        warnings.append("text_limit")
                continue
            quoted_printable = _verified_quoted_printable_suffix(raw)
            if quoted_printable is not None:
                decoded, (relative_start, relative_end) = quoted_printable
                remaining = _MAX_TEXT_BYTES - text_bytes
                selected = decoded[:remaining]
                text, _ = _decode_text(selected, "utf-8")
                source_range = (part.body_offset + relative_start, part.body_offset + relative_end)
                text_chunks.append(text)
                text_source_ranges.append(source_range)
                recovered_text_chunks.append(
                    RecoveredText(text, (source_range,), ("inferred_quoted_printable",))
                )
                text_bytes += len(selected)
                warnings.append("inferred_quoted_printable")
                if len(selected) < len(decoded):
                    warnings.append("text_limit")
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
        if _is_text(part) or _is_implicit_plain_text_root(part, root, root_has_mime_version, decoded):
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
    # A lost outer Content-Type must not hide an independently verifiable
    # attachment.  Restrict this recovery to MIME roots without parsed child
    # parts; each candidate still has to be a strict Base64 run containing a
    # complete, loadable JPEG.
    recover_unframed_runs = (
        root_has_mime_version
        and root is not None
        and not root.children
        and (
            root.content_type is None
            or root.content_type.lower().startswith(b"multipart/")
        )
    )
    if recover_unframed_runs:
        raw = source[root.body_offset : root.body_end_offset]
        for decoded, (relative_start, relative_end) in _unframed_multipart_base64_runs(raw):
            source_range = (root.body_offset + relative_start, root.body_offset + relative_end)
            embedded = _split_embedded_images(decoded)
            if embedded and len(images) < _MAX_IMAGES:
                for image in embedded:
                    if len(images) >= _MAX_IMAGES:
                        break
                    images.append(RecoveredArtifact("image", image, "image/jpeg", (source_range,), ("embedded_unframed_run",)))
                warnings.append(
                    "recovered_multipart_base64_run"
                    if root.content_type is not None
                    else "recovered_unframed_base64_run"
                )
                continue
            # With a lost root Content-Type, normal body text has already
            # gone through the strict unlabelled-text path above.  This
            # fallback exists solely to salvage otherwise invisible images.
            if root.content_type is None:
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
            warnings.append(
                "recovered_multipart_base64_run"
                if root.content_type is not None
                else "recovered_unframed_base64_run"
            )
    final_text = "".join(text_chunks)
    return RecoveredArtifacts(
        final_text,
        tuple(images),
        tuple(warnings),
        tuple(text_source_ranges),
        tuple(recovered_text_chunks),
    )
