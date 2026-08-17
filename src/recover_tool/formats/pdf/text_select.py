from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import re
import unicodedata

from recover_tool.core.text_selection import TextExclusion, TextSelection, select_text


_WHITESPACE = re.compile(r"\s+")
_PAGE_NUMBER = re.compile(r"(?:第\s*)?\d+(?:\s*页)?")


@dataclass(frozen=True, slots=True)
class _PageLine:
    page: int
    start: int
    end: int
    text: str
    nonempty_index: int
    nonempty_count: int


def _normalized_line(value: str) -> str:
    return _WHITESPACE.sub(" ", unicodedata.normalize("NFC", value)).strip()


def _page_lines(
    pages: tuple[tuple[int, str, tuple[int, int]], ...],
) -> tuple[str, tuple[_PageLine, ...]]:
    full_text = "\n".join(text for _, text, _ in pages)
    lines: list[_PageLine] = []
    page_start = 0
    for page_offset, (page, text, _) in enumerate(pages):
        raw_lines = text.splitlines(keepends=True)
        if not raw_lines and text:
            raw_lines = [text]
        nonempty = [index for index, line in enumerate(raw_lines) if _normalized_line(line)]
        positions = {line_index: ordinal for ordinal, line_index in enumerate(nonempty)}
        cursor = page_start
        for line_index, raw_line in enumerate(raw_lines):
            content = raw_line.rstrip("\r\n")
            end = cursor + len(raw_line)
            if line_index + 1 == len(raw_lines) and page_offset + 1 < len(pages):
                end += 1
            if line_index in positions:
                lines.append(
                    _PageLine(
                        page,
                        cursor,
                        end,
                        content,
                        positions[line_index],
                        len(nonempty),
                    )
                )
            cursor = end
        page_start += len(text)
        if page_offset + 1 < len(pages):
            page_start += 1
    return full_text, tuple(lines)


def select_pdf_body(
    pages: tuple[tuple[int, str, tuple[int, int]], ...],
) -> TextSelection:
    """Remove only repeated margin furniture and standalone page numbers."""
    full_text, lines = _page_lines(pages)
    appearances: dict[tuple[str, str], set[int]] = defaultdict(set)
    for line in lines:
        normalized = _normalized_line(line.text)
        if line.nonempty_index == 0:
            appearances[("repeated_header", normalized)].add(line.page)
        if line.nonempty_index == line.nonempty_count - 1:
            appearances[("repeated_footer", normalized)].add(line.page)

    exclusions: list[TextExclusion] = []
    for line in lines:
        normalized = _normalized_line(line.text)
        reason: str | None = None
        if line.nonempty_index == line.nonempty_count - 1 and _PAGE_NUMBER.fullmatch(normalized):
            reason = "page_number"
        elif line.nonempty_index == 0 and len(appearances[("repeated_header", normalized)]) >= 2:
            reason = "repeated_header"
        elif (
            line.nonempty_index == line.nonempty_count - 1
            and len(appearances[("repeated_footer", normalized)]) >= 2
        ):
            reason = "repeated_footer"
        if reason is not None:
            exclusions.append(TextExclusion(line.start, line.end, reason, 1.0))
    return select_text(full_text, tuple(exclusions))
