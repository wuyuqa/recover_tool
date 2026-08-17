from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class TextExclusion:
    start: int
    end: int
    reason: str
    confidence: float


@dataclass(frozen=True, slots=True)
class TextSelection:
    full_text: str
    submission_text: str
    exclusions: tuple[TextExclusion, ...]


def select_text(
    full_text: str,
    exclusions: tuple[TextExclusion, ...],
    *,
    minimum_confidence: float = 0.8,
) -> TextSelection:
    """Remove only validated, non-overlapping spans from submission text."""
    ordered = tuple(sorted(exclusions, key=lambda item: (item.start, item.end)))
    cursor = 0
    retained: list[str] = []
    for item in ordered:
        if (
            not item.reason
            or not 0.0 <= item.confidence <= 1.0
            or item.confidence < minimum_confidence
            or item.start < cursor
            or not 0 <= item.start < item.end <= len(full_text)
        ):
            raise ValueError("invalid text exclusion")
        retained.append(full_text[cursor : item.start])
        cursor = item.end
    retained.append(full_text[cursor:])
    return TextSelection(full_text, "".join(retained).strip(), ordered)
