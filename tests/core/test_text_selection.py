from __future__ import annotations

import pytest

from recover_tool.core.text_selection import TextExclusion, select_text


def test_select_text_applies_sorted_non_overlapping_exclusions() -> None:
    selection = select_text(
        "HEADER\nbody paragraph\n1",
        (
            TextExclusion(0, 7, "repeated_header", 1.0),
            TextExclusion(22, 23, "page_number", 1.0),
        ),
    )

    assert selection.submission_text == "body paragraph"
    assert selection.full_text == "HEADER\nbody paragraph\n1"


def test_select_text_rejects_overlapping_exclusions() -> None:
    with pytest.raises(ValueError, match="invalid text exclusion"):
        select_text(
            "abcdef",
            (
                TextExclusion(0, 3, "first", 1.0),
                TextExclusion(2, 4, "second", 1.0),
            ),
        )


def test_select_text_rejects_low_confidence_exclusions() -> None:
    with pytest.raises(ValueError, match="invalid text exclusion"):
        select_text("abcdef", (TextExclusion(0, 3, "uncertain", 0.79),))
