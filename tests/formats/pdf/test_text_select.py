from __future__ import annotations

from recover_tool.formats.pdf.text_select import select_pdf_body


def test_select_pdf_body_removes_only_repeated_margin_lines_and_page_numbers() -> None:
    pages = (
        (1, "REPORT\nFirst body paragraph\n1", (100, 200)),
        (2, "REPORT\nSecond body paragraph\n2", (300, 400)),
    )

    selected = select_pdf_body(pages)

    assert selected.submission_text == "First body paragraph\nSecond body paragraph"
    assert {item.reason for item in selected.exclusions} == {"repeated_header", "page_number"}
    assert selected.full_text == "REPORT\nFirst body paragraph\n1\nREPORT\nSecond body paragraph\n2"


def test_select_pdf_body_retains_unique_heading_and_ambiguous_short_line() -> None:
    pages = ((1, "Executive Summary\nA\nBody text", (0, 80)),)

    assert select_pdf_body(pages).submission_text == "Executive Summary\nA\nBody text"


def test_select_pdf_body_does_not_remove_repeated_body_lines() -> None:
    pages = (
        (1, "Heading one\nShared body sentence\nEnding one", (0, 80)),
        (2, "Heading two\nShared body sentence\nEnding two", (100, 180)),
    )

    assert select_pdf_body(pages).submission_text.count("Shared body sentence") == 2
