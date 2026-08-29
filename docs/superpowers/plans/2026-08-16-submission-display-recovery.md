# Submission Display Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make repaired EML files display their verified Chinese body text correctly, then verify PDF page content and improve JPEG recovery without inventing content.

**Architecture:** Preserve the existing source-derived extraction rules. Add an EML candidate that wraps a verified decoded text body in explicit `text/plain; charset=utf-8` and `quoted-printable` or `base64` headers when the original top-level MIME headers are damaged. PDF changes are limited to source-proven text/image objects; JPEG changes require entropy resynchronization evidence.

**Tech Stack:** Python 3.11, email stdlib, Pillow, pypdf/pikepdf, pytest.

## Global Constraints

- Publish only source-retained bytes or structure uniquely proved from those bytes.
- Keep `results.xlsx` naming and artifact references compatible with the competition submission format.
- Do not lower JPEG detection thresholds to classify random marker collisions as images.

---

### Task 1: Rebuild displayable single-part EML bodies

**Files:**
- Modify: `src/recover_tool/formats/eml/repair.py`
- Test: `tests/formats/eml/test_repair_validate.py`

- [ ] Add a failing test whose damaged message has valid transport headers and a body containing a damaged MIME preamble plus strict QP/Base64 text; assert the generated repair has top-level `Content-Type: text/plain; charset=utf-8`, an explicit transfer encoding, and parser-decoded UTF-8 text.
- [ ] Run the single test and confirm it fails under the current source-passthrough behavior.
- [ ] Add a source-derived plan which removes only the damaged inner MIME preamble, selects the observed strict encoding, and inserts explicit top-level MIME fields. Require strict decoding and `validate_eml()` readability before publishing.
- [ ] Run the EML repair/validation tests and then regenerate/audit the eight affected EML files.

### Task 2: Verify PDF visual and extracted-content consistency

**Files:**
- Modify only if source evidence proves a missing page text object: `src/recover_tool/formats/pdf/repair.py`
- Test: `tests/formats/pdf/`

- [ ] Render repaired `64.pdf` and `79.pdf`, compare page count, image count, extracted text, and raw source ranges.
- [ ] Add text to a repaired PDF only when a source-proven page content stream specifies its placement; otherwise retain separate `.txt` extraction and document that the PDF page is image-only.
- [ ] Re-run PDF tests and submission audit.

### Task 3: Recover incomplete JPEG entropy streams

**Files:**
- Modify: `src/recover_tool/formats/jpeg/repair.py`, `src/recover_tool/pipeline.py`
- Test: `tests/formats/jpeg/`

- [ ] Add regression tests for header-prefix JPEGs where a valid later MCU boundary permits resynchronization without synthetic MCUs.
- [ ] Implement coefficient-level resynchronization only when table, frame, scan, and later entropy boundary evidence agree.
- [ ] Run JPEG tests, targeted files `09/26/50/69/70`, then the full submission audit.
