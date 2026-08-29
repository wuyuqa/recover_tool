# EML QP Multi-Gap Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Recover every independently verifiable UTF-8 Quoted-Printable segment around multiple damaged escapes without fabricating bytes.

**Architecture:** Replace the single-invalid-escape splitter with a bounded scanner that partitions a body into valid QP runs. Each run is decoded only when it contains repeated soft breaks, valid UTF-8, and sufficient text evidence; source ranges remain disjoint and preserve exact offsets. Existing strict whole-body and header-recovery paths remain unchanged.

**Tech Stack:** Python 3.11, `quopri`, pytest.

## Global Constraints

- Never synthesize bytes across a damaged interval.
- Keep UTF-8 characters complete by trimming incomplete encoded tails.
- Preserve existing text/artifact limits and warning names.

### Task 1: Regression tests

**Files:** `tests/formats/eml/test_extract.py`

- Add a failing test with two malformed QP escapes and assert all three valid text runs, three source ranges, and no replacement characters.
- Add a failing test where a malformed escape splits a UTF-8 triplet and assert both neighboring runs decode strictly.
- Run the focused tests and confirm failure under the current one-gap implementation.

### Task 2: Multi-gap scanner

**Files:** `src/recover_tool/formats/eml/extract.py`

- Add `_qp_invalid_offsets` to identify malformed `=` tokens while accepting soft breaks and hex escapes.
- Add `_verified_quoted_printable_segments` implementation that scans each interval between invalid offsets, trims incomplete tails with `_complete_quoted_printable_utf8`, and emits only runs meeting existing evidence thresholds.
- Keep warning names `partial_quoted_printable_prefix` and `partial_quoted_printable_suffix` for the first/last run; use `partial_quoted_printable_segment` for interior runs.
- Ensure intervals are source-relative and cannot overlap.

### Task 3: Verification and result refresh

- Run `pytest tests/formats/eml/test_extract.py -q`.
- Run targeted extraction for damaged `39_12`, `41_12`, `74_20`, and `48_20`; compare text byte counts and warnings.
- Regenerate the local preliminary output using the repository's documented command, preserving the existing output folder naming.

