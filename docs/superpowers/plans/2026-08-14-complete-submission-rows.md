# Complete Submission Rows Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Preserve a results workbook row for every classified competition target while publishing only independently validated recovered files.

**Architecture:** The submission compiler will derive the workbook identity and type from each target manifest entry. Audit output remains optional: it contributes a validated main file and/or verified text and image artifacts when present, but its absence must not erase the classification row.

**Tech Stack:** Python 3.11, openpyxl, Pillow, pypdf, pytest.

## Global Constraints

- Include all and only manifest entries classified as `target`.
- Never publish a file that has not passed the existing format validator.
- Leave the formal `初赛数据集/recover` and `初赛数据集/results.xlsx` untouched.

---

### Task 1: Preserve classification-only rows

**Files:**
- Modify: `tests/test_submission.py`
- Modify: `src/recover_tool/submission.py`

**Interfaces:**
- Consumes: manifest target `source_name` and `file_type`, optional audit record.
- Produces: one workbook row per target with blank output/content cells when no validated recovery exists.

- [x] **Step 1: Write the failing test**

Change the no-output target test to assert an `08 / PDF` row with blank file and content fields.

- [x] **Step 2: Run test to verify it fails**

Run: `py -3.11 -m pytest tests/test_submission.py::test_compiler_keeps_classified_target_without_a_main_file_or_content -q`

Expected: FAIL because the compiler currently skips the target.

- [x] **Step 3: Write minimal implementation**

Allow `_planned_entry()` to receive no audit record, use an empty artifact list and no main output, and plan every target manifest entry.

- [x] **Step 4: Run focused tests**

Run: `py -3.11 -m pytest tests/test_submission.py -q`

Expected: PASS with the existing file-validation tests unchanged.

- [x] **Step 5: Build and validate an isolated preview**

Run the submission compiler against `.artifacts/preliminary-final-staging` into a fresh `.artifacts` destination. Assert 60 workbook rows, zero confusion rows, and that every referenced file is valid.
