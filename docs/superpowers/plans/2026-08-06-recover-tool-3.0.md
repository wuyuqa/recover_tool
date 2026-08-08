# Recover Tool 3.0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Improve official content score by making extracted artifacts and content fidelity first-class candidate signals.

**Architecture:** Add format-local content extraction/quality metrics while preserving the existing detection, patch, validation, and publication pipeline. PDF gets image/page fallback first, EML gets tolerant attachment discovery, and JPEG validation exposes decode coverage so loadable-but-wrong candidates are demoted.

**Tech Stack:** Python 3.10/3.11, pypdf, pypdfium2, Pillow, pytest.

## Global Constraints

- Runtime must remain offline and must not read `reference` during recovery.
- Inputs are immutable; outputs and audit files are atomically published.
- Existing public CLI contracts remain compatible.
- Candidate generation stays bounded by per-file timeout and max-candidates.

### Task 1: PDF image artifacts and render fallback

**Files:**
- Modify: `src/recover_tool/formats/pdf/extract.py`
- Modify: `src/recover_tool/formats/pdf/validate.py`
- Modify: `src/recover_tool/pipeline.py`
- Test: `tests/formats/pdf/test_extract.py`

- [ ] Add tests for DCTDecode image extraction, FlateDecode bitmap extraction, and graceful render fallback.
- [ ] Run focused tests and verify they fail because image artifacts are absent.
- [ ] Implement bounded page/resource traversal and image decoding into `RecoveredArtifact`.
- [ ] Add optional pypdfium2 page rendering fallback with deterministic warnings.
- [ ] Expose image/page metrics and preserve source ranges.
- [ ] Run focused tests and the PDF regression suite.

### Task 2: EML tolerant attachment recovery

**Files:**
- Modify: `src/recover_tool/formats/eml/extract.py`
- Modify: `src/recover_tool/formats/eml/repair.py`
- Test: `tests/formats/eml/test_extract.py`

- [ ] Add tests for unlabelled base64 JPEG, partial attachment payloads, and malformed boundary recovery.
- [ ] Run focused tests and verify expected failures.
- [ ] Implement bounded magic-signature and strict-base64 block discovery independent of perfect MIME structure.
- [ ] Emit verified complete/partial artifacts with provenance and warnings.
- [ ] Run focused EML tests and integration tests.

### Task 3: JPEG fidelity metrics and candidate ranking

**Files:**
- Modify: `src/recover_tool/formats/jpeg/validate.py`
- Modify: `src/recover_tool/core/candidates.py`
- Test: `tests/formats/jpeg/test_repair_validate.py`

- [ ] Add tests proving a loadable zero-pixel-confidence candidate is rejected or demoted below a verified candidate.
- [ ] Run focused tests and verify failure.
- [ ] Implement coefficient/scan coverage and entropy-boundary metrics.
- [ ] Integrate fidelity metrics into deterministic candidate ranking without changing public signatures.
- [ ] Run JPEG regression tests.

### Task 4: End-to-end score audit

**Files:**
- Modify: `src/recover_tool/evaluation/gate.py`
- Modify: `README.md`
- Test: `tests/integration/test_training_dataset.py`

- [ ] Add assertions for per-format text/image/page metrics in gate reports.
- [ ] Run the gate on the training corpus using `conda run -n py310`.
- [ ] Compare before/after content and repair scores and record remaining hard failures.
- [ ] Update version/reporting documentation to 3.0 behavior.

