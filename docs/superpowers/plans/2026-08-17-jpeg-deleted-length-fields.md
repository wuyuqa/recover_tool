# JPEG Deleted Length Fields Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Automatically identify and repair a JPEG whose segment-length fields were deleted while all payload and entropy bytes survive.

**Architecture:** Detection adds confidence only after a bounded, grammar-derived insertion plan makes the bytes parse as a coherent JPEG and decodes successfully. Hard JPEG planning treats malformed surviving DHT bytes as unusable evidence rather than letting a prior search raise, then allows the existing structural insertion planner to publish the verified result.

**Tech Stack:** Python 3.10, Pillow, pytest, RecoverTool JPEG parser and patch-plan model.

## Global Constraints

- Never fabricate entropy bytes or pixels; only insert bytes proved by JPEG segment grammar and successful strict decode.
- Keep candidate discovery bounded by the existing JPEG search limits.
- Do not weaken OOXML ZIP conflict detection.

---

### Task 1: Add a real deleted-length-field regression fixture

**Files:**
- Modify: `tests/formats/jpeg/test_parse_detect.py`
- Modify: `tests/formats/jpeg/test_hard_recovery.py`

**Interfaces:**
- Consumes: `detect_jpeg(data) -> FormatEvidence` and `generate_hard_jpeg_plans(data, structure, jpeg_priors=...) -> tuple[PatchPlan, ...]`.
- Produces: a four-segment deletion fixture that must be recognized and strictly decoded after repair.

- [ ] **Step 1: Write failing tests**

```python
def test_deleted_length_fields_with_coherent_jpeg_recovery_evidence_are_detected():
    evidence = detect_jpeg(_deleted_length_fields_fixture())
    assert evidence.score >= 0.70

def test_hard_recovery_survives_malformed_huffman_payload_and_publishes_verified_length_insertions():
    source = _deleted_length_fields_fixture()
    plan = generate_hard_jpeg_plans(source, parse_jpeg(source), max_candidates=8)[0]
    assert validate_jpeg_bytes(apply_patch_plan(source, plan), recovery_plan=plan).loadable
```

- [ ] **Step 2: Run targeted tests and confirm the detector stays unknown and hard planning raises from malformed DHT.**

Run: `pytest tests/formats/jpeg/test_parse_detect.py::test_deleted_length_fields_with_coherent_jpeg_recovery_evidence_are_detected tests/formats/jpeg/test_hard_recovery.py::test_hard_recovery_survives_malformed_huffman_payload_and_publishes_verified_length_insertions -q`

- [ ] **Step 3: Implement minimal bounded recovery evidence and error containment.**

```python
try:
    candidates = composite_headerless_jpeg_table_candidates(...)
except ValueError:
    return ()
```

Use `generate_jpeg_plans(..., allow_pixel_validation=True)` as the source of a structural candidate, and award JPEG confidence only when that candidate reparses with valid frame/scan and `validate_jpeg_bytes(...).loadable` is true.

- [ ] **Step 4: Run targeted tests and confirm they pass.**

- [ ] **Step 5: Commit the focused implementation and tests.**

### Task 2: Verify the real competition sample and synchronize output

**Files:**
- Modify: `初赛提交_5.5/recover/62.jpg`
- Modify: `初赛提交_5.5/results.xlsx`

**Interfaces:**
- Consumes: `recover-tool repair 初赛数据集/damaged/62_12 --output <directory>`.
- Produces: a loadable 4032×3024 `62.jpg` and a submission row identifying it as JPG.

- [ ] **Step 1: Run single-file repair with the default offline prior pack.**
- [ ] **Step 2: Parse and decode the published output with the project validator and Pillow.**
- [ ] **Step 3: Run the JPEG focused test suite.**
- [ ] **Step 4: Rebuild the submission preview after all 62 artifact references are consistent.**
