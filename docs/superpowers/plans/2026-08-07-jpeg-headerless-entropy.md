# Headerless Baseline JPEG Entropy Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Publish source-only, bounded recovery candidates for JPEGs that lost SOF/SOS/DHT headers but retain a DQT/DHT-backed entropy region.

**Architecture:** Add a narrowly gated headerless-baseline topology path in `repair.py`. It creates standard baseline layouts, derives legal Huffman candidates from surviving evidence, truncates only at a verified decoder boundary, and validates every constructed JPEG before publication.

**Tech Stack:** Python 3.10, project JPEG parser/coefficient decoder, Pillow validation, pytest.

## Global Constraints

- Runtime code must not inspect `reference/`, import evaluation modules, or branch on a sample name.
- All published entropy bytes must be source bytes; no entropy-byte synthesis is allowed.
- Every inferred DHT/header candidate must parse and load before publication.
- Existing marker-only and progressive repair ordering must remain unchanged outside the new narrow predicate.

---

### Task 1: Establish the headerless entropy predicate

**Files:**

- Modify: `src/recover_tool/formats/jpeg/repair.py`
- Test: `tests/formats/jpeg/test_hard_recovery.py`

**Interfaces:**

- Produces: `_headerless_baseline_entropy(structure: JpegStructure) -> JpegEntropyRegion | None`
- Consumes: parsed JPEG DQT/DHT segments and source length.

- [ ] **Step 1: Write the failing test**

```python
def test_headerless_baseline_entropy_requires_dqt_dht_eoi_and_no_frame_or_scan() -> None:
    structure = parse_jpeg(_headerless_fixture())
    assert _headerless_baseline_entropy(structure) is not None
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/formats/jpeg/test_hard_recovery.py::test_headerless_baseline_entropy_requires_dqt_dht_eoi_and_no_frame_or_scan -q`

Expected: import failure because `_headerless_baseline_entropy` does not exist.

- [ ] **Step 3: Write minimal implementation**

```python
def _headerless_baseline_entropy(structure: JpegStructure) -> JpegEntropyRegion | None:
    if structure.frames or structure.scans or not structure.quantization_segments or not structure.huffman_segments:
        return None
    end = max(segment.end_offset for segment in structure.huffman_segments)
    if not structure.source.endswith(b"\xff\xd9") or end >= len(structure.source) - 2:
        return None
    return JpegEntropyRegion(end, len(structure.source) - 2, (), 0xD9)
```

- [ ] **Step 4: Run the focused test**

Run: `python -m pytest tests/formats/jpeg/test_hard_recovery.py::test_headerless_baseline_entropy_requires_dqt_dht_eoi_and_no_frame_or_scan -q`

Expected: PASS.

### Task 2: Create and validate source-only baseline topology candidates

**Files:**

- Modify: `src/recover_tool/formats/jpeg/repair.py`
- Test: `tests/formats/jpeg/test_hard_recovery.py`

**Interfaces:**

- Consumes: `data`, `JpegStructure`, `JpegEntropyRegion` from Task 1.
- Produces: `_headerless_baseline_plans(data, structure, limit) -> tuple[PatchPlan, ...]`.

- [ ] **Step 1: Write the failing test**

```python
def test_headerless_baseline_plan_keeps_the_source_entropy_prefix() -> None:
    data = _headerless_fixture()
    plans = _headerless_baseline_plans(data, parse_jpeg(data), limit=3)
    repaired = apply_patch_plan(data, plans[0])
    assert repaired.endswith(b"\xff\xd9")
    assert _entropy_payload(repaired).startswith(_headerless_entropy(data))
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/formats/jpeg/test_hard_recovery.py::test_headerless_baseline_plan_keeps_the_source_entropy_prefix -q`

Expected: import failure because `_headerless_baseline_plans` does not exist.

- [ ] **Step 3: Write minimal implementation**

```python
def _headerless_baseline_plans(data: bytes, structure: JpegStructure, limit: int) -> tuple[PatchPlan, ...]:
    entropy = _headerless_baseline_entropy(structure)
    if entropy is None:
        return ()
    # Build only source-DHT/Annex-K selector candidates, insert SOF0/DHT/SOS
    # before entropy, and retain a candidate only after parse and load checks.
```

- [ ] **Step 4: Run focused tests**

Run: `python -m pytest tests/formats/jpeg/test_hard_recovery.py -q`

Expected: PASS.

### Task 3: Add coefficient-boundary truncation and candidate ranking

**Files:**

- Modify: `src/recover_tool/formats/jpeg/repair.py`
- Test: `tests/formats/jpeg/test_hard_recovery.py`

**Interfaces:**

- Consumes: headerless topology plans from Task 2.
- Produces: plans named `jpeg.headerless_baseline_entropy_recovery` with inferred-header assumptions and a source entropy cutoff.

- [ ] **Step 1: Write the failing test**

```python
def test_headerless_recovery_stops_at_the_last_complete_mcu() -> None:
    plans = _headerless_baseline_plans(_headerless_fixture_with_deleted_entropy(), structure, limit=3)
    assert any("complete MCU" in assumption for plan in plans for assumption in plan.assumptions)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/formats/jpeg/test_hard_recovery.py::test_headerless_recovery_stops_at_the_last_complete_mcu -q`

Expected: assertion failure because no boundary-truncated plan exists.

- [ ] **Step 3: Write minimal implementation**

```python
# For each candidate table/layout, decode the entropy.  When decoding stops,
# crop only at the final complete MCU boundary, append EOI, and retain the
# candidate only if the resulting JPEG loads without truncated-image mode.
```

- [ ] **Step 4: Run focused tests**

Run: `python -m pytest tests/formats/jpeg/test_hard_recovery.py -q`

Expected: PASS.

### Task 4: Integrate with hard-plan generation and verify training samples

**Files:**

- Modify: `src/recover_tool/formats/jpeg/repair.py`
- Test: `tests/formats/jpeg/test_hard_recovery.py`

**Interfaces:**

- Consumes: `_headerless_baseline_plans` from Tasks 2-3.
- Produces: additional hard plans only for the Task 1 predicate.

- [ ] **Step 1: Write the failing test**

```python
def test_hard_recovery_publishes_a_headerless_candidate_for_dqt_dht_entropy() -> None:
    plans = generate_hard_jpeg_plans(_headerless_fixture(), parse_jpeg(_headerless_fixture()), max_candidates=3)
    assert any(plan.name == "jpeg.headerless_baseline_entropy_recovery" for plan in plans)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python -m pytest tests/formats/jpeg/test_hard_recovery.py::test_hard_recovery_publishes_a_headerless_candidate_for_dqt_dht_entropy -q`

Expected: assertion failure because the generator returns no plan.

- [ ] **Step 3: Write minimal integration**

```python
headerless = _headerless_baseline_plans(data, structure, candidate_limit)
if headerless:
    return headerless
```

- [ ] **Step 4: Run regression and sample verification**

Run: `python -m pytest tests/formats/jpeg tests/formats/eml/test_extract.py -q`

Run: `python -m recover_tool.cli repair <damaged-23> --output <output> --timeout 300`

Run: `python -m recover_tool.cli repair <damaged-46> --output <output> --timeout 300`

Expected: regression tests pass; diagnostics record either a validated source-only candidate or explicit insufficiency rather than an unsupported empty result.
