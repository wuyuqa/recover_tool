# JPEG Leading Prefix Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Recover source-only JPEGs containing one complete, discardable-boundary JPEG island without synthesizing image content.

**Architecture:** Extend JPEG repair candidate generation with one conservative plan. It uses parser-verified SOI/EOI boundaries to retain the exact unique island byte range and delete only surrounding bytes, then relies on existing validation/ranking for publication.

**Tech Stack:** Python 3.11, existing JPEG parser/validator, Pillow, pytest.

## Global Constraints

- Retain every source byte within the unique verified SOI..EOI island.
- Never synthesize DQT, DHT, SOS, entropy, MCU, coefficient, or pixel data.
- Require SOI, EOI, valid DQT, SOF, DHT, SOS, and source entropy evidence before island extraction.
- Do not create a candidate when multiple islands exist or the topology is interrupted.

---

### Task 1: Complete JPEG-Island Candidate

**Files:**
- Modify: `src/recover_tool/formats/jpeg/repair.py`
- Modify: `tests/formats/jpeg/test_hard_recovery.py`

**Interfaces:**
- Consumes: `generate_hard_jpeg_plans(source: bytes, structure: JpegStructure, ...) -> tuple[PatchPlan, ...]`.
- Produces: `jpeg.extract_unique_complete_island` containing only delete operations outside the exact source island.

- [x] **Step 1: Write the failing test**

```python
def test_unique_complete_jpeg_island_is_extracted_from_surrounding_garbage() -> None:
    clean = make_jpeg(...)
    damaged = b"garbage-prefix" + clean + b"garbage-suffix"
    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
    plan = next(item for item in plans if item.name == "jpeg.extract_unique_complete_island")
    repaired = apply_patch_plan(damaged, plan)
    assert repaired == clean
    assert validate_jpeg_bytes(repaired).loadable
```

- [x] **Step 2: Verify RED**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_hard_recovery.py::test_valid_topology_after_leading_garbage_is_trimmed_before_marker_restore -v`

Expected: FAIL because no island-extraction plan exists.

- [x] **Step 3: Implement minimal evidence-gated plan generation**

Use parser-verified SOI and EOI offsets only if the enclosed range has DQT, SOF, DHT, SOS, and entropy evidence and independently decodes. Return no plan unless exactly one complete island qualifies. Build prefix and suffix `PatchOp(DELETE, ...)` operations only.

- [x] **Step 4: Verify GREEN and negative case**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_hard_recovery.py -v`

Add multiple-island and malformed-island tests asserting no island-extraction plan.

- [x] **Step 5: Run `50_20` focused repair and commit**

`50_20` was re-audited during this task. It has three independently decoded JPEG islands rather than one, so the source-only uniqueness rule correctly declines a main-file publication. The generic feature is verified with synthetic unique, duplicate, truncated, and embedded-island cases.

Run: `py -3.11 -m pytest -q`

Commit: `git add src/recover_tool/formats/jpeg/repair.py tests/formats/jpeg/test_hard_recovery.py docs/superpowers/plans/2026-08-14-jpeg-leading-prefix-recovery.md && git commit -m "fix: recover JPEGs with leading damaged prefixes"`
