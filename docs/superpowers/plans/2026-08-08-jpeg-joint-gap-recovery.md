# JPEG Joint DHT and Gap Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Recover samples 23/46 by jointly proving the missing baseline Huffman tables and the byte-deleted entropy gap before publishing any RGB JPEG.

**Architecture:** Keep inference source-only. Build a bounded joint state keyed by the complete 4:2:0 MCU cursor, Y/Cb/Cr DC predictors, partial canonical DC/AC maps, and per-block boundaries. Complete table candidates are screened against every observed boundary before any JPEG is serialized. A separate gap aligner searches byte insertions only at a proven decode failure and accepts a repair only when the suffix reaches a clean EOI/MCU boundary.

**Tech Stack:** Python 3.11, existing JPEG parser/coefficient decoder, pytest.

## Global Constraints

- Runtime repair must not read `reference/`, hardcode sample IDs, or synthesize MCU bytes.
- Candidate publication requires strict coefficient validation and `synthetic_mcus == 0`.
- Gate scoring formulas remain unchanged.
- Input files remain read-only.

---

### Task 1: Joint boundary state and table screening

**Files:**
- Modify: `src/recover_tool/formats/jpeg/huffman_inference.py`
- Test: `tests/formats/jpeg/test_huffman_inference.py`

**Interfaces:**
- Add `screen_joint_mcu_candidates(...) -> tuple[BaselineMcuPrefix, ...]`.
- The function consumes source entropy, known AC0, and baseline states; it returns only states whose Y/Cb/Cr block boundaries are reproducible by completed canonical tables.

- [x] Write a failing test with two states sharing a local first-MCU parse but only one preserving all second-MCU boundaries.
- [x] Run `py -3.11 -m pytest -q tests/formats/jpeg/test_huffman_inference.py -k joint` and confirm failure.
- [x] Implement canonical DC/AC completion plus boundary screening without semantic-variation ranking.
- [x] Run the focused test and the full Huffman inference test file.

### Task 2: Byte-deletion gap aligner

**Files:**
- Modify: `src/recover_tool/formats/jpeg/repair.py`
- Test: `tests/formats/jpeg/test_hard_recovery.py`

**Interfaces:**
- Add `_align_deleted_entropy_gap(...) -> tuple[EntropyGapCandidate, ...]`.
- Candidates record source failure bit, inserted byte count, resumed MCU count, suffix bit cursor, and clean-end status.

- [ ] Write a failing synthetic test that deletes a contiguous entropy byte span and expects the original suffix cursor to be recovered.
- [ ] Run the focused test and confirm failure.
- [ ] Implement bounded insertion search using complete MCU boundaries and source suffix preservation.
- [ ] Require clean end and zero synthetic MCUs before returning a candidate.
- [ ] Run the focused hard-recovery tests.

### Task 3: Full RGB candidate publication

**Files:**
- Modify: `src/recover_tool/formats/jpeg/repair.py`
- Modify: `src/recover_tool/formats/jpeg/validate.py`
- Test: `tests/formats/jpeg/test_hard_recovery.py`

**Interfaces:**
- Add `_headerless_joint_baseline_plans(...) -> tuple[PatchPlan, ...]`.
- Serialize SOF0/DHT/SOS only after a joint state and gap candidate pass strict coefficient validation.

- [ ] Write a failing test requiring a full-canvas candidate to contain all three components and no synthetic metrics.
- [ ] Run the focused test and confirm failure.
- [ ] Implement dimension hypotheses from MCU grid and source metadata, then serialize verified RGB candidates.
- [ ] Insert this publisher after existing full-canvas candidates so unproven crops cannot outrank them.
- [ ] Run all JPEG tests.

### Task 4: Targeted 23/46 verification

**Files:**
- Modify: none
- Test: existing targeted CLI/gate commands

- [ ] Run 23/46 repair with an extended timeout.
- [ ] Report dimensions, selected plan, clean-end status, synthetic MCU count, and exact pixel match.
- [ ] Only after targeted improvement, run the full gate.
