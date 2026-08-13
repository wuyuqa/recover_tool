# JPEG Specialist Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Improve JPEG 23/46 only through source-proven MCU-boundary resynchronization, diagnose 50/53 progressive topology, and report evidence-backed scoring results.

**Architecture:** Structural priors supply decoder tables only. A baseline entropy analyzer records fully decoded 4:2:0 MCU boundaries and searches only source suffix starts that reach legal entropy padding; it never inserts entropy, fills coefficients, or copies scan data. Progressive recovery remains scan-prefix based and requires source-visible table/topology proof.

**Tech Stack:** Python 3.11, existing JPEG coefficient decoder and pytest.

## Constraints

- No reference image, sample ID, filename, or reference entropy can be read by runtime recovery.
- Candidates retain source bytes verbatim except for JPEG structure headers and EOI truncation at a proven boundary.
- A candidate must have no synthetic MCU and must state its retained source ranges in audit assumptions.
- A new candidate is retained only when its focused pixel score exceeds the current published candidate.

### Task 1: MCU boundary evidence

**Files:** `src/recover_tool/formats/jpeg/repair.py`, `tests/formats/jpeg/test_hard_recovery.py`

- [ ] Add an immutable boundary evidence record and a baseline 4:2:0 scanner which records only complete source MCUs.
- [ ] Test that truncated/final-padding streams do not claim a complete boundary beyond available source bits.
- [ ] Test that candidates preserve their selected suffix bytes verbatim.

### Task 2: Candidate generation and selection

**Files:** `src/recover_tool/formats/jpeg/repair.py`, `tests/formats/jpeg/test_hard_recovery.py`

- [ ] Search bounded suffix starts after a proven prefix boundary; require at least two complete suffix MCUs and legal all-one padding.
- [ ] Serialize an explicit gap candidate only when independent prefix and suffix evidence exists; retain a normal header plus the original retained source intervals and EOI.
- [ ] Add audit assumptions for prefix/suffix source byte ranges, skipped source bytes, and zero synthetic MCU guarantee.

### Task 3: Progressive 50/53 diagnosis

**Files:** `src/recover_tool/formats/jpeg/repair.py`, `tests/formats/jpeg/test_progressive_topology_recovery.py`

- [ ] Emit scan-level diagnostic assumptions: known/missing DHT selectors, source-proven DC/AC prefixes and geometry ambiguity.
- [ ] Add only candidates whose retained progressive scans are coefficient-validated from source entropy.

### Task 4: Verification report

- [ ] Run 23/46 and 50/53 focused repair comparisons.
- [ ] Write an artifact report with source evidence, selected plan, loadability and same-metric pixel rate.
- [ ] Run JPEG test suite before progressing to EML/PDF work.
