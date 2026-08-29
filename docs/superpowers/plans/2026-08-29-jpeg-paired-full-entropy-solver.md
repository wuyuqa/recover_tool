# JPEG Paired Full-Entropy Solver Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a resumable paired JPEG search that selects shared structural/Huffman candidates using complete entropy evidence from 09+26 and 69+70.

**Architecture:** Extend the existing prior and long-search modules rather than adding another decoder. Candidate identities are shared across sibling sources; each source is screened at increasing horizons and must pass exact full-stream termination before a complete recovery is published.

**Tech Stack:** Python 3.11, existing RecoverTool JPEG parser/coefficient verifier, SQLite search store, Pillow, pytest.

## Global Constraints

- Never use preliminary reference pixels because no such reference is available.
- Never synthesize entropy bytes or MCUs.
- A loadable JPEG alone is not evidence of correct content.
- Existing single-file `jpeg-long-search` behavior remains compatible.
- Run only the four-sample gate until this issue is resolved.

---

### Task 1: Shared Encoder Fingerprints

**Files:**
- Modify: `src/recover_tool/formats/jpeg/priors.py`
- Test: `tests/formats/jpeg/test_priors.py`

**Interfaces:**
- Produces: `headerless_encoder_fingerprint(structure: JpegStructure) -> tuple[object, ...] | None`
- Produces: `group_headerless_sources(sources: Mapping[str, bytes]) -> tuple[tuple[str, ...], ...]`

- [ ] Write tests proving sources with equal normalized APP/DQT/surviving-DHT evidence group together while one changed DQT does not.
- [ ] Run the focused tests and verify failure because the grouping API is absent.
- [ ] Implement normalized immutable fingerprints using existing DQT and Huffman signature helpers.
- [ ] Run the focused tests and the complete prior test module.
- [ ] Commit only Task 1 files.

### Task 2: Paired Horizon Intersection

**Files:**
- Modify: `src/recover_tool/formats/jpeg/long_search.py`
- Modify: `src/recover_tool/formats/jpeg/search_runner.py`
- Test: `tests/formats/jpeg/test_long_search.py`
- Test: `tests/formats/jpeg/test_search_runner.py`

**Interfaces:**
- Produces: `PairedCandidateOutcome` containing candidate identity, per-source horizons, minimum coverage, total MCUs, and `all_clean_end`.
- Produces: `verify_paired_entropy_horizons(candidates, sources, horizons) -> tuple[PairedCandidateOutcome, ...]`.

- [ ] Write a synthetic test with one table passing source A but failing source B and a shared table passing both.
- [ ] Run the test and verify the paired verifier is missing.
- [ ] Implement intersection over existing `verify_entropy_horizons` results without duplicating entropy decoding.
- [ ] Rank by all-clean-end, minimum coverage, total verified MCUs, then stable candidate identity.
- [ ] Run both focused modules and commit Task 2 files.

### Task 3: Exact MCU Grid and Clean End

**Files:**
- Modify: `src/recover_tool/formats/jpeg/huffman_inference.py`
- Modify: `src/recover_tool/formats/jpeg/long_search.py`
- Test: `tests/formats/jpeg/test_huffman_inference.py`
- Test: `tests/formats/jpeg/test_long_search.py`

**Interfaces:**
- Produces: `infer_clean_frame_grids(outcome, sampling_modes, dimension_priors) -> tuple[JpegFrame, ...]`.

- [ ] Write tests for legal terminal padding, rejected trailing entropy, and exact MCU-grid dimensions for 4:2:0, 4:2:2, and 4:4:4.
- [ ] Run the tests and verify failure on missing clean-grid inference.
- [ ] Implement grid enumeration from verified MCU totals and existing frame/scan models.
- [ ] Require a full entropy scan after every horizon screen before setting `all_clean_end`.
- [ ] Run the focused tests and commit Task 3 files.

### Task 4: Resumable CLI Orchestration

**Files:**
- Modify: `src/recover_tool/cli.py`
- Modify: `src/recover_tool/formats/jpeg/search_store.py`
- Modify: `src/recover_tool/formats/jpeg/search_runner.py`
- Test: `tests/integration/test_long_search_cli.py`

**Interfaces:**
- Extends: `jpeg-long-search` with repeatable `--sibling PATH` arguments.
- Persists: source hashes, group fingerprint, candidate identity, per-source outcomes, and full-stream status.

- [ ] Write a CLI test that resumes a two-source search without reevaluating completed candidate/source pairs.
- [ ] Run the test and verify the sibling option is rejected.
- [ ] Add sibling parsing, fingerprint validation, schema migration, and resume behavior.
- [ ] Reject siblings whose encoder fingerprints do not match.
- [ ] Run CLI/search-store tests and commit Task 4 files.

### Task 5: Four-Sample Gate

**Files:**
- Modify: `README.md`
- Create: `.artifacts/jpeg-paired-search/` runtime outputs only; do not commit them.

**Interfaces:**
- Runs 69 with sibling 70, then 09 with sibling 26.
- Reports per source: verified MCU count, entropy coverage, clean-end, dimensions, output size, and improvement over formal submission.

- [ ] Run paired search for 69+70 with unlimited timeout/candidates and the default offline prior pack.
- [ ] If no candidate improves minimum coverage, inspect rejection distributions before changing search breadth.
- [ ] Run paired search for 09+26 using the same gate.
- [ ] Copy only strictly improved, independently loadable candidates into a submission staging directory.
- [ ] Run JPEG tests, integration tests, and strict Pillow validation for all four outputs.
- [ ] Document CLI usage and measured results, then commit documentation and production changes.

