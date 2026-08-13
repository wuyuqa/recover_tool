+# JPEG Prior Library Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an explicit JPEG prior library that supplies DHT/header candidates from complete JPEGs and verifies them against damaged entropy.

**Architecture:** A focused `jpeg_priors` module scans configured directories and records complete JPEG headers keyed by source-derived fingerprints. JPEG hard repair receives optional prior records and publishes a candidate only after decoding damaged entropy without synthesis. CLI passes the library paths through recovery configuration; no runtime code imports evaluation modules or silently accesses reference directories.

**Tech Stack:** Python 3.11, existing JPEG parser/coefficient decoder, pytest.

## Global Constraints

- Prior directories are opt-in CLI input; default recovery remains source-only.
- Do not use sample IDs, filenames, or evaluation imports for candidate selection.
- A prior only supplies header/table candidates; damaged entropy must decode cleanly.
- Preserve existing user worktree changes and use TDD for each production change.

---

### Task 1: JPEG prior index

**Files:**
- Create: `src/recover_tool/formats/jpeg/priors.py`
- Test: `tests/formats/jpeg/test_priors.py`

**Interfaces:**
- Produces `JpegPrior`, `build_jpeg_prior_index(paths)`, `matching_jpeg_priors(data, structure, index)`.

- [ ] Write failing tests for scanning a complete JPEG and matching its DQT/sampling fingerprint.
- [ ] Run the focused test and confirm import failure.
- [ ] Implement immutable prior records and source-derived fingerprint matching.
- [ ] Run focused tests and confirm pass.

### Task 2: Header reconstruction candidate

**Files:**
- Modify: `src/recover_tool/formats/jpeg/repair.py`
- Test: `tests/formats/jpeg/test_hard_recovery.py`

**Interfaces:**
- Consumes optional `JpegPrior` values and produces normal `PatchPlan` candidates.

- [ ] Write a failing test showing an explicit matching prior yields a headerless RGB candidate.
- [ ] Run the test and confirm failure.
- [ ] Build SOF/DHT/SOS from a verified prior, retain only clean source entropy decode, and add plan assumptions identifying prior verification.
- [ ] Run focused tests and confirm pass.

### Task 3: Pipeline and CLI wiring

**Files:**
- Modify: `src/recover_tool/pipeline.py`
- Modify: `src/recover_tool/cli.py`
- Test: `tests/integration/test_pipeline_cli.py`

**Interfaces:**
- Adds repeatable `--jpeg-prior-library PATH` to `repair` and `batch` commands.

- [ ] Write failing CLI parsing test.
- [ ] Run it and confirm failure.
- [ ] Add configuration field, build index once per run, and pass it into JPEG planning.
- [ ] Run focused CLI test and confirm pass.

### Task 4: Competition verification

**Files:**
- Modify: `README.md`

- [ ] Run JPEG regression suite.
- [ ] Build a prior library from the permitted training reference directory and run only 23/46.
- [ ] Measure exact RGB pixel match with the evaluation metric as an offline report.
- [ ] Run the full gate only after targeted scores are recorded.

