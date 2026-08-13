# Offline JPEG Prior Pack Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build, load, and audit a fully offline JPEG structure-prior pack that learns only encoding topology from approved corpora and uses it to validate source-entropy recovery candidates.

**Architecture:** Add a serializable `JpegPriorPack` layer beside the existing in-memory user library. The pack stores normalized decoder headers and non-content fingerprints, while the existing JPEG repair generator consumes normalized `JpegPrior` objects with provenance. The CLI gains a build command and explicit repeatable pack input; pipeline audit records precisely which verified structural prior was used.

**Tech Stack:** Python 3.11, standard-library JSON/SHA-256, existing JPEG parser/coefficient decoder, pytest.

## Global Constraints

- The competition recovery path is fully offline; no HTTP client or runtime network access is added.
- A pack must never contain an original JPEG byte stream, entropy scan payload, sample ID, source path, or filename-based lookup key.
- Priors may provide only normalized SOF/DHT/SOS/DQT header structure and statistics; all image content must be decoded from damaged source entropy.
- A source candidate is publishable only if current JPEG validation and coefficient decoding prove the applicable source entropy ranges without synthetic MCU data.
- Existing `--jpeg-prior-library` remains supported and is labeled `user_library`; no pack is auto-discovered.
- Existing dirty worktree changes must not be reset, checked out, or committed as part of this work.

---

## File Structure

- `src/recover_tool/formats/jpeg/priors.py`: normalized record model, pack serialization, pack builder and matching/index lookup.
- `src/recover_tool/formats/jpeg/repair.py`: propagate matched-record provenance into a source-verified header reconstruction plan.
- `src/recover_tool/pipeline.py`: load configured packs once and expose records to worker processes/audit.
- `src/recover_tool/cli.py`: add explicit `build-jpeg-prior-pack` and `--jpeg-prior-pack` inputs.
- `src/recover_tool/evaluation/gate.py`: accept explicit packs for reproducible targeted evaluation.
- `tests/formats/jpeg/test_priors.py`: pack format, privacy, deduplication and matching tests.
- `tests/formats/jpeg/test_hard_recovery.py`: source-entropy-only candidate provenance test.
- `tests/integration/test_pipeline_cli.py`: CLI parsing/build/load coverage.
- `tests/integration/test_training_dataset.py`: targeted pack-enabled 23/46 gate invocation coverage.
- `README.md`: offline construction, public-corpus licensing and competition usage instructions.

### Task 1: Define and serialize content-free prior-pack records

**Files:**
- Modify: `src/recover_tool/formats/jpeg/priors.py`
- Modify: `tests/formats/jpeg/test_priors.py`

**Interfaces:**
- Produces `JpegPriorPack`, `build_jpeg_prior_pack(paths: tuple[Path, ...], output: Path, *, origin: str, license_name: str, source_name: str) -> JpegPriorPack`, and `load_jpeg_prior_pack(path: Path) -> tuple[JpegPrior, ...]`.
- Extends `JpegPrior` with stable record ID, origin, license name, occurrence count and content-free header data.

- [ ] Write a test that builds a pack from two byte-identical complete JPEG headers and asserts one record has `occurrences == 2`.
- [ ] Run `py -3.11 -m pytest -q tests/formats/jpeg/test_priors.py -k pack` and confirm it fails because the builder does not exist.
- [ ] Implement a normalized record serializer containing only DQT/DHT/SOF/SOS header bytes and fingerprints; derive its record ID from canonical JSON.
- [ ] Reject records whose serialized JSON contains a JPEG SOI/EOI file payload field, scan data field, source path, or filename.
- [ ] Implement load-time schema/version/type validation and convert valid records to `JpegPrior` values.
- [ ] Run `py -3.11 -m pytest -q tests/formats/jpeg/test_priors.py` and confirm pass.

### Task 2: Match structure-only packs and preserve provenance

**Files:**
- Modify: `src/recover_tool/formats/jpeg/priors.py`
- Modify: `tests/formats/jpeg/test_priors.py`

**Interfaces:**
- `matching_jpeg_priors(data, structure, priors) -> tuple[JpegPrior, ...]` keeps DQT/AC0 exact matching and ranks compatible priors by visible frame/scan evidence then descending occurrence count.
- `JpegPrior.header` is a normalized header that terminates immediately before the first entropy byte.

- [ ] Add a test with matching and nonmatching DQT/AC0 records, asserting only compatible records are returned regardless of origin.
- [ ] Add a test asserting a pack-loaded record has no full-image `data` payload and has audit-ready provenance metadata.
- [ ] Run the focused tests and confirm failure.
- [ ] Implement normalized header extraction, visible topology comparison and deterministic occurrence ordering.
- [ ] Keep the legacy in-memory library adapter functional by generating an equivalent content-free record per complete JPEG.
- [ ] Run `py -3.11 -m pytest -q tests/formats/jpeg/test_priors.py tests/formats/jpeg/test_hard_recovery.py -k prior` and confirm pass.

### Task 3: Wire prior-pack construction and loading into command-line recovery

**Files:**
- Modify: `src/recover_tool/cli.py`
- Modify: `src/recover_tool/pipeline.py`
- Modify: `tests/integration/test_pipeline_cli.py`

**Interfaces:**
- Adds `recover-tool build-jpeg-prior-pack INPUT --output PACK --origin {training_reference,public_corpus,user_library} --license LICENSE --source-name NAME`.
- Adds repeatable `--jpeg-prior-pack PACK` to `repair` and `batch`.
- Extends `RecoveryConfig` with `jpeg_prior_packs: tuple[Path, ...]` and resolves libraries/packs once before worker startup.

- [ ] Add CLI parser tests for the build command and repeated pack option.
- [ ] Run `py -3.11 -m pytest -q tests/integration/test_pipeline_cli.py -k jpeg_prior_pack` and confirm failure.
- [ ] Implement argument parsing, atomic-new output behaviour for pack creation, and error reporting for invalid pack paths.
- [ ] Merge loaded pack priors with legacy library priors without duplicates by record ID/header.
- [ ] Run `py -3.11 -m pytest -q tests/integration/test_pipeline_cli.py` and confirm pass.

### Task 4: Make JPEG plan auditing prove structural-prior usage without content injection

**Files:**
- Modify: `src/recover_tool/formats/jpeg/repair.py`
- Modify: `src/recover_tool/pipeline.py`
- Modify: `tests/formats/jpeg/test_hard_recovery.py`

**Interfaces:**
- A prior-supported `PatchPlan` includes assumptions named `jpeg_prior_pack`, `jpeg_prior_record`, `jpeg_prior_origin`, `jpeg_prior_license`, and source entropy verification metrics.
- Its patch bytes consist of the prior header plus original source entropy segments; no prior scan payload may appear.

- [ ] Add a failing test that creates a headerless JPEG, loads a matching pack record, and asserts plan assumptions name the record and output tail equals the damaged source entropy tail.
- [ ] Run the specific test and confirm it fails.
- [ ] Amend `_prior_headerless_plans` to use content-free headers, add provenance assumptions, and retain existing parse/decode/no-synthesis gates.
- [ ] Ensure an unverified entropy gap is rejected rather than covered by prior bytes.
- [ ] Run `py -3.11 -m pytest -q tests/formats/jpeg/test_hard_recovery.py -k prior` and confirm pass.

### Task 5: Gate wiring, documentation and 23/46 evidence report

**Files:**
- Modify: `src/recover_tool/evaluation/gate.py`
- Modify: `tests/integration/test_training_dataset.py`
- Modify: `README.md`
- Create: `.artifacts/jpeg-prior-pack-23-46-report.json` (generated, not committed)

**Interfaces:**
- Gate parser accepts repeatable `--jpeg-prior-pack`; no default path points to a reference directory.
- README documents offline training-reference pack construction, public corpus provenance/license requirements, and the no-content-injection guarantee.

- [ ] Add a gate CLI test that explicitly passes a pack path and asserts it reaches `RecoveryConfig`.
- [ ] Run the targeted integration test and confirm failure.
- [ ] Implement gate wiring and concise README examples.
- [ ] Build a training-reference structure pack explicitly from the user-provided training reference directory, then run only JPEG 23 and 46 in three modes: no pack, training pack, and any available public pack.
- [ ] Write the generated JSON report with command lines, pack manifest IDs, candidate count, loadability, official-equivalent pixel rate, and elapsed time; label results as local training evidence.
- [ ] Run `py -3.11 -m pytest -q tests/formats/jpeg tests/integration/test_pipeline_cli.py tests/integration/test_training_dataset.py` and confirm pass.

### Task 6: Regression verification

**Files:**
- No source changes expected.

- [ ] Run `git diff --check` and resolve only whitespace errors introduced by this work.
- [ ] Run `py -3.11 -m pytest -q` with `PYTHONPATH=src`.
- [ ] Record the exact pass/fail count and duration; do not claim a full gate improvement unless the explicitly pack-enabled 23/46 report confirms it.
