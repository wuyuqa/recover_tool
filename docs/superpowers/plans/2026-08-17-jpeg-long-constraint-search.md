# JPEG Long Constraint Search Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a resumable, multi-core, source-only constraint search that improves the verified entropy and pixel recovery of headerless JPEG samples 69, then 09/26/70, without lowering any RecoverTool 6.0 result.

**Architecture:** Reuse the existing canonical Huffman inference and coefficient verifier as the proof kernel. Add an offline long-search layer that enumerates topology and table states, rejects them at several distant entropy horizons, persists the surviving frontier, and publishes a candidate only after exact full-stream or bounded-prefix verification. Runtime repair keeps the current 6.0 output as the fallback and consumes a long-search result only when its source hash and proof metrics dominate that fallback.

**Tech Stack:** Python 3.11, stdlib `concurrent.futures` and `sqlite3`, Pillow 12.3.0, existing RecoverTool JPEG coefficient/Huffman modules, pytest/hypothesis.

## Global Constraints

- Search only source bytes and generic/packaged structural priors; never copy reference image pixels or entropy payloads.
- A candidate must contain zero synthetic MCU and must bind to the damaged source SHA-256 and final output SHA-256.
- Pixel plausibility is a tie-breaker only; entropy grammar, source coverage, clean boundaries, and exact round-trip proofs rank first.
- Existing 6.0 output is the per-sample floor. A long-search candidate that does not dominate its verified coverage is not published.
- All searches are deterministic for the same source hash, configuration, prior pack, and shard count.
- Search state must survive interruption and resume without repeating completed shards.
- Start with sample 69. Do not launch multi-day 09/26/70 jobs until the synthetic benchmark proves that the ranking correlates with reference pixel recovery.

---

### Task 1: Build a Reference-Known Search Benchmark

**Files:**
- Create: `tests/fixtures/jpeg_long_search.py`
- Create: `tests/formats/jpeg/test_long_search_benchmark.py`
- Modify: `tests/formats/jpeg/test_huffman_inference.py`

**Interfaces:**
- Produces: `make_headerless_case(source: bytes, remove: frozenset[str]) -> HeaderlessCase`
- Produces: `HeaderlessCase(damaged, reference, expected_frame, expected_scan, expected_tables)`
- Consumes: existing JPEG parser and coefficient decoder.

- [ ] **Step 1: Write a failing benchmark fixture test**

```python
def test_headerless_fixture_removes_only_selected_segments() -> None:
    case = make_headerless_case(BASELINE_420_JPEG, frozenset({"SOF", "SOS", "DHT_AC"}))
    assert case.damaged != case.reference
    assert parse_jpeg(case.damaged).frames == ()
    assert case.expected_frame.width > 0
    assert case.expected_tables
```

- [ ] **Step 2: Run the test and confirm the fixture API is missing**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_long_search_benchmark.py -q`

Expected: FAIL importing `make_headerless_case`.

- [ ] **Step 3: Implement delete-only mutations for SOF, SOS, complete DHT, and individual DC/AC tables**

The fixture must retain exact deleted segment metadata separately for evaluation, never expose it to the search function, and assert that the damaged bytes are a subsequence of the reference bytes.

- [ ] **Step 4: Add a small benchmark matrix**

Include baseline 4:2:0, 4:4:4, grayscale, standard Annex-K tables, optimized tables, complete-table loss, and AC-only loss. Record reference pixel arrays only in the test process.

- [ ] **Step 5: Run the benchmark tests**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_long_search_benchmark.py tests/formats/jpeg/test_huffman_inference.py -q`

Expected: PASS.

- [ ] **Step 6: Commit the benchmark**

```powershell
git add tests/fixtures/jpeg_long_search.py tests/formats/jpeg/test_long_search_benchmark.py tests/formats/jpeg/test_huffman_inference.py
git commit -m "test: benchmark headerless JPEG constraint recovery"
```

### Task 2: Define Durable Search State and Dominance Rules

**Files:**
- Create: `src/recover_tool/formats/jpeg/long_search.py`
- Create: `tests/formats/jpeg/test_long_search.py`

**Interfaces:**
- Produces: `LongSearchConfig`, `SearchSeed`, `SearchEvidence`, `SearchResult`
- Produces: `candidate_dominates(candidate: SearchEvidence, baseline: SearchEvidence) -> bool`
- Consumes: `PreparedEntropy`, `HuffmanTable`, `FullEntropyVerification`.

- [ ] **Step 1: Write failing tests for deterministic identity and strict dominance**

```python
def test_candidate_must_increase_verified_source_coverage() -> None:
    baseline = evidence(verified_bits=1000, synthetic_mcus=0, clean_end=False)
    equal = evidence(verified_bits=1000, synthetic_mcus=0, clean_end=True)
    better = evidence(verified_bits=1200, synthetic_mcus=0, clean_end=False)
    assert not candidate_dominates(equal, baseline)
    assert candidate_dominates(better, baseline)

def test_synthetic_candidate_never_dominates() -> None:
    assert not candidate_dominates(evidence(5000, synthetic_mcus=1), evidence(1000))
```

- [ ] **Step 2: Run and confirm failure**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_long_search.py -q`

Expected: FAIL importing `long_search`.

- [ ] **Step 3: Implement immutable state types**

```python
@dataclass(frozen=True, slots=True)
class LongSearchConfig:
    horizon_mcus: tuple[int, ...] = (1, 2, 4, 8, 16, 32, 64, 128)
    beam_per_horizon: int = 4096
    shard_count: int = 256
    worker_count: int = 0
    checkpoint_every: int = 1000

@dataclass(frozen=True, slots=True)
class SearchEvidence:
    source_sha256: str
    topology_id: str
    table_sha256: str
    verified_bits: int
    verified_mcus: int
    clean_end: bool
    exact_roundtrip: bool
    synthetic_mcus: int
```

- [ ] **Step 4: Implement a stable seed ID**

Hash the source SHA-256, topology serialization, table count-vector, symbol assignment prefix, and config version. Reject booleans where integer limits are expected, matching existing fail-closed APIs.

- [ ] **Step 5: Implement dominance**

Require equal source hash, zero synthetic MCU, strictly greater verified source bits, and no regression in verified MCU count. Prefer exact round-trip and clean-end only after the strict coverage floor is met.

- [ ] **Step 6: Run tests and commit**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_long_search.py -q`

```powershell
git add src/recover_tool/formats/jpeg/long_search.py tests/formats/jpeg/test_long_search.py
git commit -m "feat: define durable JPEG search evidence"
```

### Task 3: Add Multi-Horizon Constraint Expansion

**Files:**
- Modify: `src/recover_tool/formats/jpeg/long_search.py`
- Modify: `src/recover_tool/formats/jpeg/huffman_inference.py`
- Test: `tests/formats/jpeg/test_long_search.py`
- Test: `tests/formats/jpeg/test_huffman_inference.py`

**Interfaces:**
- Produces: `expand_search_seed(prepared, seed, horizon_mcus, limit) -> tuple[SearchSeed, ...]`
- Produces: `verify_entropy_horizons(prepared, frame, scan, tables, horizons) -> tuple[EntropyMcuScan, ...]`
- Consumes: `infer_ac_count_vector_candidates`, `infer_canonical_dc_tables`, `infer_canonical_ac_tables`, `infer_baseline_mcu_prefixes`, `infer_chroma_boundary_prefixes`, and `scan_baseline_entropy_mcus`.

- [ ] **Step 1: Write a test where an attractive first-MCU table fails at MCU 8**

```python
def test_late_horizon_rejects_false_prefix_table() -> None:
    survivors = search_horizons(case.damaged, seeds=(FALSE_PREFIX, TRUE_TABLE), horizons=(1, 8, 32))
    assert tuple(item.table_sha256 for item in survivors) == (TRUE_TABLE.table_sha256,)
```

- [ ] **Step 2: Confirm the test fails under first-prefix ranking**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_long_search.py::test_late_horizon_rejects_false_prefix_table -q`

Expected: FAIL because both tables survive or the API is absent.

- [ ] **Step 3: Implement horizon verification without coefficient allocation**

Use `scan_baseline_entropy_mcus(..., maximum_mcus=horizon)` at geometrically increasing horizons. Cache results by `(prepared_bits_sha256, topology_id, table_sha256, horizon)`.

- [ ] **Step 4: Expand four Y blocks independently before Cb/Cr**

Carry each Y block boundary as a separate source bit cursor. Intersect the four legal boundary sets, then invoke `infer_chroma_boundary_prefixes` only for spans ending at a separately proven next-Y boundary. Never collapse states merely because they share the same first MCU endpoint.

- [ ] **Step 5: Enumerate AC count-vectors before unseen symbol permutations**

Order pruning as: canonical code legality, four-Y boundary agreement, Cb/Cr boundary agreement, later horizon survival, then unseen-symbol permutations. Deduplicate completed DHT payloads by SHA-256.

- [ ] **Step 6: Run targeted and existing inference suites**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_long_search.py tests/formats/jpeg/test_huffman_inference.py tests/formats/jpeg/test_optimized_huffman.py -q`

Expected: PASS.

- [ ] **Step 7: Commit the constraint engine**

```powershell
git add src/recover_tool/formats/jpeg/long_search.py src/recover_tool/formats/jpeg/huffman_inference.py tests/formats/jpeg/test_long_search.py tests/formats/jpeg/test_huffman_inference.py
git commit -m "feat: prune JPEG tables across entropy horizons"
```

### Task 4: Add Multi-Core Shards and Checkpoint Resume

**Files:**
- Create: `src/recover_tool/formats/jpeg/search_store.py`
- Create: `src/recover_tool/formats/jpeg/search_runner.py`
- Create: `tests/formats/jpeg/test_search_runner.py`

**Interfaces:**
- Produces: `SearchStore(path: Path, source_sha256: str, config_sha256: str)`
- Produces: `run_long_search(source: bytes, config: LongSearchConfig, store_path: Path, priors: tuple[JpegPrior, ...]) -> SearchResult`
- Consumes: `expand_search_seed` and `SearchEvidence`.

- [ ] **Step 1: Write crash/resume and deterministic-sharding tests**

```python
def test_resume_skips_completed_shards(tmp_path: Path) -> None:
    first = run_with_forced_stop(case, tmp_path / "search.sqlite", after_shards=2)
    resumed = run_long_search(case.damaged, CONFIG, tmp_path / "search.sqlite", ())
    clean = run_long_search(case.damaged, CONFIG, tmp_path / "clean.sqlite", ())
    assert resumed.survivors == clean.survivors
    assert resumed.completed_shards > first.completed_shards
```

- [ ] **Step 2: Run and confirm failure**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_search_runner.py -q`

- [ ] **Step 3: Implement the SQLite schema**

Create `meta`, `shards`, `frontier`, `evidence`, and `events` tables. Store only stable JSON/bytes and hashes, use WAL mode, commit every configured batch, and reject resume when source/config hashes differ.

- [ ] **Step 4: Implement process-based workers**

Use `ProcessPoolExecutor`; `worker_count=0` resolves to `max(1, os.cpu_count() - 1)`. Assign shards by stable seed hash modulo `shard_count`. The parent process alone writes SQLite so worker termination cannot corrupt the store.

- [ ] **Step 5: Add progress records**

Every checkpoint records elapsed time, tested states, survivors by horizon, best verified bits/MCUs, and rejection counts. Do not place a wall-clock limit in the solver; interruption is external and resumable.

- [ ] **Step 6: Run tests and commit**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_search_runner.py tests/formats/jpeg/test_long_search.py -q`

```powershell
git add src/recover_tool/formats/jpeg/search_store.py src/recover_tool/formats/jpeg/search_runner.py tests/formats/jpeg/test_search_runner.py
git commit -m "feat: resume multi-core JPEG constraint searches"
```

### Task 5: Rank and Materialize Only Proven Improvements

**Files:**
- Modify: `src/recover_tool/formats/jpeg/long_search.py`
- Modify: `src/recover_tool/formats/jpeg/optimized_huffman.py`
- Modify: `src/recover_tool/formats/jpeg/repair.py`
- Modify: `src/recover_tool/formats/jpeg/validate.py`
- Test: `tests/formats/jpeg/test_long_search.py`
- Test: `tests/formats/jpeg/test_coverage_metrics.py`
- Test: `tests/formats/jpeg/test_repair_validate.py`

**Interfaces:**
- Produces: `materialize_search_result(source, result) -> tuple[bytes, PatchPlan, ValidationResult] | None`
- Consumes: `solve_optimized_huffman`, `verify_baseline_entropy`, `apply_patch_plan`, and existing coverage validation.

- [ ] **Step 1: Write negative publication tests**

Test rejection for wrong source hash, equal coverage, synthetic MCU, false clean-end, mismatched output hash, and a patch plan that does not reproduce the candidate.

- [ ] **Step 2: Write a positive dominance test**

Construct a source-bound candidate with higher verified bits than the 6.0 baseline and assert that materialization returns a loadable JPEG whose coverage equals `verified_bits / source_entropy_bits`.

- [ ] **Step 3: Implement lexicographic ranking**

Rank by: exact full-stream proof, verified source bits, verified MCU count, number of independent horizons, clean-end, coefficient round-trip, then natural-image tie-break metrics. Never allow visual entropy, dimensions, or non-uniform pixel count to outrank source proof.

- [ ] **Step 4: Bind proof to output**

Record `source_sha256`, `output_sha256`, DHT SHA-256, topology ID, horizon outcomes, preserved entropy bytes, decoded MCU count, and `synthetic_mcus=0` in plan assumptions and validation metrics.

- [ ] **Step 5: Run publication and regression tests**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_long_search.py tests/formats/jpeg/test_coverage_metrics.py tests/formats/jpeg/test_repair_validate.py -q`

Expected: PASS.

- [ ] **Step 6: Commit the publication gate**

```powershell
git add src/recover_tool/formats/jpeg/long_search.py src/recover_tool/formats/jpeg/optimized_huffman.py src/recover_tool/formats/jpeg/repair.py src/recover_tool/formats/jpeg/validate.py tests/formats/jpeg/test_long_search.py tests/formats/jpeg/test_coverage_metrics.py tests/formats/jpeg/test_repair_validate.py
git commit -m "feat: publish only source-proven JPEG search gains"
```

### Task 6: Add an Explicit Offline Long-Search CLI

**Files:**
- Modify: `src/recover_tool/cli.py`
- Modify: `README.md`
- Create: `tests/integration/test_long_search_cli.py`

**Interfaces:**
- Produces command: `recover-tool jpeg-long-search SOURCE --store PATH --output PATH [--workers N] [--shards N] [--resume]`
- Consumes: `run_long_search` and `materialize_search_result`.

- [ ] **Step 1: Write CLI tests**

Cover a fresh run, resume, source hash mismatch, Ctrl-C-safe checkpointing, and refusal to overwrite a better existing output.

- [ ] **Step 2: Run and confirm failure**

Run: `py -3.11 -m pytest tests/integration/test_long_search_cli.py -q`

- [ ] **Step 3: Implement the offline command**

The command prints source hash, baseline metrics, store path, tested states, current horizon, best proof, and whether a new candidate was published. Exit `0` for a completed or safely checkpointed search, `2` for invalid configuration/source mismatch, and `3` when no candidate dominates the baseline.

- [ ] **Step 4: Document operation**

Document that the command may run for days, has no internal time limit, resumes from SQLite, does not require a reference, and cannot guarantee original pixels when multiple source-consistent solutions remain.

- [ ] **Step 5: Run tests and commit**

Run: `py -3.11 -m pytest tests/integration/test_long_search_cli.py tests/integration/test_pipeline_cli.py -q`

```powershell
git add src/recover_tool/cli.py README.md tests/integration/test_long_search_cli.py
git commit -m "feat: expose resumable JPEG long search"
```

### Task 7: Prove Ranking Quality Before Spending Multiple Days

**Files:**
- Create: `tools/evaluate_jpeg_long_search.py`
- Modify: `tests/formats/jpeg/test_long_search_benchmark.py`
- Output only: `.artifacts/jpeg-long-search-benchmark/report.json`

**Interfaces:**
- Produces benchmark fields: `top1_pixel_match`, `oracle_best_pixel_match`, `verified_coverage`, `candidate_count`, `states_tested`, and `elapsed_seconds`.
- Consumes: Task 1 reference-known cases and the offline long-search API.

- [ ] **Step 1: Implement test-only pixel scoring**

Use exact RGB dimensions and per-pixel equality. The scorer stays under `tools/` and tests; runtime search modules must not accept reference bytes or images.

- [ ] **Step 2: Run a bounded benchmark**

Run: `py -3.11 tools/evaluate_jpeg_long_search.py --minutes-per-case 10 --output .artifacts/jpeg-long-search-benchmark/report.json`

- [ ] **Step 3: Apply the go/no-go gate**

Proceed to multi-day initial-data search only if all are true:

- no benchmark case regresses below the 6.0 fallback;
- the correct-table candidate survives every case where the deleted data is inferable;
- top-1 pixel match improves over the existing selector on at least half of optimized-table deletion cases;
- verified coverage and top-1 pixel match have positive Spearman correlation across the benchmark.

- [ ] **Step 4: If the gate fails, correct ranking rather than enlarge the search**

Inspect cases where the oracle-best candidate exists but top-1 selection is wrong. Change only tie-break ordering and horizon evidence; do not use reference pixels as runtime features.

- [ ] **Step 5: Commit benchmark tooling**

```powershell
git add tools/evaluate_jpeg_long_search.py tests/formats/jpeg/test_long_search_benchmark.py
git commit -m "test: validate JPEG long-search ranking"
```

### Task 8: Run Sample 69, Then 09/26/70

**Files:**
- Output only: `.artifacts/jpeg-long-search/69/search.sqlite`
- Output only: `.artifacts/jpeg-long-search/69/best.jpg`
- Output only after the 69 gate: corresponding directories for `09`, `26`, and `70`
- Modify only after verified gain: `初赛正式提交_6.0/recover/<id>.jpg` and `初赛正式提交_6.0/results.xlsx` if its filename reference changes.

**Interfaces:**
- Consumes: the Task 6 CLI and Task 7 gate.
- Produces: source-bound candidate, audit metrics, and a no-regression comparison against the committed 6.0 file.

- [ ] **Step 1: Record the 6.0 floor for sample 69**

Expected baseline: 128 decoded grayscale MCU blocks, 1,254 preserved entropy bytes, approximately `0.198354%` entropy coverage, loadable `128x64` image.

- [ ] **Step 2: Start/resume the 69 search**

```powershell
recover-tool jpeg-long-search '初赛数据集\damaged\69_20' --store '.artifacts\jpeg-long-search\69\search.sqlite' --output '.artifacts\jpeg-long-search\69\best.jpg' --workers 0 --shards 256 --resume
```

- [ ] **Step 3: Inspect checkpoints at 1 hour, 12 hours, and 24 hours**

Continue while verified bits, distinct later horizons, or uniquely constrained table symbols improve. If only visually different equal-proof candidates accumulate, stop and fix ranking/constraints before spending more CPU.

- [ ] **Step 4: Publish 69 only on strict dominance**

Require more than 1,254 preserved entropy bytes and more than 128 verified blocks/MCUs, or a full-stream exact proof. Re-run Pillow decode, source/output hash binding, patch reproduction, and the JPEG targeted test suite.

- [ ] **Step 5: Run 09, 26, and 70 sequentially**

Use each committed 6.0 file as its independent floor. Do not replace any file merely because a new candidate is larger, colorful, or visually plausible.

- [ ] **Step 6: Run complete verification after any publication**

Run: `py -3.11 -m pytest -q`

Then regenerate the submission package, verify 60 workbook rows and all references, decode every JPG, strictly parse every PDF, parse every EML, and compare all unchanged outputs by SHA-256.

- [ ] **Step 7: Commit only verified improvements**

```powershell
git add src tests tools README.md 初赛正式提交_6.0
git commit -m "feat: improve hard JPEG recovery with long search"
```

## Expected Decision Points

1. **Benchmark gate:** Does source-proof ranking correlate with known pixel recovery? If not, improve ranking before long runs.
2. **69 feasibility gate:** Does a 24-hour search exceed the 1,254-byte/128-block floor with later-horizon evidence? If not, report the surviving ambiguity and avoid claiming progress.
3. **Publication gate:** Does the candidate strictly dominate 6.0 and reproduce from the damaged source? If not, retain 6.0 unchanged.
4. **Generalization gate:** Only after 69 succeeds should the same solver run against 09, 26, and 70.
