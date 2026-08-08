# JPEG Header Topology and Coefficient-Domain Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Recover source-evidenced JPEG containers when contiguous SOF/DHT/SOS metadata is missing, use EXIF/thumbnail/MCU evidence for dimensions, and retain only verified entropy/coefficients across damaged scans without pixel-domain re-encoding or invented suffix content.

**Architecture:** Add a bounded pre-coefficient topology synthesis stage ahead of the current `generate_hard_jpeg_plans()` early return. It discovers raw entropy regions and combines surviving DQT/APP metadata, dimension evidence, DHT provenance, and an executable SOF/SOS into at most three reparsed candidate containers. Existing coefficient decoder support is factored into interval-aware recovery: restart markers permit verified suffix resumption; without a restart boundary, only a fully decodable MCU prefix may be retained and a full-size synthetic suffix is never published.

**Tech Stack:** Python 3.11-compatible stdlib, existing JPEG parser/entropy/Huffman/coefficient implementation, Pillow only as post-generation validator, pytest; CPU-only and offline.

## Global Constraints

- Runtime JPEG repair must not read `reference`, sample IDs, filenames, difficulty values, hash tables, or evaluation scores; renamed input bytes yield the same candidates and audit.
- Candidate generation is bounded globally to three structural/coefficient candidates and must remain deterministic.
- A viable synthetic topology must validate as `SOI -> metadata/DQT -> SOF -> DHT -> SOS -> entropy -> EOI`; all frame components, quantization selectors, Huffman selectors, and scan selectors must agree.
- Dimension evidence priority is exact Exif dimensions, valid Exif thumbnail ratio plus MCU/sampling evidence, decoded MCU edge-padding evidence, then at most three bounded MCU-compatible dimensions. No unconstrained width/height guessing.
- DHT provenance priority is a same-selector surviving table, compatible surviving scan table, then Annex K only if a complete coefficient decode proves it. Never infer an optimized DHT from byte-frequency statistics.
- Preserve original entropy bytes whenever they form a valid scan. Coefficient-domain re-encoding is permitted only for already decoded, verified coefficients and must be recorded; Pillow/libjpeg re-encoding is prohibited from repair generation.
- `FF 00` inside entropy is data stuffing, `FF D0` through `FF D7` are restart markers, and `FF D9` terminates entropy; arbitrary `FF xx` must not be promoted to structure.
- With no RST marker after an entropy deletion, do not invent DCT coefficients or publish a full-size image with a neutral/guessed suffix. A separately evidenced crop is allowed only if whole MCU rows and adjusted source-derived dimensions validate.

---

## File Structure

- Modify `src/recover_tool/formats/jpeg/model.py`: add immutable entropy-region, dimension-evidence, and header-topology records.
- Modify `src/recover_tool/formats/jpeg/parse.py`: add bounded raw entropy-region discovery independent of an already parsed SOS.
- Modify `src/recover_tool/formats/jpeg/repair.py`: derive/exercise topologies, dimensions, and DHT configurations before existing hard repair logic; emit provenance-rich patch plans.
- Modify `src/recover_tool/formats/jpeg/coefficients.py`: expose interval-aware coefficient recovery and verified MCU accounting.
- Modify `src/recover_tool/formats/jpeg/validate.py`: report topology/coefficient preservation metrics while leaving Pillow as final validation only.
- Modify `src/recover_tool/pipeline.py` only to transfer JPEG plan assumptions/metrics into audit and P0 artifact output, not to call image encoders.
- Modify `tests/formats/jpeg/test_parse_detect.py`, `tests/formats/jpeg/test_hard_recovery.py`, `tests/formats/jpeg/test_repair_validate.py`, and `tests/evaluation/test_runtime_isolation.py`.

## Interfaces

```python
# src/recover_tool/formats/jpeg/model.py
@dataclass(frozen=True, slots=True)
class JpegEntropyRegion:
    start: int
    end: int
    restart_markers: tuple[int, ...]
    terminal_marker: int | None

@dataclass(frozen=True, slots=True)
class JpegDimensionEvidence:
    width: int
    height: int
    source: str  # "exif_exact", "thumbnail_mcu", "mcu_ratio", "bounded_mcu"
    mcu_count: int | None

@dataclass(frozen=True, slots=True)
class JpegHeaderTopology:
    insertion_offset: int
    frame: JpegFrame
    scan: JpegScan
    entropy: JpegEntropyRegion
    dimensions: JpegDimensionEvidence
    assumptions: tuple[str, ...]

# src/recover_tool/formats/jpeg/parse.py
def find_entropy_regions(data: bytes, start: int = 0, *, limit: int = 3) -> tuple[JpegEntropyRegion, ...]: ...

# src/recover_tool/formats/jpeg/repair.py
def recover_header_topologies(data: bytes, structure: JpegStructure, *, limit: int = 3) -> tuple[JpegHeaderTopology, ...]: ...
def recover_dimension_evidence(data: bytes, structure: JpegStructure, entropy: JpegEntropyRegion, *, limit: int = 3) -> tuple[JpegDimensionEvidence, ...]: ...
def select_huffman_configurations(structure: JpegStructure, scan: JpegScan, frame: JpegFrame, *, limit: int = 64) -> tuple[dict[tuple[int, int], HuffmanTable], ...]: ...
def build_topology_operations(topology: JpegHeaderTopology, tables: Mapping[tuple[int, int], HuffmanTable]) -> tuple[PatchOp, ...]: ...

# src/recover_tool/formats/jpeg/coefficients.py
def recover_entropy_intervals(
    scan_bytes: bytes,
    frame: JpegFrame,
    scan: JpegScan,
    huffman_tables: Mapping[tuple[int, int], HuffmanTable],
    restart_interval: int | None,
    *,
    prior_grid: CoefficientGrid | None = None,
) -> CoefficientGrid: ...
```

### Task 1: Add topology/entropy test cases and data records

**Files:**
- Modify: `src/recover_tool/formats/jpeg/model.py:1-103`
- Modify: `tests/formats/jpeg/test_parse_detect.py`
- Modify: `tests/formats/jpeg/test_hard_recovery.py`
- Test: `tests/core/test_model.py`

**Consumes:** Existing `baseline_jpeg()` builder and parsed `JpegFrame`/`JpegScan` records.

**Produces:** Explicit test fixtures for missing contiguous headers, entropy marker semantics, dimension priority, and RST/no-RST behavior.

- [ ] **Step 1: Write failing topology and naked-entropy tests**

```python
def test_find_entropy_regions_accepts_stuffing_rst_and_eoi_only() -> None:
    data = b"prefix\x11\xff\x00\x22\xff\xd0\x33\xff\xd9tail"
    regions = find_entropy_regions(data, start=6)
    assert regions == (JpegEntropyRegion(6, 13, (10,), 0xD9),)

@pytest.mark.parametrize("data", [b"\xff\x11random", b"\xff\xe1metadata", b"\xff\xc4table"])
def test_find_entropy_regions_rejects_arbitrary_ffxx_as_entropy(data: bytes) -> None:
    assert find_entropy_regions(data) == ()

def test_missing_sof_dht_sos_has_a_bounded_reparsed_topology() -> None:
    clean = baseline_jpeg(size=(32, 16), include_exif_dimensions=True)
    damaged = delete_segments(clean, markers=(0xC0, 0xC4, 0xDA))
    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
    assert 1 <= len(plans) <= 3
    repaired = apply_patch_plan(damaged, plans[0])
    reparsed = parse_jpeg(repaired)
    assert any(frame.valid for frame in reparsed.frames)
    assert any(scan.valid for scan in reparsed.scans)
```

Add tests that exact Exif dimensions outrank thumbnail or bounded candidates; MCU-incompatible dimensions return no topology; `limit=99` still returns at most three deterministic candidates; DHT choices try surviving same selector first; and no-Pillow planning is enforced by monkeypatching `PIL.Image.open` to raise.

For entropy damage, use generated images with a DRI/RST sequence and delete a whole restart interval; assert a later verified interval survives after the next RST. Use a no-RST fixture with an interior deletion; assert planning does not produce a full-size candidate claiming synthetic trailing MCU recovery.

- [ ] **Step 2: Run tests to confirm the pre-topology gap**

Run: `conda run -n py310 python -m pytest tests/formats/jpeg/test_parse_detect.py tests/formats/jpeg/test_hard_recovery.py -q --timeout=60`

Expected: FAIL because naked entropy is not exposed and hard recovery returns early when frames/scans are absent.

- [ ] **Step 3: Add immutable model records with no parser behavior change**

```python
@dataclass(frozen=True, slots=True)
class JpegEntropyRegion:
    start: int
    end: int
    restart_markers: tuple[int, ...]
    terminal_marker: int | None
```

Add `JpegDimensionEvidence` and `JpegHeaderTopology` exactly as declared above. Do not add them to `JpegStructure`; topology records represent a repair hypothesis, not parsed source structure.

- [ ] **Step 4: Run model and parser tests**

Run: `conda run -n py310 python -m pytest tests/core/test_model.py tests/formats/jpeg/test_parse_detect.py -q`

Expected: Model tests pass; entropy discovery/topology tests remain red until Tasks 2-4.

- [ ] **Step 5: Commit records and red tests**

```powershell
git add src/recover_tool/formats/jpeg/model.py tests/formats/jpeg/test_parse_detect.py tests/formats/jpeg/test_hard_recovery.py tests/core/test_model.py
git commit -m "test: define JPEG topology recovery evidence"
```

### Task 2: Implement bounded raw entropy discovery

**Files:**
- Modify: `src/recover_tool/formats/jpeg/parse.py`
- Test: `tests/formats/jpeg/test_parse_detect.py`

**Consumes:** `JpegEntropyRegion` and existing parser marker constants.

**Produces:** Deterministic entropy candidates for data left exposed after a deleted SOS, without confusing headers/metadata for entropy.

- [ ] **Step 1: Write extra edge-case tests**

```python
def test_entropy_region_keeps_ff00_as_data_and_reports_restart_offsets() -> None:
    data = b"\xff\xd8\xff\x00\x7f\xff\xd3\x01\xff\xd9"
    region = find_entropy_regions(data, start=2)[0]
    assert region.restart_markers == (6,)
    assert region.end == 8
    assert region.terminal_marker == 0xD9

def test_entropy_region_stops_at_legal_nonrestart_marker_without_consuming_it() -> None:
    data = b"\x11\xff\x00\x22\xff\xdb\x00\x43"
    region = find_entropy_regions(data)[0]
    assert (region.end, region.terminal_marker) == (4, 0xDB)
```

- [ ] **Step 2: Run tests and verify the function is missing**

Run: `conda run -n py310 python -m pytest tests/formats/jpeg/test_parse_detect.py -q`

Expected: FAIL with `find_entropy_regions` unavailable.

- [ ] **Step 3: Implement entropy-state scanning**

```python
def find_entropy_regions(data: bytes, start: int = 0, *, limit: int = 3) -> tuple[JpegEntropyRegion, ...]:
    """Find bounded runs that obey JPEG entropy byte-stuffing semantics."""
    maximum = min(max(0, limit), 3)
    # Scan byte-by-byte. FF 00 remains in the run; FF D0..D7 are recorded;
    # FF D9 or a legal non-RST marker terminates but is not included.
    ...
```

Require a minimum run of 16 bytes or at least one `FF 00`/RST followed by a terminator to avoid treating arbitrary data as entropy. Skip candidate starts inside known parsed segment spans. Cap scan work at the existing `_MAX_ENTROPY_DIAGNOSTIC_SCAN_BYTES` for each start and add at most three regions sorted by `(start, -length)`. `FF FF...` fill bytes precede a marker and are not entropy data. An `FF` at end-of-buffer invalidates the current candidate. Never invoke coefficient decoding or Pillow here.

- [ ] **Step 4: Run JPEG parser tests**

Run: `conda run -n py310 python -m pytest tests/formats/jpeg/test_parse_detect.py -q --timeout=60`

Expected: PASS.

- [ ] **Step 5: Commit entropy discovery**

```powershell
git add src/recover_tool/formats/jpeg/parse.py tests/formats/jpeg/test_parse_detect.py
git commit -m "feat: discover bounded JPEG entropy regions"
```

### Task 3: Derive dimensions and synthesize only executable header topologies

**Files:**
- Modify: `src/recover_tool/formats/jpeg/repair.py:1-900`
- Test: `tests/formats/jpeg/test_hard_recovery.py`

**Consumes:** `parse_jpeg()`, `_parse_exif_app1()`, surviving DQT/DHT segments, `find_entropy_regions()`, and `JpegEntropyRegion`/`JpegDimensionEvidence`/`JpegHeaderTopology`.

**Produces:** At most three reparsable source-derived `DQT -> SOF -> DHT -> SOS -> entropy` candidates before coefficient recovery.

- [ ] **Step 1: Write failing dimension priority and topology validity tests**

```python
def test_exact_exif_dimension_is_the_only_first_choice() -> None:
    structure = parse_jpeg(jpeg_with_exif_and_thumbnail())
    entropy = find_entropy_regions(structure.source)[0]
    evidence = recover_dimension_evidence(structure.source, structure, entropy, limit=99)
    assert evidence[0].source == "exif_exact"
    assert (evidence[0].width, evidence[0].height) == (1920, 1080)
    assert len(evidence) <= 3

def test_topology_rejects_component_selector_mismatch() -> None:
    topology = invalid_selector_topology()
    assert build_topology_operations(topology, {}) == ()
```

- [ ] **Step 2: Run tests and confirm helpers do not exist**

Run: `conda run -n py310 python -m pytest tests/formats/jpeg/test_hard_recovery.py -q --timeout=60`

Expected: FAIL with missing topology/dimension helpers.

- [ ] **Step 3: Implement dimension evidence with fixed priority**

```python
def recover_dimension_evidence(
    data: bytes, structure: JpegStructure, entropy: JpegEntropyRegion, *, limit: int = 3
) -> tuple[JpegDimensionEvidence, ...]:
    # Return unique candidates in priority order and clamp output to three.
    ...
```

Use `_parse_exif_app1()` over valid APP1 segments. An exact pair must be `1..65535` and MCU compatible for a frame sampling hypothesis. For thumbnail ratio, derive `mcu_count` only after a test coefficient decode produces a whole count of MCUs; enumerate divisor pairs within a hard bound and retain only ratios exactly matching the thumbnail after reduction. For no Exif, derive dimensions only from complete decoded MCU rows and edge padding. If ambiguity remains, enumerate no more than three deterministic common aspect ratios (`4:3`, `3:2`, `16:9`) that fit the MCU count and maximum dimension 8192; mark source `bounded_mcu`. If dimensions cannot be tied to sampling/MCU geometry, return no evidence.

- [ ] **Step 4: Implement topology construction and reparse gate**

```python
def recover_header_topologies(data: bytes, structure: JpegStructure, *, limit: int = 3) -> tuple[JpegHeaderTopology, ...]:
    # Select one surviving/derived frame template, one scan template, one entropy region,
    # then emit no more than three component-compatible topology records.
    ...

def build_topology_operations(topology: JpegHeaderTopology, tables: Mapping[tuple[int, int], HuffmanTable]) -> tuple[PatchOp, ...]:
    # Insert headers immediately before topology.entropy.start, retaining source entropy byte range verbatim.
    ...
```

Choose a baseline frame only from surviving SOF component layouts or, if absent, the only standard 8-bit 3-component 4:2:0 layout compatible with surviving DQT selectors and an independently parsed Exif thumbnail; otherwise decline. Choose a sequential scan only when all frame component IDs can be assigned available/surviving DHT selector pairs. Emit a synthetic SOF/DHT/SOS as `PatchOp(INSERT, entropy.start, 0, ...)` and add SOI/EOI only when independently missing. Parse the patched data again and require exactly one valid frame/scan covering the untouched entropy region before proceeding. Do not treat a topology record as parsed source evidence.

Ensure `generate_hard_jpeg_plans()` calls this stage *before* its current `if not frames or not scans: return ()` path. Reparse each candidate, then hand it to existing hard repair. Keep the final combined list globally capped at three, deduplicated by output bytes and ordered by evidence source, original entropy preservation, fewer assumptions, then patch cost.

- [ ] **Step 5: Run topology recovery tests**

Run: `conda run -n py310 python -m pytest tests/formats/jpeg/test_hard_recovery.py -q --timeout=60`

Expected: PASS for header-deletion fixtures without calling Pillow during plan generation.

- [ ] **Step 6: Commit topology solver**

```powershell
git add src/recover_tool/formats/jpeg/repair.py tests/formats/jpeg/test_hard_recovery.py
git commit -m "feat: reconstruct bounded JPEG header topologies"
```

### Task 4: Make DHT provenance explicit and prove complete coefficient decoding

**Files:**
- Modify: `src/recover_tool/formats/jpeg/repair.py`
- Modify: `src/recover_tool/formats/jpeg/coefficients.py`
- Test: `tests/formats/jpeg/test_hard_recovery.py`
- Test: `tests/formats/jpeg/test_repair_validate.py`

**Consumes:** Parsed/synthetic `JpegFrame`/`JpegScan`, existing Huffman parser/decoder, and topology candidates.

**Produces:** Deterministic selector-compatible DHT configurations with no byte-frequency inference and a clear complete/partial coefficient result.

- [ ] **Step 1: Write failing DHT provenance tests**

```python
def test_same_selector_dht_survivor_precedes_compatible_selector() -> None:
    configs = select_huffman_configurations(structure_with_two_dht_sources(), scan, frame)
    assert configs[0][(0, 0)] == same_selector_table

def test_annex_k_is_only_retained_after_complete_decode() -> None:
    configs = select_huffman_configurations(structure_missing_dht(), scan, frame)
    assert all(config[(0, 0)] != ANNEX_K_DC_LUMA for config in configs[:-1])
    assert not generate_hard_jpeg_plans(partial_annex_k_decode(), parse_jpeg(partial_annex_k_decode()))
```

- [ ] **Step 2: Run tests and verify current implicit selection is insufficient**

Run: `conda run -n py310 python -m pytest tests/formats/jpeg/test_hard_recovery.py tests/formats/jpeg/test_repair_validate.py -q --timeout=60`

Expected: FAIL until table selection is explicit and complete-decode gating is applied.

- [ ] **Step 3: Factor explicit configurations and decode proof**

```python
def select_huffman_configurations(
    structure: JpegStructure, scan: JpegScan, frame: JpegFrame, *, limit: int = 64
) -> tuple[dict[tuple[int, int], HuffmanTable], ...]:
    # Enumerate selector maps in provenance order; never inspect entropy byte frequency.
    ...
```

For each scan selector `(class, id)`: first use the last valid surviving DHT definition with exactly that key; then compatible valid definitions for another selector only when that scan component mapping and DHT class agree; append Annex K only for 8-bit baseline sequential candidates and only after a test decode consumes all expected MCU blocks and ends cleanly. Prune combinations above 64 before decoding and deduplicate maps by table definitions. A configuration that decodes only a prefix is not a full-topology candidate and cannot outrank a later full configuration.

Refactor existing `_HuffmanCandidate` code rather than duplicating Huffman parse logic. Expose decoder outcome fields/metrics `expected_mcus`, `decoded_mcus`, `complete`, and `first_error_offset`; do not substitute zero/neutral blocks to make a decode appear complete.

- [ ] **Step 4: Run DHT and validation tests**

Run: `conda run -n py310 python -m pytest tests/formats/jpeg/test_hard_recovery.py tests/formats/jpeg/test_repair_validate.py -q --timeout=60`

Expected: PASS.

- [ ] **Step 5: Commit DHT proof semantics**

```powershell
git add src/recover_tool/formats/jpeg/repair.py src/recover_tool/formats/jpeg/coefficients.py tests/formats/jpeg/test_hard_recovery.py tests/formats/jpeg/test_repair_validate.py
git commit -m "fix: require provenance-backed JPEG Huffman recovery"
```

### Task 5: Recover verified restart intervals and decline unverifiable suffixes

**Files:**
- Modify: `src/recover_tool/formats/jpeg/coefficients.py`
- Modify: `src/recover_tool/formats/jpeg/repair.py`
- Modify: `src/recover_tool/formats/jpeg/validate.py`
- Test: `tests/formats/jpeg/test_hard_recovery.py`
- Test: `tests/formats/jpeg/test_repair_validate.py`

**Consumes:** `select_huffman_configurations()`, existing `decode_scan_coefficients()`, `encode_scan_coefficients()`, RST parsing, and topology candidates.

**Produces:** RST-aware verified MCU preservation metrics and strict no-RST non-invention behavior.

- [ ] **Step 1: Write failing interval tests**

```python
def test_restart_recovery_resumes_after_next_verified_rst() -> None:
    source = jpeg_with_restart_markers()
    damaged = delete_restart_interval(source, interval=1)
    plan = choose_rst_plan(generate_hard_jpeg_plans(damaged, parse_jpeg(damaged)))
    repaired = apply_patch_plan(damaged, plan)
    metrics = validate_jpeg_bytes(repaired).metrics
    assert metrics["preserved_mcus"] > 0
    assert metrics["verified_post_restart_mcus"] > 0
    assert metrics["synthetic_mcus"] == 0

def test_no_restart_deletion_never_publishes_full_size_invented_suffix() -> None:
    damaged = delete_entropy_middle(jpeg_without_restart_markers())
    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
    assert all("synthetic_mcus" not in plan.assumptions for plan in plans)
    assert all(not is_full_size_suffix_invention(plan, damaged) for plan in plans)
```

- [ ] **Step 2: Run tests and verify current fallback behavior fails**

Run: `conda run -n py310 python -m pytest tests/formats/jpeg/test_hard_recovery.py tests/formats/jpeg/test_repair_validate.py -q --timeout=60`

Expected: FAIL because existing encoding can fill unavailable MCU suffixes.

- [ ] **Step 3: Implement interval-aware coefficient recovery**

```python
def recover_entropy_intervals(
    scan_bytes: bytes,
    frame: JpegFrame,
    scan: JpegScan,
    huffman_tables: Mapping[tuple[int, int], HuffmanTable],
    restart_interval: int | None,
    *,
    prior_grid: CoefficientGrid | None = None,
) -> CoefficientGrid:
    """Return only decoded MCU coefficients and interval provenance."""
```

With RST, split only on correctly sequenced `FF D0..D7` outside `FF 00`, reset DC predictors at each verified boundary, retain intervals that fully decode to the restart interval's expected MCU count, and resume at a later verified boundary after a failed interval. The output coefficient structure must distinguish verified intervals from absent intervals; do not fill absent values.

Without RST, retain only a contiguous prefix ending at the last complete MCU. Do not emit a full-size reconstruction. Permit a cropped candidate only when the prefix contains an integer number of full MCU rows, the crop dimensions are derived from the original frame's sampling geometry, and re-encoding those verified coefficients produces a strictly loadable crop. Record an explicit `coefficient_prefix_crop` assumption and `preserved_mcus`/`discarded_mcus` metrics. If those conditions fail, emit no plan.

Every byte replacement used for coefficient recovery must flow through `encode_scan_coefficients()` over verified grids. Monkeypatch `PIL.Image.open`/`Image.save` in planning tests so any pixel-domain codec call fails immediately.

- [ ] **Step 4: Add validation/audit metrics and run tests**

Add these exact numeric metrics when a coefficient plan is validated: `expected_mcus`, `decoded_mcus`, `preserved_mcus`, `verified_post_restart_mcus`, `discarded_mcus`, `entropy_preservation`, and `synthetic_mcus` (always `0` for publishable plans). Continue treating strict Pillow load as a final validator, never as evidence for source reconstruction.

Run: `conda run -n py310 python -m pytest tests/formats/jpeg/test_hard_recovery.py tests/formats/jpeg/test_repair_validate.py -q --timeout=60`

Expected: PASS.

- [ ] **Step 5: Commit interval recovery**

```powershell
git add src/recover_tool/formats/jpeg/coefficients.py src/recover_tool/formats/jpeg/repair.py src/recover_tool/formats/jpeg/validate.py tests/formats/jpeg/test_hard_recovery.py tests/formats/jpeg/test_repair_validate.py
git commit -m "feat: preserve verified JPEG restart intervals only"
```

### Task 6: Integrate audit provenance and anti-leakage checks

**Files:**
- Modify: `src/recover_tool/pipeline.py`
- Modify: `tests/evaluation/test_runtime_isolation.py`
- Modify: `tests/integration/test_pipeline_cli.py`

**Consumes:** Completed P2 plan assumptions/validator metrics and P0 artifact flow.

**Produces:** Auditable JPEG topology evidence and verified artifact publication without reference leakage.

- [ ] **Step 1: Write failing audit/isolation tests**

```python
def test_jpeg_topology_audit_records_evidence_without_reference_data(tmp_path: Path) -> None:
    source = tmp_path / "renamed-input.bin"
    source.write_bytes(delete_segments(baseline_jpeg(), markers=(0xC0, 0xC4, 0xDA)))
    outcome = recover_one(source, tmp_path / "out", RecoveryConfig(per_file_seconds=30))
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))
    assert all("reference" not in json.dumps(item).lower() for item in audit["candidates"])
    assert any("exif" in assumption or "mcu" in assumption for item in audit["candidates"] for assumption in item["plan"]["assumptions"])

def test_jpeg_runtime_plan_is_unchanged_after_rename_and_reference_read_denial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Use identical bytes under two names and a blocked reference directory.
    ...
```

- [ ] **Step 2: Run tests and verify current audits lack the asserted topology fields**

Run: `conda run -n py310 python -m pytest tests/evaluation/test_runtime_isolation.py tests/integration/test_pipeline_cli.py -q`

Expected: FAIL until topology assumptions/metrics reach audit records.

- [ ] **Step 3: Preserve plan provenance in the existing audit schema**

Do not create a JPEG-specific runtime side channel. Use existing `PatchPlan.assumptions`, `PatchPlan.source_preservation`, and `ValidationResult.metrics`; add only deterministic summaries such as `entropy_region`, `dimension_source`, and coefficient counters to the plan assumptions/metrics. The P0 JPEG artifact branch may publish an existing valid JPEG container after validation but must never save/recompress pixels. Ensure candidate filenames in audits remain stable temporary basenames.

- [ ] **Step 4: Run integration/isolation tests**

Run: `conda run -n py310 python -m pytest tests/evaluation/test_runtime_isolation.py tests/integration/test_pipeline_cli.py -q`

Expected: PASS.

- [ ] **Step 5: Commit audit provenance**

```powershell
git add src/recover_tool/pipeline.py tests/evaluation/test_runtime_isolation.py tests/integration/test_pipeline_cli.py
git commit -m "feat: audit JPEG topology recovery evidence"
```

### Task 7: Verify P2 and measure training results without overclaiming

**Files:**
- Create: `.artifacts/p2-gate.json` locally only; do not commit generated reports.
- Modify: `README.md` or `README.txt` only if a new JPEG limitation/output field needs documentation.

**Consumes:** P0 official-style gate and all P2 recovery behavior.

**Produces:** Fresh test/gate evidence and an explicit list of information-theoretic residual cases, if any.

- [ ] **Step 1: Run focused JPEG unit suites**

Run:

```powershell
$env:PYTHONPATH='src;.'
conda run -n py310 python -m pytest tests/formats/jpeg/test_parse_detect.py tests/formats/jpeg/test_hard_recovery.py tests/formats/jpeg/test_repair_validate.py -q --timeout=60
```

Expected: PASS with all topology candidates bounded to three and no pixel-domain encode calls during planning.

- [ ] **Step 2: Run full runtime isolation and regression suites**

Run:

```powershell
$env:PYTHONPATH='src;.'
conda run -n py310 python -m pytest tests/evaluation/test_runtime_isolation.py tests/integration/test_pipeline_cli.py tests/integration/test_training_dataset.py -q --timeout=60
conda run -n py310 python -m pytest -q --timeout=60
```

Expected: PASS.

- [ ] **Step 3: Run the development-only official-style gate**

Run:

```powershell
$env:PYTHONPATH='src;.'
conda run -n py310 python -m recover_tool.evaluation.gate --root '.\赛前训练数据集' --report '.\.artifacts\p2-gate.json'
```

Expected: Report separates type, repair, text, image, composite content, and per-sample failure causes. Do not treat a byte-exact count as the content score.

- [ ] **Step 4: Classify any remaining hard JPEG failures by evidence loss**

Allowed categories: no independently supported dimensions, no recoverable DHT, no RST after entropy deletion, incomplete MCU rows preventing crop, or validator rejection. Do not turn those categories into filename/sample-specific rules.

- [ ] **Step 5: Commit documentation only if changed**

```powershell
git add README.md README.txt
git commit -m "docs: document JPEG evidence and recovery limits"
```

## Plan Self-Review

**Spec coverage:** Bounded header topology, EXIF/thumbnail/MCU dimensions, and DHT provenance are covered by Tasks 1-4. Entropy stuffing semantics and RST/no-RST interval handling are covered by Tasks 2 and 5. Pixel-domain re-encoding prohibition, validation, audit provenance, runtime isolation, candidate cap, and development scoring verification are covered by Tasks 3, 5, 6, and 7.

**Placeholder scan:** Every repair branch has a stated source evidence requirement, upper bound, rejection behavior, test fixture, and validation command. No plan uses reference data, byte-frequency DHT guessing, unbounded dimensions, or a neutral suffix fill.

**Type consistency:** All JPEG model types and helper signatures are introduced before the repair/coefficients/pipeline tasks that consume them; validator metrics use the same names throughout.
