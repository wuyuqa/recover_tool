# PDF Object Resynchronization and Source-Only Extraction Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Recover independently bounded PDF objects after damaged streams, close surviving page dependency graphs into a canonical loadable PDF, and extract source-verified text/image artifacts even when no container can be safely published.

**Architecture:** Preserve the normal tokenizer/parser as the first pass, then run a bounded source-level resynchronizer only after evidence of an opaque or malformed stream. Accepted orphan objects join the existing object graph with explicit provenance, so the current page closure and canonical serializer can use one consistent graph. A separate runtime extractor consumes only source bytes plus `PdfGraph`; it never uses pypdf as a reconstruction oracle or accesses training reference material.

**Tech Stack:** Python 3.11-compatible stdlib, existing internal PDF tokenizer/parser/serializer, pypdf/pikepdf/PDFium validators, pytest; CPU-only and offline.

## Global Constraints

- Runtime code must accept only input bytes and parser-derived structures; it must not import `recover_tool.evaluation`, read `reference`, use filenames/sample IDs/hashes as rules, or access the network.
- Resynchronization is bounded to 16 MiB, at most 512 candidate headers, at most 256 accepted orphan objects, and at most 1 MiB per candidate object.
- An orphan object is accepted only when its lexical `N G obj` anchor, dictionary/value closure, stream boundary (if present), and `endobj` are independently verified; bytes in confirmed valid streams or strings must never be considered anchors.
- Preserve original selected stream bytes exactly. Do not decompress/recompress image or content streams merely to construct output.
- Include only pages whose `MediaBox`, `Contents`, resources, and transitive selected dependencies are all source-derived, serializable, and visibly nonempty.
- Artifact extraction may succeed when container reconstruction fails; unknown/ambiguous streams must be skipped with audit warnings rather than guessed.
- Normal parsing behavior and existing valid PDFs must not regress.

---

## File Structure

- Modify `src/recover_tool/formats/pdf/model.py`: add explicit orphan provenance to physical objects and graph-level orphan visibility with backward-compatible defaults.
- Modify `src/recover_tool/formats/pdf/tokenize.py`: provide a private bounded-window tokenizer/rebaser for source-level resynchronization.
- Modify `src/recover_tool/formats/pdf/parse.py`: discover high-confidence orphan objects beyond damaged opaque tails and recompute graph bookkeeping after merge.
- Modify `src/recover_tool/formats/pdf/repair.py`: treat verified orphan objects as eligible physical objects, enforce dependency closure, and annotate canonical plans.
- Modify `src/recover_tool/formats/pdf/serialize.py`: keep one unambiguous generation per object number and preserve stream source bytes verbatim.
- Create `src/recover_tool/formats/pdf/extract.py`: source-only text/image extraction with structured provenance/warnings.
- Modify `src/recover_tool/formats/pdf/validate.py`: expose orphan/resynchronized structural diagnostics without weakening independent validators.
- Modify `src/recover_tool/pipeline.py`: invoke `extract_pdf_artifacts()` using the parsed graph and publish artifacts through the P0 artifact interface.
- Modify `tests/formats/pdf/test_parse_detect.py`, `tests/formats/pdf/test_repair_validate.py`, `tests/evaluation/test_runtime_isolation.py`, and `tests/integration/test_pipeline_cli.py`; create `tests/formats/pdf/test_extract.py`.

## Interfaces

```python
# src/recover_tool/formats/pdf/model.py
@dataclass(frozen=True, slots=True)
class PdfObject:
    # existing fields ...
    orphan: bool = False

@dataclass(frozen=True, slots=True)
class PdfGraph:
    # existing fields ...
    orphan_objects: tuple[PdfObject, ...] = ()

# src/recover_tool/formats/pdf/parse.py
def _resynchronize_orphan_objects(
    data: bytes,
    tokens: tuple[PdfToken, ...],
    known: tuple[PdfObject, ...],
    issues: list[DamageIssue],
) -> tuple[PdfObject, ...]: ...

# src/recover_tool/formats/pdf/extract.py
@dataclass(frozen=True, slots=True)
class PdfExtraction:
    text: str
    images: tuple[RecoveredArtifact, ...]
    warnings: tuple[str, ...]

def extract_pdf_artifacts(data: bytes, graph: PdfGraph) -> RecoveredArtifacts: ...

# src/recover_tool/formats/pdf/repair.py
def _physical_objects(graph: PdfGraph) -> dict[tuple[int, int], PdfObject]: ...
```

### Task 1: Add orphan provenance and parser regression tests

**Files:**
- Modify: `src/recover_tool/formats/pdf/model.py:1-98`
- Modify: `tests/formats/pdf/test_parse_detect.py`
- Test: `tests/core/test_model.py`

**Consumes:** Existing `PdfObject`, `PdfGraph`, `parse_pdf()`, and synthetic PDF builders.

**Produces:** Backward-compatible object/graph types and a concrete failing test corpus for the resynchronizer.

- [ ] **Step 1: Write failing object-resynchronization tests**

```python
def test_parse_resynchronizes_contents_after_bad_preceding_stream() -> None:
    source = (
        b"%PDF-1.7\n1 0 obj\n<< /Type /Page /MediaBox [0 0 72 72] /Contents 4 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Length 999 >>\nstream\nunterminated\n"
        b"4 0 obj\n<< /Length 28 >>\nstream\nBT /F1 12 Tf (Recovered) Tj ET\nendstream\nendobj\n"
    )
    graph = parse_pdf(source)
    content = next(obj for obj in graph.objects if (obj.number, obj.generation) == (4, 0))
    assert content.orphan
    assert content.stream is not None and content.stream.valid
    assert content in graph.orphan_objects

@pytest.mark.parametrize("insert", [b"(99 0 obj)", b"<39392030206f626a3e>", b"stream\n99 0 obj\nendstream"])
def test_resync_rejects_object_headers_inside_confirmed_lexical_regions(insert: bytes) -> None:
    graph = parse_pdf(valid_pdf_with_literal_or_stream(insert))
    assert not any(obj.orphan and obj.number == 99 for obj in graph.objects)
```

Add bound tests: more than 512 syntactic anchors produces `pdf.orphan_candidate_bound`; a 2 MiB candidate produces no orphan; an unclosed dictionary or stream with uncertain boundary produces no orphan. Extend the existing arbitrary-byte property test to assert at most 256 orphans and all orphan offsets satisfy `0 <= offset < end_offset <= len(source)`.

- [ ] **Step 2: Run tests and verify failure**

Run: `conda run -n py310 python -m pytest tests/formats/pdf/test_parse_detect.py tests/core/test_model.py -q`

Expected: FAIL because parsed objects lack `orphan` and no post-stream resync exists.

- [ ] **Step 3: Add defaulted provenance fields**

```python
@dataclass(frozen=True, slots=True)
class PdfObject:
    # retain all current fields and ordering
    orphan: bool = False

@dataclass(frozen=True, slots=True)
class PdfGraph:
    # retain all current required fields
    orphan_objects: tuple[PdfObject, ...] = ()
```

Keep fields at the end so existing positional construction remains valid. Normal parse results must pass `orphan_objects=()` explicitly or use the default.

- [ ] **Step 4: Run focused tests after the model-only change**

Run: `conda run -n py310 python -m pytest tests/core/test_model.py tests/formats/pdf/test_parse_detect.py -q`

Expected: Parser resync tests still fail; legacy model tests pass.

- [ ] **Step 5: Commit model and red tests**

```powershell
git add src/recover_tool/formats/pdf/model.py tests/formats/pdf/test_parse_detect.py tests/core/test_model.py
git commit -m "test: define PDF orphan object recovery cases"
```

### Task 2: Implement bounded source-byte object resynchronization

**Files:**
- Modify: `src/recover_tool/formats/pdf/tokenize.py`
- Modify: `src/recover_tool/formats/pdf/parse.py:1-480`
- Test: `tests/formats/pdf/test_parse_detect.py`

**Consumes:** Existing token kinds, parser helpers, `DamageIssue`, and `PdfObject` constructors.

**Produces:** High-confidence orphan objects merged into `PdfGraph.objects` with re-derived reference/xref/dangling diagnostics.

- [ ] **Step 1: Write a failing bounded-window tokenizer test**

```python
def test_window_tokenizer_rebases_offsets_without_scanning_outside_window() -> None:
    data = b"prefix 4 0 obj << /Type /X >> endobj suffix"
    tokens = _tokenize_pdf_window(data, 7, len(data) - 7)
    assert tokens[0].offset == 7
    assert all(7 <= token.offset < token.end_offset <= len(data) - 7 for token in tokens)
```

- [ ] **Step 2: Run it to verify the helper is absent**

Run: `conda run -n py310 python -m pytest tests/formats/pdf/test_parse_detect.py -q`

Expected: FAIL with missing `_tokenize_pdf_window` or no orphan object recovery.

- [ ] **Step 3: Implement tokenizer/recovery helpers with fixed limits**

Add these constants in `parse.py`:

```python
_MAX_RESYNC_SCAN = 16 * 1024 * 1024
_MAX_RESYNC_CANDIDATES = 512
_MAX_ORPHAN_OBJECTS = 256
_MAX_RESYNC_OBJECT_BYTES = 1 * 1024 * 1024
```

Implement these exact signatures:

```python
def _tokenize_pdf_window(data: bytes, start: int, end: int) -> tuple[PdfToken, ...]: ...

def _confirmed_opaque_ranges(tokens: tuple[PdfToken, ...]) -> tuple[tuple[int, int], ...]: ...

def _resync_candidate_offsets(
    data: bytes, *, start: int, stop: int, excluded: tuple[tuple[int, int], ...], issues: list[DamageIssue]
) -> tuple[int, ...]: ...

def _parse_resynchronized_object(
    data: bytes, offset: int, *, stop: int, issues: list[DamageIssue]
) -> PdfObject | None: ...

def _resynchronize_orphan_objects(
    data: bytes, tokens: tuple[PdfToken, ...], known: tuple[PdfObject, ...], issues: list[DamageIssue]
) -> tuple[PdfObject, ...]: ...
```

Algorithm requirements:

1. Trigger only when normal parsing has an opaque/unmatched stream, unclosed object, or a parser issue that identifies a tail start.
2. Scan only source bytes after the earliest damage point and before `min(len(data), start + _MAX_RESYNC_SCAN)`.
3. Recognize `N G obj` only with whitespace/delimiter boundaries, `1 <= N <= 100000`, and `0 <= G <= 65534`.
4. Exclude anchors in confirmed `STREAM_DATA`, `STRING`, `HEX_STRING`, normal object ranges, or previously accepted orphan ranges.
5. Parse a window no larger than `_MAX_RESYNC_OBJECT_BYTES`. Accept a non-stream object only with closed parsed value plus lexical-boundary `endobj`. Accept a stream only if direct `/Length` exactly lands on `endstream` or an unambiguous bounded `endstream` followed by `endobj`; never accept a stream by finding an arbitrary later `endobj`.
6. Reject duplicate `(number, generation)` keys and anchors whose objects overlap a normal physical object.
7. Mark accepted objects `orphan=True`; append an `orphan_resynchronized` issue with BOUNDED precision and a single source offset. At limits append a bounded issue and stop scanning.
8. After merge, recompute references, streams, duplicate keys, dangling references, and xref match diagnostics using the same helpers currently used after object-stream expansion.

- [ ] **Step 4: Run parser suite**

Run: `conda run -n py310 python -m pytest tests/formats/pdf/test_parse_detect.py -q`

Expected: PASS, including false-positive and bounds tests.

- [ ] **Step 5: Commit parser resynchronization**

```powershell
git add src/recover_tool/formats/pdf/tokenize.py src/recover_tool/formats/pdf/parse.py tests/formats/pdf/test_parse_detect.py
git commit -m "feat: resynchronize bounded PDF orphan objects"
```

### Task 3: Close pages over verified orphan dependencies and serialize safely

**Files:**
- Modify: `src/recover_tool/formats/pdf/repair.py:614-730`
- Modify: `src/recover_tool/formats/pdf/serialize.py:1-170`
- Modify: `src/recover_tool/formats/pdf/validate.py`
- Test: `tests/formats/pdf/test_repair_validate.py`

**Consumes:** Merged `PdfGraph.objects`, `canonical_object_from_source()`, and existing content rendering evidence logic.

**Produces:** Canonical PDFs containing valid orphan `Contents`, Resources, Font, and XObject dependencies exactly once.

- [ ] **Step 1: Write failing page-closure and rendering tests**

```python
def test_orphan_contents_after_bad_stream_reconstructs_and_renders(tmp_path: Path) -> None:
    source = page_with_orphan_contents_after_bad_stream()
    graph = parse_pdf(source)
    plan = next(plan for plan in generate_pdf_plans(source, graph) if plan.name == "canonical_pdf_reconstruction")
    repaired = apply_patch_plan(source, plan)
    path = tmp_path / "recovered.pdf"
    path.write_bytes(repaired)
    result = validate_pdf(path)
    assert result.loadable
    assert result.metrics["rendered_nonblank_pages"] == 1
    assert b"BT /F1 12 Tf (Recovered) Tj ET" in repaired

def test_page_is_excluded_when_orphan_dependency_is_ambiguous() -> None:
    graph = parse_pdf(page_with_ambiguous_orphan_resource())
    assert not any(plan.name == "canonical_pdf_reconstruction" for plan in generate_pdf_plans(graph.source, graph))
```

Also test orphan Resources -> Font/XObject transitive closure; deterministic repeated planning; exact `/Length`, xref and `/Root`; and collision behavior where normal and orphan objects have a same object number but different generations.

- [ ] **Step 2: Run repair tests and verify failure**

Run: `conda run -n py310 python -m pytest tests/formats/pdf/test_repair_validate.py -q`

Expected: FAIL because `_physical_objects()` does not yet define an orphan collision policy.

- [ ] **Step 3: Implement one physical-object selection policy**

```python
def _physical_objects(graph: PdfGraph) -> dict[tuple[int, int], PdfObject]:
    """Return one serializable standalone object per (number, generation) key."""
    candidates = [obj for obj in graph.objects if obj.standalone and _safe_object_range(obj, graph)]
    # Prefer a matching in-use xref object; otherwise prefer the latest source offset.
    ...
```

Keep orphan objects eligible only after all bounds/stream checks from Task 2. In `_dependency_closure`, reject a selected dependency when it is non-standalone, invalid-stream, outside source ranges, a duplicate physical generation, or causes canonical number ambiguity. Before `serialize_canonical()`, collapse candidates to exactly one object per object number; choose the matching xref generation when available, otherwise the highest generation then highest source offset. If two required dependencies would choose different generations for the same number, discard that page. Add `"resynchronized orphan objects have independently verified source boundaries"` to canonical plan assumptions when any selected object has `orphan=True`.

`canonical_object_from_source()` continues to copy `graph.source[obj.stream.data_offset:obj.stream.data_end_offset]` verbatim and overrides only `/Length`; it must reject invalid or out-of-range streams. Add metrics `orphan_object_count` and `resynchronized_page_count` to final validation/audit records without relaxing existing pikepdf, pypdf, PDFium, nonblank-page, and dangling-reference gates.

- [ ] **Step 4: Run PDF repair validation tests**

Run: `conda run -n py310 python -m pytest tests/formats/pdf/test_repair_validate.py -q --timeout=60`

Expected: PASS.

- [ ] **Step 5: Commit page closure and serializer safety**

```powershell
git add src/recover_tool/formats/pdf/repair.py src/recover_tool/formats/pdf/serialize.py src/recover_tool/formats/pdf/validate.py tests/formats/pdf/test_repair_validate.py
git commit -m "feat: reconstruct PDF pages from verified orphan objects"
```

### Task 4: Add source-only PDF text/image extraction

**Files:**
- Create: `src/recover_tool/formats/pdf/extract.py`
- Modify: `src/recover_tool/formats/pdf/repair.py` only to expose/reuse a bounded content token parser if needed
- Create: `tests/formats/pdf/test_extract.py`
- Modify: `tests/evaluation/test_runtime_isolation.py`

**Consumes:** `PdfGraph`, verified streams, `_page_candidate()` eligibility, P0 `RecoveredArtifact`/`RecoveredArtifacts`.

**Produces:** Text and JPEG artifacts even if canonical PDF planning yields no container candidate.

- [ ] **Step 1: Write failing extractor tests**

```python
def test_extract_pdf_text_from_verified_page_content() -> None:
    source = pdf_with_text_literal_and_hex_strings()
    artifacts = extract_pdf_artifacts(source, parse_pdf(source))
    assert "Hello" in artifacts.text
    assert "World" in artifacts.text

def test_extract_pdf_jpeg_xobject_without_publishable_container() -> None:
    source = damaged_pdf_with_verified_jpeg_xobject()
    artifacts = extract_pdf_artifacts(source, parse_pdf(source))
    assert artifacts.images[0].data.startswith(b"\xff\xd8")
    assert artifacts.images[0].data.endswith(b"\xff\xd9")
    assert artifacts.images[0].source_ranges

def test_unknown_filter_or_ambiguous_stream_is_skipped_not_guessed() -> None:
    artifacts = extract_pdf_artifacts(pdf_with_unknown_image_filter(), parse_pdf(pdf_with_unknown_image_filter()))
    assert artifacts.images == ()
    assert any("unsupported_image_filter" in warning for warning in artifacts.warnings)
```

- [ ] **Step 2: Run extractor tests and verify failure**

Run: `conda run -n py310 python -m pytest tests/formats/pdf/test_extract.py tests/evaluation/test_runtime_isolation.py -q`

Expected: FAIL because the extractor module is absent.

- [ ] **Step 3: Implement source-derived extraction**

```python
def extract_pdf_artifacts(data: bytes, graph: PdfGraph) -> RecoveredArtifacts:
    physical = _physical_objects(graph)
    eligible_pages = _eligible_pages(graph, physical)
    text = _extract_text_from_contents(eligible_pages, physical)
    images = _extract_images(eligible_pages, physical, data)
    return RecoveredArtifacts(text, tuple(images), tuple(warnings))
```

Extract text only from decoded content streams attached to eligible pages. Reuse the existing bounded `_tokenize_content()` grammar: accept literal strings and hex strings consumed by `Tj`, `'`, `"`, or `TJ` inside a valid text object with a usable font. Decode PDF escapes locally; do not call `PdfReader` to discover content. For images, include raw XObject bytes only when `/Subtype /Image`, valid stream bounds, `/Filter /DCTDecode` (or no filter with JPEG SOI/EOI), dimensions `> 0`, and JPEG bytes pass a strict buffer check. Preserve raw source bytes, deduplicate by byte digest, cap 16 images/64 MiB, and record source ranges. No reference path or repaired output path is an input.

Extend the dynamic isolation test to monkeypatch a `reference` directory read and verify parsing, planning, and extraction still work from supplied bytes. Also assert static runtime import isolation remains green.

- [ ] **Step 4: Run extraction and isolation tests**

Run: `conda run -n py310 python -m pytest tests/formats/pdf/test_extract.py tests/evaluation/test_runtime_isolation.py -q`

Expected: PASS.

- [ ] **Step 5: Commit PDF extraction**

```powershell
git add src/recover_tool/formats/pdf/extract.py src/recover_tool/formats/pdf/repair.py tests/formats/pdf/test_extract.py tests/evaluation/test_runtime_isolation.py
git commit -m "feat: extract verified PDF text and JPEG artifacts"
```

### Task 5: Connect PDF artifacts to the recovery pipeline

**Files:**
- Modify: `src/recover_tool/pipeline.py:322-833`
- Modify: `tests/integration/test_pipeline_cli.py`
- Modify: `tests/integration/test_training_dataset.py`

**Consumes:** P0 artifact dispatcher/publisher and `extract_pdf_artifacts()`.

**Produces:** Published `.txt`/`-N.jpg` PDF artifacts and audit metadata even if `generate_pdf_plans()` returns no canonical output.

- [ ] **Step 1: Write failing pipeline tests**

```python
def test_pipeline_publishes_pdf_artifacts_when_container_reconstruction_is_declined(tmp_path: Path) -> None:
    source = tmp_path / "damaged"
    source.write_bytes(damaged_pdf_with_verified_jpeg_xobject())
    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))
    assert outcome.output_path is None
    assert [path.name for path in outcome.artifact_paths] == ["damaged-1.jpg"]
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))
    assert audit["artifacts"][0]["source_ranges"]
```

- [ ] **Step 2: Run test and verify failure**

Run: `conda run -n py310 python -m pytest tests/integration/test_pipeline_cli.py -q`

Expected: FAIL until the P0 dispatcher imports the new extractor.

- [ ] **Step 3: Add the PDF dispatcher branch and retain container independence**

Replace the temporary no-op PDF branch from P0 with:

```python
if file_type is FileType.PDF:
    return extract_pdf_artifacts(data, structure)
```

Do not condition the call on candidate success. Preserve per-file deadline accounting, staged publication, audit progress updates, and source naming reservation behavior.

- [ ] **Step 4: Run integration and PDF suites**

Run: `conda run -n py310 python -m pytest tests/formats/pdf tests/integration/test_pipeline_cli.py tests/integration/test_training_dataset.py -q --timeout=60`

Expected: PASS.

- [ ] **Step 5: Commit pipeline integration**

```powershell
git add src/recover_tool/pipeline.py tests/integration/test_pipeline_cli.py tests/integration/test_training_dataset.py
git commit -m "feat: publish source-derived PDF artifacts"
```

### Task 6: Verify P1 and measure the training improvement

**Files:**
- Create: `.artifacts/p1-gate.json` locally only; do not commit generated reports.
- Modify: `README.md` or `README.txt` only if the artifact output contract needs clarification.

**Consumes:** P0 official-style gate and all P1 behavior.

**Produces:** Evidence that runtime isolation, parser bounds, and development scoring remain correct.

- [ ] **Step 1: Run bounded parser/repair/extraction suites**

Run:

```powershell
$env:PYTHONPATH='src;.'
conda run -n py310 python -m pytest tests/formats/pdf/test_parse_detect.py tests/formats/pdf/test_repair_validate.py tests/formats/pdf/test_extract.py -q --timeout=60
```

Expected: PASS with no timeout and no test that expects reference access.

- [ ] **Step 2: Run runtime isolation and full test suite**

Run:

```powershell
$env:PYTHONPATH='src;.'
conda run -n py310 python -m pytest tests/evaluation/test_runtime_isolation.py tests/integration/test_pipeline_cli.py -q
conda run -n py310 python -m pytest -q --timeout=60
```

Expected: PASS.

- [ ] **Step 3: Run the development-only official-style gate**

Run:

```powershell
$env:PYTHONPATH='src;.'
conda run -n py310 python -m recover_tool.evaluation.gate --root '.\赛前训练数据集' --report '.\.artifacts\p1-gate.json'
```

Expected: Report lists per-sample PDF text/image changes and retains type/repair score accounting. Do not claim a target score unless this fresh report proves it.

- [ ] **Step 4: Review only aggregate causes of remaining failures**

Record categories such as `no renderable Page closure`, `unsupported image filter`, `ambiguous source stream`, or `validator rejection`; do not encode sample IDs into runtime behavior.

- [ ] **Step 5: Commit docs only if changed**

```powershell
git add README.md README.txt
git commit -m "docs: document PDF recovery artifact behavior"
```

## Plan Self-Review

**Spec coverage:** Object ledger/resynchronization is implemented in Tasks 1-2. Page closure, canonical reconstruction, xref, dependency checks, and unchanged stream bytes are covered by Task 3. Source-only extraction and container-independent publication are covered by Tasks 4-5. Bounds, isolation, validators, and development scoring verification are covered by Tasks 2, 4, and 6.

**Placeholder scan:** Every parser acceptance condition, byte/object cap, candidate rejection rule, and test command is explicit. No task relies on an unbounded `obj` search or a validator as a reconstruction oracle.

**Type consistency:** `PdfObject.orphan`, `PdfGraph.orphan_objects`, `_resynchronize_orphan_objects()`, `extract_pdf_artifacts()`, and the P0 artifact model are defined before their use in later tasks.
