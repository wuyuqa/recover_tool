# Official-Style Scoring, Artifact Publication, and EML MIME Recovery Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the development gate score the contest deliverables by their text/image payloads, publish those artifacts in normal recovery runs, and repair structurally damaged EML messages using source-only MIME evidence.

**Architecture:** Keep runtime recovery and development evaluation separate. Runtime will produce a `RecoveredArtifacts` value from source bytes and the selected (or independently verified) parse result, then atomically publish a repaired container plus text and JPEG artifacts. The evaluation package alone reads `reference` and implements the official-style weighted text/image score; EML planning will reparse virtual header interpretations and rank candidates by semantic gain and defect reduction rather than decoded bytes divided by total container bytes.

**Tech Stack:** Python 3.11-compatible stdlib (`email`, `base64`, `hashlib`, `dataclasses`, `pathlib`), existing Pillow/pypdf validators, pytest; CPU only and fully offline.

## Global Constraints

- Runtime modules under `src/recover_tool/` outside `evaluation/` must never import `recover_tool.evaluation`, read a `reference` path, use sample IDs, difficulty suffixes, filenames as rules, precomputed hashes, network services, or commercial repair APIs.
- Recovery inputs are bytes plus parser-derived structures only; renamed inputs must produce the same detection, plans, and artifacts.
- Emit no more than three source-evidenced repair candidates and publish a container only after the existing isolated validator accepts it.
- Extracted text and images are valid deliverables even when no safe container can be published; never synthesize deleted payload bytes.
- JPEG artifact bytes must be copied from verified source/container payloads, not pixel-domain re-encoded with Pillow/libjpeg.
- Preserve Windows-safe atomic publication and audit behavior already used by `pipeline.py`; do not overwrite user files.
- All added source files use ASCII except test payload literals where a non-ASCII byte sequence is essential.

---

## File Structure

- Modify `src/recover_tool/core/model.py`: add format-neutral immutable artifact records.
- Create `src/recover_tool/core/artifacts.py`: normalize, de-duplicate, bound, stage, and atomically publish text/JPEG artifacts without depending on a repair container.
- Modify `src/recover_tool/core/audit.py`: serialize artifact provenance and warnings in the existing deterministic audit JSON.
- Modify `src/recover_tool/core/candidates.py`: replace the decoded-byte-ratio hard rejection with semantic/structural evidence ranking.
- Modify `src/recover_tool/pipeline.py`: collect source-only artifacts for EML/PDF/JPEG, stage them, publish them with the selected container, and expose them in `RecoveryOutcome`/audit.
- Create `src/recover_tool/formats/eml/extract.py`: extract text and verified image attachments from an EML byte string and an `EmlStructure`.
- Modify `src/recover_tool/formats/eml/parse.py`: expose a bounded virtual-header interpretation used to detect a premature header/body separator.
- Modify `src/recover_tool/formats/eml/analysis.py`: report parser structural issues and virtual-header evidence as EML readability defects.
- Modify `src/recover_tool/formats/eml/repair.py`: build deterministic, reparse-validated generic MIME repairs and conservative rewrapped multipart candidates.
- Modify `src/recover_tool/formats/eml/validate.py`: expose semantic payload metrics used only for runtime candidate ranking.
- Create `src/recover_tool/formats/pdf/extract.py` in the later PDF plan, but reserve its `extract_pdf_artifacts(data, graph)` interface here so pipeline integration remains format-neutral.
- Modify `src/recover_tool/evaluation/gate.py`: score reference text/image artifacts with the official-style weighted content rule and report separate category scores.
- Modify `src/recover_tool/evaluation/corpus.py`: locate development-only reference materials and expose them through a typed corpus record.
- Modify `src/recover_tool/evaluation/metrics.py`: add deterministic text normalization, multi-artifact image matching, and weighted content aggregation.
- Modify `tests/core/test_model.py`, `tests/core/test_io_patches_audit.py`, `tests/integration/test_pipeline_cli.py`, `tests/evaluation/test_corpus_mutations_metrics.py`, `tests/evaluation/test_runtime_isolation.py`, `tests/formats/eml/test_parse_detect.py`, and `tests/formats/eml/test_repair_validate.py`; create `tests/formats/eml/test_extract.py`.

## Interfaces

```python
# src/recover_tool/core/model.py
@dataclass(frozen=True, slots=True)
class RecoveredArtifact:
    kind: str                 # "text" or "image"
    data: bytes
    media_type: str | None
    source_ranges: tuple[tuple[int, int], ...]
    warnings: tuple[str, ...] = ()

@dataclass(frozen=True, slots=True)
class RecoveredArtifacts:
    text: str
    images: tuple[RecoveredArtifact, ...]
    warnings: tuple[str, ...] = ()

# src/recover_tool/core/artifacts.py
def publish_artifacts_new(
    output_dir: Path, stem: str, artifacts: RecoveredArtifacts
) -> tuple[tuple[Path, ...], tuple[str, ...]]: ...

# src/recover_tool/formats/eml/extract.py
def extract_eml_artifacts(data: bytes, structure: EmlStructure) -> RecoveredArtifacts: ...

# src/recover_tool/formats/eml/parse.py
@dataclass(frozen=True, slots=True)
class EmlHeaderInterpretation:
    headers: tuple[HeaderField, ...]
    body_offset: int
    separator_offset: int | None
    merged_separator: bool
    evidence: tuple[str, ...]

def header_interpretations(data: bytes, *, limit: int = 2) -> tuple[EmlHeaderInterpretation, ...]: ...

# src/recover_tool/evaluation/metrics.py
def weighted_content_score(
    reference_text: str,
    candidate_text: str,
    reference_images: tuple[Path, ...],
    candidate_images: tuple[Path, ...],
) -> tuple[float, float, float, float]: ...
# Returns (combined, text_rate, image_rate, text_weight).
```

### Task 1: Add artifact data model and deterministic publication

**Files:**
- Modify: `src/recover_tool/core/model.py:1-84`
- Create: `src/recover_tool/core/artifacts.py`
- Modify: `src/recover_tool/core/audit.py`
- Test: `tests/core/test_model.py`
- Test: `tests/core/test_io_patches_audit.py`

**Consumes:** Existing `RecoveryOutcome`, `ValidationResult`, `atomic_move_new`, and audit serialization.

**Produces:** `RecoveredArtifact`, `RecoveredArtifacts`, `publish_artifacts_new()`, and a stable JSON artifact record used by pipeline tasks.

- [ ] **Step 1: Write failing model and publication tests**

```python
def test_artifact_publication_writes_text_and_numbered_jpegs_without_overwrite(tmp_path: Path) -> None:
    artifacts = RecoveredArtifacts(
        text="body text\n",
        images=(RecoveredArtifact("image", b"\xff\xd8x\xff\xd9", "image/jpeg", ((4, 9),)),),
    )
    (tmp_path / "mail.txt").write_text("existing", encoding="ascii")
    paths, warnings = publish_artifacts_new(tmp_path, "mail", artifacts)
    assert [path.name for path in paths] == ["mail-1.txt", "mail-1-1.jpg"]
    assert paths[0].read_text(encoding="utf-8") == "body text\n"
    assert paths[1].read_bytes() == b"\xff\xd8x\xff\xd9"
    assert warnings == ()

def test_audit_serializes_only_stable_artifact_names() -> None:
    payload = serialize_audit({"artifacts": [{"path": Path("candidate-0-1.jpg"), "kind": "image"}]})
    assert "candidate-0-1.jpg" in payload
    assert "recover-tool-" not in payload
```

- [ ] **Step 2: Run the focused tests and verify failure**

Run: `conda run -n py310 python -m pytest tests/core/test_model.py tests/core/test_io_patches_audit.py -q`

Expected: FAIL because artifact types and publisher do not exist.

- [ ] **Step 3: Implement the minimal immutable artifact model and publisher**

```python
def _artifact_filename(stem: str, ordinal: int, kind: str, image_index: int = 0) -> str:
    suffix = ".txt" if kind == "text" else ".jpg"
    marker = f"-{ordinal}" if ordinal else ""
    image_marker = f"-{image_index}" if kind == "image" else ""
    return f"{stem}{marker}{image_marker}{suffix}"

def publish_artifacts_new(output_dir: Path, stem: str, artifacts: RecoveredArtifacts) -> tuple[tuple[Path, ...], tuple[str, ...]]:
    # Stage UTF-8 text and verified JPEG bytes, reserve one common ordinal, then use atomic_move_new.
    ...
```

Implement these exact rules:

1. Omit an empty text artifact and images whose `kind != "image"`, empty data, non-JPEG media type, or source range is invalid.
2. Allocate one ordinal for the entire artifact group so collision handling keeps `.txt` and `-N.jpg` together.
3. UTF-8 encode text with `errors="replace"`; cap text to 4 MiB and each JPEG artifact to 64 MiB; return an explicit warning when a bound suppresses output.
4. Deduplicate images by `(data, media_type)` while preserving first-source order.
5. Make audit JSON convert `Path` objects to their basename only, following existing candidate path handling.

- [ ] **Step 4: Run focused tests and formatting checks**

Run: `conda run -n py310 python -m pytest tests/core/test_model.py tests/core/test_io_patches_audit.py -q`

Expected: PASS.

- [ ] **Step 5: Commit the independently testable artifact core**

```powershell
git add src/recover_tool/core/model.py src/recover_tool/core/artifacts.py src/recover_tool/core/audit.py tests/core/test_model.py tests/core/test_io_patches_audit.py
git commit -m "feat: add recovery artifact publication core"
```

### Task 2: Correct candidate acceptance and ranking semantics

**Files:**
- Modify: `src/recover_tool/core/candidates.py:1-65`
- Modify: `src/recover_tool/formats/eml/validate.py:1-60`
- Test: `tests/core/test_dependency_metadata.py`
- Test: `tests/formats/eml/test_repair_validate.py`

**Consumes:** `ValidationResult.metrics`, `CandidateResult`, and existing format validators.

**Produces:** A deterministic ranking that accepts a candidate with lower byte-density when it increases semantic payload and removes structural defects.

- [ ] **Step 1: Write failing regression tests**

```python
def test_semantic_gain_beats_lower_container_byte_density(tmp_path: Path) -> None:
    source = ValidationResult(True, 0.65, 0.90, ("header_run_after_separator",), {"semantic_payload_bytes": 4})
    repaired = CandidateResult(
        PatchPlan("mime", (), (), 0.1, 0.95),
        tmp_path / "candidate.eml",
        ValidationResult(True, 1.0, 0.50, (), {"semantic_payload_bytes": 1024, "issue_count": 0}),
        0.0,
    )
    assert rank_candidates(source, (repaired,)) == (repaired,)

def test_fatal_validator_warning_still_rejects_candidate(tmp_path: Path) -> None:
    source = ValidationResult(False, 0.0, 0.0, (), {})
    bad = CandidateResult(PatchPlan("bad", (), (), 0.0, 1.0), tmp_path / "bad", ValidationResult(True, 1.0, 1.0, ("fatal:bad",), {"semantic_payload_bytes": 99}), 0.0)
    assert rank_candidates(source, (bad,)) == ()
```

- [ ] **Step 2: Run tests to verify current regression**

Run: `conda run -n py310 python -m pytest tests/core/test_dependency_metadata.py tests/formats/eml/test_repair_validate.py -q`

Expected: FAIL because `_is_accepted()` rejects any candidate with a lower `content_yield`.

- [ ] **Step 3: Implement source-normalized semantic metrics and ranking**

```python
def _metric(validation: ValidationResult, name: str) -> float:
    value = validation.metrics.get(name, 0)
    return float(value) if isinstance(value, (int, float)) and isfinite(value) else 0.0

def _semantic_gain(source: ValidationResult, candidate: ValidationResult) -> float:
    return max(0.0, _metric(candidate, "semantic_payload_bytes") - _metric(source, "semantic_payload_bytes"))
```

Change acceptance to require `loadable`, positive semantic payload or a source that was not loadable, no `fatal:` warning, finite metrics, and valid source preservation. Do **not** compare `candidate.content_yield` to the source yield. Rank lexicographically by: validator-clean status, semantic payload gain, issue-count reduction, structural score, source preservation, fewer assumptions/operations/cost, then plan name. Keep `total_score` for audit compatibility but calculate it from the same values.

In `validate_eml`, report exact integer metrics `semantic_payload_bytes`, `text_payload_bytes`, `image_payload_bytes`, `attachment_count`, and `issue_count`. Count decoded leaf payloads, not mail header bytes; keep the old normalized `content_yield` only as a diagnostic metric.

- [ ] **Step 4: Run candidate and EML regressions**

Run: `conda run -n py310 python -m pytest tests/core/test_dependency_metadata.py tests/formats/eml/test_repair_validate.py -q`

Expected: PASS.

- [ ] **Step 5: Commit semantic ranking**

```powershell
git add src/recover_tool/core/candidates.py src/recover_tool/formats/eml/validate.py tests/core/test_dependency_metadata.py tests/formats/eml/test_repair_validate.py
git commit -m "fix: rank repairs by semantic content evidence"
```

### Task 3: Add virtual-header diagnosis and source-only EML extraction

**Files:**
- Modify: `src/recover_tool/formats/eml/parse.py:1-245`
- Modify: `src/recover_tool/formats/eml/analysis.py:1-145`
- Create: `src/recover_tool/formats/eml/extract.py`
- Test: `tests/formats/eml/test_parse_detect.py`
- Create: `tests/formats/eml/test_extract.py`

**Consumes:** Existing `HeaderField`, `MimePart`, `EmlStructure`, strict decoding helpers, and `RecoveredArtifacts`.

**Produces:** At most two deterministic header interpretations and independently verified text/JPEG artifacts from an EML source.

- [ ] **Step 1: Write failing parser/extractor tests**

```python
def test_virtual_header_interpretation_detects_premature_separator() -> None:
    source = b"From: a@test\r\n\r\nReceived: by relay\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n"
    interpretations = header_interpretations(source)
    assert len(interpretations) == 2
    assert interpretations[1].body_offset > interpretations[0].body_offset
    assert b"content-type" in {field.name.lower() for field in interpretations[1].headers}

def test_extract_eml_artifacts_keeps_text_and_jpeg_attachment_without_container_repair() -> None:
    source = multipart_eml()
    artifacts = extract_eml_artifacts(source, parse_eml(source))
    assert "Hello world" in artifacts.text
    assert [image.data for image in artifacts.images] == [b"\xff\xd8surviving bytes\xff\xd9"]
    assert all(image.source_ranges for image in artifacts.images)
```

- [ ] **Step 2: Run tests to verify failure**

Run: `conda run -n py310 python -m pytest tests/formats/eml/test_parse_detect.py tests/formats/eml/test_extract.py -q`

Expected: FAIL because virtual interpretations and extraction module do not exist.

- [ ] **Step 3: Implement bounded header interpretations**

```python
def header_interpretations(data: bytes, *, limit: int = 2) -> tuple[EmlHeaderInterpretation, ...]:
    original_headers, original_body, _ = _header_block(data, 0, len(data), [])
    results = [EmlHeaderInterpretation(original_headers, original_body, None, False, ())]
    # Consider only the first separator followed by 2..32 valid header fields ending in a second separator.
    ...
    return tuple(results[:min(limit, 2)])
```

The alternate interpretation is allowed only if the lines after the first separator contain at least two valid RFC 5322-style fields, include either `Received`, `Content-Type`, `Content-Transfer-Encoding`, or `MIME-Version`, and end at a later empty line before 64 KiB / 64 header fields. It must not reinterpret a normal textual body merely because it contains a colon. `parse_eml()` remains backward-compatible; `analyze_eml_bytes()` adds `header_run_after_separator` to warnings when the alternate interpretation exposes more MIME structural fields, and includes `structure.issues` in readability determination.

Implement `extract_eml_artifacts()` by walking only leaf parts with `transfer_valid is not False`. Decode text using the declared charset with replacement only after strict transfer decoding succeeds. Emit images only when decoded bytes start with `FF D8`, end with `FF D9`, and Pillow validation succeeds in an isolated read-only buffer; no re-encoding. Include source body ranges and warnings for skipped uncertain parts. Limit text to 4 MiB, images to 16, and use stable leaf/source order.

- [ ] **Step 4: Run parser/extractor tests**

Run: `conda run -n py310 python -m pytest tests/formats/eml/test_parse_detect.py tests/formats/eml/test_extract.py -q`

Expected: PASS.

- [ ] **Step 5: Commit diagnosis and extraction**

```powershell
git add src/recover_tool/formats/eml/parse.py src/recover_tool/formats/eml/analysis.py src/recover_tool/formats/eml/extract.py tests/formats/eml/test_parse_detect.py tests/formats/eml/test_extract.py
git commit -m "feat: diagnose damaged EML headers and extract artifacts"
```

### Task 4: Implement conservative generic EML MIME reconstruction

**Files:**
- Modify: `src/recover_tool/formats/eml/repair.py:1-850`
- Modify: `src/recover_tool/formats/eml/analysis.py:104-145`
- Test: `tests/formats/eml/test_repair_validate.py`

**Consumes:** `header_interpretations()`, `parse_eml()`, `validate_eml()`, `apply_patch_plan()`, and strict transfer decoders.

**Produces:** Deterministic plans for premature separators, missing MIME headers, merged CTE/body boundaries, truncated content type fields, and source-derived multipart rewrapping.

- [ ] **Step 1: Write failing focused repair tests**

```python
@pytest.mark.parametrize("source", [
    b"From: a@test\r\n\r\nReceived: x\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nbody\r\n",
    b"From: a@test\r\nContent-Transfer-Encoding: base64QUJDRA==\r\n",
    b"From: a@test\r\nContent-Ty\r\n\r\nQUJDRA==\r\n",
])
def test_generic_mime_repairs_are_reparsed_and_improve_semantic_payload(source: bytes, tmp_path: Path) -> None:
    plans = generate_eml_plans(source, parse_eml(source))
    assert plans
    repaired = apply_patch_plan(source, plans[0])
    path = tmp_path / "repaired.eml"
    path.write_bytes(repaired)
    assert validate_eml(path).loadable
    assert analyze_eml_bytes(repaired).readable

def test_multipart_rewrap_uses_source_derived_new_boundary_and_never_guesses_payload() -> None:
    source = b"Content-Transfer-Encoding: base64\r\n\r\nQUJDRA==\r\n\r\nContent-Transfer-Encoding: base64\r\n\r\nRUZHSA==\r\n"
    repaired = apply_patch_plan(source, generate_eml_plans(source, parse_eml(source))[0])
    assert b"X-Recovery-Boundary" not in repaired
    assert b"QUJDRA==" in repaired and b"RUZHSA==" in repaired
```

- [ ] **Step 2: Run tests and confirm the missing behaviors**

Run: `conda run -n py310 python -m pytest tests/formats/eml/test_repair_validate.py -q`

Expected: FAIL for premature separator and truncated header inputs, or fail semantic candidate selection.

- [ ] **Step 3: Implement one reparse-validated plan per evidence class**

Use this exact plan-generation order and cap total plans at three:

1. `eml.merge_premature_separator`: delete only the first empty separator when `header_interpretations()` proves a later header block; reparse before returning it.
2. `eml.restore_mime_version`: insert `MIME-Version: 1.0` immediately before the first MIME field only when MIME syntax is independently present.
3. `eml.separate_merged_transfer_body`: insert exactly `\r\n\r\n` between a recognized `base64`/`quoted-printable` token and strict-valid encoded body bytes.
4. `eml.reconstruct_truncated_content_type`: insert only a minimal `Content-Type: application/octet-stream` and `Content-Transfer-Encoding: base64` when the header fragment, strict Base64 body, and decoded signature agree; use `application/octet-stream` when no signature identifies a safer type.
5. `eml.rewrap_unbounded_parts`: when at least two disjoint strict-valid encoded blocks have independently delimited headers, build `multipart/mixed` with `boundary="recovery-" + sha256(source).hexdigest()[:24]`; preserve every source payload byte verbatim and label no guessed attachment metadata.

After each generated patch: apply it in-memory, reparse, require fewer structural issues than source, require strict transfer validity for every changed leaf, and require Python's `BytesParser(policy=policy.default)` to produce the intended leaf payload. Do not repair missing Base64 alphabet characters; only add uniquely determined terminal `=` padding or physical record separators already covered by existing logic.

- [ ] **Step 4: Run EML unit suite**

Run: `conda run -n py310 python -m pytest tests/formats/eml -q`

Expected: PASS.

- [ ] **Step 5: Commit EML reconstruction**

```powershell
git add src/recover_tool/formats/eml/repair.py src/recover_tool/formats/eml/analysis.py tests/formats/eml/test_repair_validate.py
git commit -m "feat: reconstruct source-evidenced MIME structure"
```

### Task 5: Integrate artifact generation and publishing into the runtime pipeline

**Files:**
- Modify: `src/recover_tool/pipeline.py:69-1248`
- Modify: `src/recover_tool/core/audit.py`
- Modify: `tests/integration/test_pipeline_cli.py`
- Modify: `tests/evaluation/test_runtime_isolation.py`

**Consumes:** `RecoveredArtifacts`, `publish_artifacts_new()`, `extract_eml_artifacts()`, and the future `extract_pdf_artifacts()` interface.

**Produces:** Container-independent artifact files beside normal output with provenance/warnings in the audit.

- [ ] **Step 1: Write failing end-to-end tests**

```python
def test_pipeline_publishes_eml_text_and_jpeg_artifacts(tmp_path: Path) -> None:
    source = tmp_path / "mail"
    source.write_bytes(multipart_eml())
    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))
    assert outcome.output_path is not None
    assert [path.name for path in outcome.artifact_paths] == ["mail.txt", "mail-1.jpg"]
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))
    assert audit["artifacts"][0]["kind"] == "text"

def test_runtime_artifact_generation_cannot_read_reference(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    reference = tmp_path / "reference"
    reference.mkdir()
    monkeypatch.setattr(Path, "read_bytes", deny_reference_reads(reference, Path.read_bytes))
    artifacts = extract_eml_artifacts(multipart_eml(), parse_eml(multipart_eml()))
    assert artifacts.text
```

- [ ] **Step 2: Run tests to verify failure**

Run: `conda run -n py310 python -m pytest tests/integration/test_pipeline_cli.py tests/evaluation/test_runtime_isolation.py -q`

Expected: FAIL because outcomes and audit do not include artifacts.

- [ ] **Step 3: Integrate staged artifacts without coupling them to candidate publication**

Add `artifact_paths: tuple[Path, ...] = ()` as the defaulted final field of `RecoveryOutcome`, then add an internal `_extract_artifacts(data, file_type, structure)` dispatcher in `pipeline.py`. It must execute after format parsing, before candidate selection, and use source structures only. For a selected container, optionally merge artifacts from the selected output only when their source-derived provenance is unchanged; source extraction remains the fallback if no candidate is selected. Stage artifacts under the worker staging directory, store only stable basenames in the progress audit, and publish them after the container publication step. If artifact publication fails, retain a warning but do not roll back an already published valid container.

Handle formats as follows:

```python
if file_type is FileType.EML:
    return extract_eml_artifacts(data, structure)
if file_type is FileType.PDF:
    return extract_pdf_artifacts(data, structure)  # implemented in P1
if file_type is FileType.JPEG and validate_jpeg_bytes(data):
    return RecoveredArtifacts("", (RecoveredArtifact("image", data, "image/jpeg", ((0, len(data)),)),))
return RecoveredArtifacts("", ())
```

Use a byte-buffer JPEG check in a helper rather than opening a user path. Do not remove future PDF tests when P1 provides the implementation; temporarily keep the import local and return no PDF artifacts until that module exists.

- [ ] **Step 4: Run pipeline and isolation tests**

Run: `conda run -n py310 python -m pytest tests/integration/test_pipeline_cli.py tests/evaluation/test_runtime_isolation.py -q`

Expected: PASS.

- [ ] **Step 5: Commit runtime artifact publication**

```powershell
git add src/recover_tool/pipeline.py src/recover_tool/core/audit.py tests/integration/test_pipeline_cli.py tests/evaluation/test_runtime_isolation.py
git commit -m "feat: publish source-derived recovery artifacts"
```

### Task 6: Replace proxy content scoring with official-style artifact scoring

**Files:**
- Modify: `src/recover_tool/evaluation/corpus.py:1-75`
- Modify: `src/recover_tool/evaluation/metrics.py:1-160`
- Modify: `src/recover_tool/evaluation/gate.py:1-560`
- Modify: `tests/evaluation/test_corpus_mutations_metrics.py`
- Modify: `tests/integration/test_training_dataset.py`

**Consumes:** Runtime-published `.txt` and `-N.jpg` artifacts and development-only reference materials.

**Produces:** Separate text/image/composite scores, correct weighting, output artifact diagnostics, and a scored training report that is explicitly not imported at runtime.

- [ ] **Step 1: Write failing score tests using only temporary corpus paths**

```python
def test_weighted_content_score_uses_reference_payload_weight(tmp_path: Path) -> None:
    ref_image = write_jpeg(tmp_path / "ref-1.jpg", color=(10, 20, 30))
    out_image = write_jpeg(tmp_path / "out-1.jpg", color=(10, 20, 30))
    combined, text, image, weight = weighted_content_score("abcd", "ab", (ref_image,), (out_image,))
    assert text == pytest.approx(0.5)
    assert image == pytest.approx(1.0)
    assert 0.0 < weight < 1.0
    assert combined == pytest.approx(weight * text + (1.0 - weight) * image)

def test_gate_uses_published_artifacts_not_container_text_or_reference_at_runtime(tmp_path: Path) -> None:
    # Corpus fixture supplies reference/materials/texts and reference/materials/images.
    report = run_gate(tmp_path / "training", tmp_path / ".artifacts" / "gate.json")
    assert "text_score" in report["official_scores"]
    assert "image_score" in report["official_scores"]
```

- [ ] **Step 2: Run tests and verify proxy behavior fails them**

Run: `conda run -n py310 python -m pytest tests/evaluation/test_corpus_mutations_metrics.py tests/integration/test_training_dataset.py -q`

Expected: FAIL because the gate currently extracts one container text stream and has no artifact score fields.

- [ ] **Step 3: Implement corpus and metric interfaces**

Extend `CorpusPair` with `reference_text_paths: tuple[Path, ...]` and `reference_image_paths: tuple[Path, ...]`, populated only from `reference/materials/texts` and `reference/materials/images` for the matching source stem. Use an empty tuple when the corpus does not provide a material directory; do not infer material paths from runtime output names.

Implement `normalized_text_payload()` by normalizing CRLF/CR to LF, Unicode NFC, then whitespace runs to one space before `normalized_lcs`. Pair images by maximum-weight bipartite matching over `pixel_match` values with a deterministic lexicographic tie-break; unmatched images score zero. Compute the reference text weight as:

```python
text_weight = text_bytes / max(1, text_bytes + sum(path.stat().st_size for path in reference_images))
```

For text-only or image-only references, force the available modality's weight to `1.0`. Read candidate artifacts from the output directory by the exact `artifact_paths` returned by `RecoveryOutcome`, never by a glob that could include another sample. Keep JPEG container pixel matching as an additional diagnostic for standalone JPEGs, but use artifact content for EML/PDF scoring.

Change `run_gate()` to report `text_score`, `image_score`, `content_score`, `content_max_score`, and sample-level `text_rate`, `image_rate`, `text_weight`, `composite_rate`. Repair success remains a separate, source-vs-output validator/content-improvement condition, never a reference-selected plan choice.

- [ ] **Step 4: Run scorer and integration tests**

Run: `conda run -n py310 python -m pytest tests/evaluation/test_corpus_mutations_metrics.py tests/integration/test_training_dataset.py -q`

Expected: PASS.

- [ ] **Step 5: Commit official-style development scoring**

```powershell
git add src/recover_tool/evaluation/corpus.py src/recover_tool/evaluation/metrics.py src/recover_tool/evaluation/gate.py tests/evaluation/test_corpus_mutations_metrics.py tests/integration/test_training_dataset.py
git commit -m "feat: score recovery artifacts with contest-style metrics"
```

### Task 7: Run P0 verification and record a baseline report

**Files:**
- Modify: `README.md` or `README.txt` only if current commands do not document the corrected environment.
- Create: `.artifacts/p0-gate.json` locally only; do not commit generated reports.

**Consumes:** All P0 code and the training corpus.

**Produces:** Reproducible test evidence and a clearly labeled official-style training report.

- [ ] **Step 1: Run unit and isolation suites**

Run:

```powershell
$env:PYTHONPATH='src;.'
conda run -n py310 python -m pytest tests/core tests/formats/eml tests/evaluation/test_corpus_mutations_metrics.py tests/evaluation/test_runtime_isolation.py tests/integration/test_pipeline_cli.py -q
```

Expected: PASS; no runtime import/evaluation isolation violation.

- [ ] **Step 2: Run a renamed-input artifact regression**

Run:

```powershell
$env:PYTHONPATH='src;.'
conda run -n py310 python -m pytest tests/integration/test_training_dataset.py -q
```

Expected: PASS; renaming a damaged input changes neither detection nor runtime plan/artifact bytes.

- [ ] **Step 3: Run the development-only gate**

Run:

```powershell
$env:PYTHONPATH='src;.'
conda run -n py310 python -m recover_tool.evaluation.gate --root '.\赛前训练数据集' --report '.\.artifacts\p0-gate.json'
```

Expected: JSON report contains type, repair, text, image, composite, and technical totals; it may expose unsolved PDF/JPEG cases but must not claim an unverified pass.

- [ ] **Step 4: Inspect the report and update the development baseline in README**

Add only the command and report field definitions, not score values tied to sample IDs. State that `reference` is development-only and must not be present in a formal run directory.

- [ ] **Step 5: Commit documentation only if it changed**

```powershell
git add README.md README.txt
git commit -m "docs: document official-style recovery gate"
```

## Plan Self-Review

**Spec coverage:** Artifact outputs and official-style scoring are covered by Tasks 1, 5, and 6. Candidate ranking and EML semantic metrics are covered by Task 2. Virtual header parsing, MIME reconstruction, strict encoding handling, and standalone EML payload extraction are covered by Tasks 3 and 4. Runtime/reference isolation and renamed-input behavior are explicitly covered by Tasks 3, 5, and 7. The PDF extractor interface is reserved for P1 without importing it early.

**Placeholder scan:** No task uses an unbounded search, a reference-selected candidate, or an unspecified validation rule. Every code step names concrete functions, caps, inputs, or acceptance conditions.

**Type consistency:** `RecoveredArtifact` and `RecoveredArtifacts` are defined before their consumers; `extract_eml_artifacts`, `publish_artifacts_new`, `header_interpretations`, and `weighted_content_score` signatures match every subsequent task.
