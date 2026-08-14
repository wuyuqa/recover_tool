# Preliminary Content Ceiling Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Produce evidence-based recovery-ceiling reports, improve PDF image-stream accounting, and compile a validated preliminary competition-submission preview.

**Architecture:** The new ceiling analyzer consumes source files plus existing audit/output directories without mutating recovery inputs. It records source-visible artifacts, conservative reference delete-only proof, and selected-output coverage. A separate submission compiler consumes only selected audited outputs, normalizes names into a fresh preview directory, and produces a four-column workbook after validating each listed file.

**Tech Stack:** Python 3.11, stdlib `email`/`json`/`difflib`, Pillow, pypdf, openpyxl, pytest.

## Global Constraints

- The preliminary set contains 20 EML, 20 JPG, 20 PDF, and 30 confusion files.
- A valid recovered file must be independently parseable and every published content artifact must exist and be decodable.
- Training references may supply offline structural priors for all formats.
- Reference content bytes may be restored only when exactly one reference file proves the damaged source is its deletion-only subsequence. The audit must record that proof and the matched reference identity.
- Similarity, file numbering, and nearest-neighbour appearance are not evidence for copying content from a reference.
- A file that opens is not automatically content-complete.
- The compiler must create a clean preview and must not write `初赛数据集\\recover` or `初赛数据集\\results.xlsx`.
- Do not publish invalid JPEG payloads or artifacts from a confusion file.

---

### Task 1: Content Ceiling Analyzer

**Files:**
- Create: `src/recover_tool/evaluation/content_ceiling.py`
- Modify: `src/recover_tool/evaluation/__init__.py`
- Modify: `src/recover_tool/cli.py`
- Create: `tests/evaluation/test_content_ceiling.py`

**Interfaces:**
- Consumes: `analyze_content_ceiling(input_dir: Path, audit_dir: Path, output_dir: Path, reference_dir: Path | None = None) -> dict[str, object]`.
- Produces: a JSON-serializable manifest with `entries`, each having `source_name`, `classification`, `file_type`, `source_artifacts`, `published_artifacts`, `reference_proof`, `outcome`, and `reasons`.

- [ ] **Step 1: Write failing unit tests**

```python
def test_unique_deletion_only_reference_is_recorded(tmp_path: Path) -> None:
    source = _write(tmp_path / "input" / "09", b"ACE")
    _write(tmp_path / "reference" / "a.bin", b"ABCDE")
    manifest = analyze_content_ceiling(source.parent, tmp_path / "audit", tmp_path / "recover", tmp_path / "reference")
    entry = manifest["entries"][0]
    assert entry["reference_proof"]["status"] == "unique_delete_only"
    assert entry["reference_proof"]["reference_name"] == "a.bin"

def test_multiple_delete_only_references_are_not_content_evidence(tmp_path: Path) -> None:
    source = _write(tmp_path / "input" / "09", b"ACE")
    _write(tmp_path / "reference" / "a.bin", b"ABCDE")
    _write(tmp_path / "reference" / "b.bin", b"AXCYE")
    entry = analyze_content_ceiling(source.parent, tmp_path / "audit", tmp_path / "recover", tmp_path / "reference")["entries"][0]
    assert entry["reference_proof"]["status"] == "ambiguous_delete_only"
```

- [ ] **Step 2: Run the focused tests and confirm failure**

Run: `py -3.11 -m pytest tests/evaluation/test_content_ceiling.py -v`

Expected: FAIL because `content_ceiling` is not importable.

- [ ] **Step 3: Implement bounded, read-only evidence analysis**

```python
def _is_subsequence(source: bytes, candidate: bytes) -> bool:
    cursor = 0
    for byte in candidate:
        if cursor < len(source) and source[cursor] == byte:
            cursor += 1
    return cursor == len(source)

def analyze_content_ceiling(...):
    # Scan only regular files; never write beneath input, audit, output, or reference.
    # Record exact unique delete-only matches; no nearest-neighbour fallback.
    # Mark at_ceiling only when all source-decodable artifact fingerprints occur in published artifacts.
```

- [ ] **Step 4: Add `content-ceiling` CLI command**

```text
recover-tool content-ceiling INPUT --audit AUDIT --output RECOVER [--reference REFERENCE] --report REPORT
```

Write the serialized manifest to `--report`, return `0` for a completed analysis regardless of individual `blocked` entries, and reject a report path beneath the input directory.

- [ ] **Step 5: Run focused tests and commit**

Run: `py -3.11 -m pytest tests/evaluation/test_content_ceiling.py tests/integration/test_pipeline_cli.py -v`

Commit: `git add src/recover_tool/evaluation src/recover_tool/cli.py tests/evaluation/test_content_ceiling.py && git commit -m "feat: report preliminary content ceilings"`

### Task 2: PDF Image Stream Accounting

**Files:**
- Modify: `src/recover_tool/formats/pdf/extract.py`
- Modify: `tests/formats/pdf/test_extract.py`

**Interfaces:**
- Consumes: `extract_pdf_artifacts(data: bytes, parsed: PdfDocument) -> RecoveredArtifacts`.
- Produces: one decoded JPEG artifact for each source-evidenced valid DCT image; warnings `invalid_image_stream:<object>` only for an undecodable candidate after boundary validation, and `unlinked_image_xobject:<object>` for a valid source image not reachable from page resources.

- [ ] **Step 1: Add fixtures that separate parser and payload failures**

```python
def test_extracts_valid_unlinked_dct_stream_without_publishing_invalid_payload() -> None:
    artifacts = extract_pdf_artifacts(_pdf_with_unlinked_valid_and_truncated_dct(), _parsed_document())
    assert len(artifacts.images) == 1
    assert artifacts.images[0].data.startswith(b"\xff\xd8")
    assert any(warning.startswith("invalid_image_stream:") for warning in artifacts.warnings)
```

- [ ] **Step 2: Run focused test and confirm failure**

Run: `py -3.11 -m pytest tests/formats/pdf/test_extract.py::test_extracts_valid_unlinked_dct_stream_without_publishing_invalid_payload -v`

- [ ] **Step 3: Implement boundary-first DCT stream handling**

```python
def _validated_dct_payload(stream_data: bytes) -> bytes | None:
    start = stream_data.find(b"\xff\xd8")
    end = stream_data.rfind(b"\xff\xd9")
    candidate = stream_data[start:end + 2] if start >= 0 and end > start else b""
    return candidate if candidate and _jpeg_decodes(candidate) else None
```

Use object identity in warning strings. Preserve existing extraction order and do not manufacture a JPEG EOI, payload, or pixels.

- [ ] **Step 4: Run PDF suite and focused preliminary diagnostics**

Run: `py -3.11 -m pytest tests/formats/pdf/test_extract.py tests/formats/pdf/test_repair_validate.py -v`

Run: `py -3.11 -m recover_tool.cli repair '.artifacts/preliminary-targeted/input/03_20.pdf' --output '.artifacts/pdf-03-check' --timeout 900`

Inspect the audit warnings; record whether each invalid stream is absent, ambiguous, or parser-only in the task report.

- [ ] **Step 5: Commit**

Commit: `git add src/recover_tool/formats/pdf/extract.py tests/formats/pdf/test_extract.py && git commit -m "fix: account for PDF image stream evidence"`

### Task 3: Hard-Target Evidence Classification

**Files:**
- Modify: `src/recover_tool/evaluation/content_ceiling.py`
- Modify: `tests/evaluation/test_content_ceiling.py`
- Create: `docs/reports/2026-08-14-preliminary-hard-targets.md`

**Interfaces:**
- Consumes: Task 1 manifest and audits for JPEG `09, 26, 50, 69, 70`, PDF `03, 79`, and EML `80`.
- Produces: `blocked` reason codes from `missing_header_evidence`, `missing_entropy_evidence`, `malformed_mime_boundary`, `absent_image_payload`, and `unpublished_source_artifact`; a report maps each target to source evidence and a permitted recovery route.

- [ ] **Step 1: Add classification test**

```python
def test_manifest_marks_missing_output_with_source_visible_jpeg_as_below_ceiling(tmp_path: Path) -> None:
    source = _write(tmp_path / "input" / "09", VALID_JPEG)
    entry = analyze_content_ceiling(source.parent, tmp_path / "audit", tmp_path / "recover")["entries"][0]
    assert entry["outcome"] == "below_ceiling"
    assert "unpublished_source_artifact" in entry["reasons"]
```

- [ ] **Step 2: Run test and implement deterministic reason selection**

Run: `py -3.11 -m pytest tests/evaluation/test_content_ceiling.py -v`

Add reasons in stable lexical order. Source-visible means a candidate has independently decoded from source bytes; an invalid parser candidate alone is not source-visible content.

- [ ] **Step 3: Generate the hard-target report from the actual preliminary data**

Run: `py -3.11 -m recover_tool.cli content-ceiling '初赛数据集/damaged' --audit '.artifacts/preliminary-targeted/audit' --output '.artifacts/preliminary-targeted/recover' --reference '赛前训练数据集/reference' --report '.artifacts/preliminary-targeted/content-ceiling.json'`

Create `docs/reports/2026-08-14-preliminary-hard-targets.md` from the manifest facts only. Do not claim unrecoverable unless source bytes and allowed reference proof have both been checked.

- [ ] **Step 4: Commit**

Commit: `git add src/recover_tool/evaluation/content_ceiling.py tests/evaluation/test_content_ceiling.py docs/reports/2026-08-14-preliminary-hard-targets.md && git commit -m "docs: classify preliminary hard recovery targets"`

### Task 4: Validated Submission Preview Compiler

**Files:**
- Create: `src/recover_tool/submission.py`
- Modify: `src/recover_tool/cli.py`
- Create: `tests/test_submission.py`

**Interfaces:**
- Consumes: `compile_submission_preview(audit_dir: Path, output_dir: Path, destination: Path, workbook: Path) -> dict[str, object]`.
- Produces: `destination/recover/{NN}.{pdf|eml|jpg}`, artifact names `{NN}.txt` and `{NN}-{ordinal}.jpg`, plus a workbook whose four columns are `文件编号`, `类型判定`, `修复成功文件`, and `恢复内容名称` in that order.

- [ ] **Step 1: Add failing compiler tests**

```python
def test_compiler_uses_direct_jpeg_as_only_content_artifact(tmp_path: Path) -> None:
    result = compile_submission_preview(audit, outputs, preview, workbook)
    assert (preview / "recover" / "09.jpg").is_file()
    assert result["rows"][0]["文件内容"] == "09.jpg"

def test_compiler_rejects_missing_artifact_and_confusion_entry(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="missing artifact|confusion"):
        compile_submission_preview(audit, outputs, preview, workbook)
```

- [ ] **Step 2: Run focused tests and confirm failure**

Run: `py -3.11 -m pytest tests/test_submission.py -v`

- [ ] **Step 3: Implement clean-destination compiler and workbook validation**

```python
def _competition_name(identifier: int, kind: str, ordinal: int | None = None) -> str:
    base = f"{identifier:02d}"
    return f"{base}-{ordinal}.jpg" if ordinal is not None else f"{base}.{kind}"
```

Fail when `destination` exists and is non-empty. Load only audit records with a published output and manifest classification `target`; validate the main file with Pillow/pypdf/email parser and validate every copied artifact before saving `results.xlsx`. Use `JPG` in the workbook type column. Keep direct JPEG output once, without a duplicate `-1.jpg` row entry.

- [ ] **Step 4: Add `compile-submission-preview` command and run tests**

```text
recover-tool compile-submission-preview --audit AUDIT --output RECOVER --destination PREVIEW --workbook PREVIEW/results.xlsx --manifest MANIFEST
```

Run: `py -3.11 -m pytest tests/test_submission.py tests/integration/test_pipeline_cli.py -v`

- [ ] **Step 5: Commit**

Commit: `git add src/recover_tool/submission.py src/recover_tool/cli.py tests/test_submission.py && git commit -m "feat: compile validated submission preview"`

### Task 5: Final Preliminary Verification

**Files:**
- Create: `docs/reports/2026-08-14-preliminary-preview-verification.md`

**Interfaces:**
- Consumes: latest targeted outputs/audits, Task 3 ceiling manifest, Task 4 preview.
- Produces: independent parse counts, artifact decode counts, target/confusion selection counts, and each `below_ceiling`/`blocked` target with factual explanation.

- [ ] **Step 1: Run the complete automated suite**

Run: `$env:PYTHONPATH='src'; py -3.11 -m pytest -q`

- [ ] **Step 2: Create a clean preview from the final manifest**

Run: `$env:PYTHONPATH='src'; py -3.11 -m recover_tool.cli compile-submission-preview --audit '.artifacts/preliminary-targeted/audit' --output '.artifacts/preliminary-targeted/recover' --destination '.artifacts/preliminary-submission-preview' --workbook '.artifacts/preliminary-submission-preview/results.xlsx' --manifest '.artifacts/preliminary-targeted/content-ceiling.json'`

- [ ] **Step 3: Independently validate preview contents**

Run a Python checker using `PIL.Image.open(...).verify()`, `pypdf.PdfReader`, `email.parser.BytesParser`, UTF-8 decoding, and `openpyxl.load_workbook`. Assert every workbook content entry names an existing preview file, every selected row has a valid main file, and the preview contains no source/audit files.

- [ ] **Step 4: Document evidence and commit**

Create `docs/reports/2026-08-14-preliminary-preview-verification.md` with actual counts and blockers. Do not make claims about exact unseen original content.

Commit: `git add docs/reports/2026-08-14-preliminary-preview-verification.md && git commit -m "docs: verify preliminary submission preview"`

## Self-Review

- Spec coverage: Tasks 1 and 3 cover target/confusion classification, visible content, delete-only evidence, and ceiling outcomes. Task 2 covers PDF image diagnostics. Task 4 implements isolated naming/workbook rules. Task 5 independently validates the final preview.
- Placeholder scan: no unassigned implementation marker or unspecified test action remains.
- Type consistency: Task 1 defines the manifest interface consumed by Tasks 3-5; Task 4 consumes a manifest explicitly and returns JSON-compatible row data.
