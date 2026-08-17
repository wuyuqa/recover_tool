# RecoverTool 6.0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Produce a score-monotonic RecoverTool 6.0 that emits standards-safe EML, conservative body-first PDF text, evidence-backed type decisions, and honestly measured optimized-JPEG recovery.

**Architecture:** Keep the existing format adapters and pipeline, but add focused text-selection, EML-canonicalization, JPEG-evidence, and optimized-Huffman modules. Integrate each module behind deterministic interfaces, test it independently, then run targeted and full preliminary gates before publishing a 6.0 package.

**Tech Stack:** Python 3.11+, dataclasses, stdlib `email`, Pillow, existing PDF/JPEG parsers, pytest, openpyxl, bundled offline prior JSON.

## Global Constraints

- Runtime is fully offline; network access is disabled by default.
- Reference/training data may supply structural priors, never target payload completion.
- `same_content_completion` remains disabled.
- No candidate may replace the 5.x artifact unless display validity and competition-aligned content metrics are non-regressive.
- `50_20` remains UNKNOWN and `62_12` remains JPEG.
- Release classification must be exactly 20 PDF, 20 JPEG, 20 EML, and 30 UNKNOWN.
- A partial JPEG reports source-relative entropy/coefficient coverage and never reports `content_yield=1.0` unless full source content is verified.
- Preserve all unrelated working-tree changes; stage only files named by the current task.

---

## File Structure

- Create `src/recover_tool/core/text_selection.py`: immutable text-selection and exclusion records shared by PDF and audit code.
- Create `src/recover_tool/formats/eml/canonicalize.py`: RFC 5322/MIME canonicalization of source-supported recovered EML content.
- Modify `src/recover_tool/formats/eml/extract.py`: strict text decoding and coverage warnings.
- Modify `src/recover_tool/formats/eml/repair.py`: generate and validate canonical display candidates.
- Create `src/recover_tool/formats/pdf/text_select.py`: conservative page-furniture filtering.
- Modify `src/recover_tool/formats/pdf/extract.py`: keep full extraction while publishing selected body text.
- Modify `src/recover_tool/evaluation/metrics.py`: expose LCS length, recall, and F1 without changing existing score semantics.
- Create `src/recover_tool/formats/jpeg/evidence.py`: correlated JPEG topology and source-entropy evidence profile.
- Modify `src/recover_tool/formats/jpeg/detect.py`: consume the evidence profile and reject embedded/container collisions.
- Create `src/recover_tool/formats/jpeg/optimized_huffman.py`: independent six-block MCU constraints, canonical table fixed-point helpers, and full-stream proof records.
- Modify `src/recover_tool/formats/jpeg/huffman_inference.py`: expose reusable block decoding and canonical-table helpers to the solver.
- Modify `src/recover_tool/formats/jpeg/repair.py`: invoke the full solver before partial-prefix fallbacks and serialize proven candidates.
- Modify `src/recover_tool/formats/jpeg/validate.py`: honest source-relative coverage and full-stream proof metrics.
- Modify `src/recover_tool/core/candidates.py`: prefer verified source coverage over tiny loadable previews.
- Modify `src/recover_tool/pipeline.py`: audit text exclusions, JPEG evidence, and solver proof.
- Modify `README.md` and `pyproject.toml`: document and label version 6.0.

### Task 1: Text Metrics and Reversible Text Selection

**Files:**
- Create: `src/recover_tool/core/text_selection.py`
- Modify: `src/recover_tool/evaluation/metrics.py:14-37`
- Test: `tests/evaluation/test_corpus_mutations_metrics.py`
- Create: `tests/core/test_text_selection.py`

**Interfaces:**
- Produces: `TextExclusion(start: int, end: int, reason: str, confidence: float)`.
- Produces: `TextSelection(full_text: str, submission_text: str, exclusions: tuple[TextExclusion, ...])`.
- Produces: `select_text(full_text: str, exclusions: tuple[TextExclusion, ...]) -> TextSelection`.
- Produces: `lcs_length(reference: str, recovered: str) -> int`, `normalized_lcs_f1(reference: str, recovered: str) -> float`.

- [ ] **Step 1: Write failing text-selection tests**

```python
def test_select_text_applies_sorted_non_overlapping_exclusions():
    selection = select_text(
        "HEADER\nbody paragraph\n1",
        (
            TextExclusion(0, 7, "repeated_header", 1.0),
            TextExclusion(22, 23, "page_number", 1.0),
        ),
    )
    assert selection.submission_text == "body paragraph"
    assert selection.full_text == "HEADER\nbody paragraph\n1"


def test_select_text_rejects_overlapping_or_low_confidence_exclusions():
    with pytest.raises(ValueError):
        select_text("abcdef", (TextExclusion(0, 3, "a", 1.0), TextExclusion(2, 4, "b", 1.0)))
    with pytest.raises(ValueError):
        select_text("abcdef", (TextExclusion(0, 3, "a", 0.79),))
```

- [ ] **Step 2: Run the tests and verify RED**

Run: `pytest -q tests/core/test_text_selection.py`

Expected: collection fails because `recover_tool.core.text_selection` does not exist.

- [ ] **Step 3: Implement immutable selection records and validation**

```python
@dataclass(frozen=True, slots=True)
class TextExclusion:
    start: int
    end: int
    reason: str
    confidence: float


@dataclass(frozen=True, slots=True)
class TextSelection:
    full_text: str
    submission_text: str
    exclusions: tuple[TextExclusion, ...]


def select_text(full_text: str, exclusions: tuple[TextExclusion, ...]) -> TextSelection:
    ordered = tuple(sorted(exclusions, key=lambda item: (item.start, item.end)))
    cursor = 0
    retained: list[str] = []
    for item in ordered:
        if item.confidence < 0.8 or item.start < cursor or not 0 <= item.start < item.end <= len(full_text):
            raise ValueError("invalid text exclusion")
        retained.append(full_text[cursor:item.start])
        cursor = item.end
    retained.append(full_text[cursor:])
    submission = "".join(retained).strip()
    return TextSelection(full_text, submission, ordered)
```

- [ ] **Step 4: Write failing LCS-F1 tests**

```python
def test_lcs_f1_penalizes_extra_page_furniture_without_changing_recall():
    reference = "body"
    recovered = "HEADER body FOOTER"
    assert normalized_lcs(reference, recovered) == 1.0
    assert normalized_lcs_f1(reference, recovered) == pytest.approx(8 / 22)
```

- [ ] **Step 5: Run the metric test and verify RED**

Run: `pytest -q tests/evaluation/test_corpus_mutations_metrics.py -k lcs_f1`

Expected: collection fails because `normalized_lcs_f1` is undefined.

- [ ] **Step 6: Refactor the current LCS loop into a shared length function**

```python
def lcs_length(reference: str, recovered: str) -> int:
    columns, rows = (reference, recovered) if len(reference) < len(recovered) else (recovered, reference)
    previous = [0] * (len(columns) + 1)
    for row_value in rows:
        current = [0]
        for index, column_value in enumerate(columns, start=1):
            current.append(previous[index - 1] + 1 if row_value == column_value else max(previous[index], current[-1]))
        previous = current
    return previous[-1]


def normalized_lcs_f1(reference: str, recovered: str) -> float:
    return 2 * lcs_length(reference, recovered) / max(1, len(reference) + len(recovered))
```

Retain `normalized_lcs = lcs_length(...) / max(1, len(reference))` so the existing gate remains backward compatible.

- [ ] **Step 7: Run Task 1 tests and commit**

Run: `pytest -q tests/core/test_text_selection.py tests/evaluation/test_corpus_mutations_metrics.py`

Expected: all selected tests pass.

Commit: `git commit -m "feat: add reversible text selection metrics"`

### Task 2: Standards-Safe EML Canonicalization and Coverage

**Files:**
- Create: `src/recover_tool/formats/eml/canonicalize.py`
- Modify: `src/recover_tool/formats/eml/extract.py:68-85,572-758`
- Modify: `src/recover_tool/formats/eml/repair.py:1315-1417`
- Test: `tests/formats/eml/test_extract.py`
- Test: `tests/formats/eml/test_repair_validate.py`
- Test: `tests/formats/eml/test_display_safety.py`

**Interfaces:**
- Consumes: existing `RecoveredArtifacts` and `RecoveredText`.
- Produces: `canonical_message(source: bytes, artifacts: RecoveredArtifacts) -> bytes | None`.
- Produces: `validate_canonical_message(candidate: bytes, artifacts: RecoveredArtifacts) -> bool`.

- [ ] **Step 1: Write failing strict-decoding regression tests**

```python
def test_declared_utf8_text_never_publishes_replacement_characters():
    source = b"Content-Type: text/plain; charset=utf-8\r\n\r\nok\xfftail"
    artifacts = extract_eml_artifacts(source, parse_eml(source))
    assert "\ufffd" not in artifacts.text
    assert "skipped_invalid_text_bytes" in artifacts.warnings


def test_text_chunks_cover_every_published_character():
    source = _fixture_with_two_valid_qp_segments_and_one_broken_escape()
    artifacts = extract_eml_artifacts(source, parse_eml(source))
    assert artifacts.text == "".join(chunk.text for chunk in artifacts.text_chunks)
    assert all(chunk.source_ranges for chunk in artifacts.text_chunks)
```

- [ ] **Step 2: Run the EML extraction tests and verify RED**

Run: `pytest -q tests/formats/eml/test_extract.py -k "replacement_characters or cover_every"`

Expected: at least the replacement-character test fails because `_decode_text` currently uses `errors="replace"`.

- [ ] **Step 3: Make `_decode_text` strict and segment-safe**

Change `_decode_text` to return `tuple[str | None, str | None]`. Attempt the declared charset strictly, then UTF-8 strictly only for an unknown charset. Callers skip invalid decoded bytes or use the existing independently verified QP/base64 segment routines. They append `skipped_invalid_text_bytes` and never publish U+FFFD.

- [ ] **Step 4: Write failing canonical MIME tests**

```python
def test_canonical_message_is_rfc5322_utf8_base64_crlf():
    artifacts = RecoveredArtifacts("你好\n正文", (), (), ((100, 180),), (RecoveredText("你好\n正文", ((100, 180),)),))
    candidate = canonical_message(b"From: damaged\n\nraw", artifacts)
    assert candidate is not None
    assert b"\n" not in candidate.replace(b"\r\n", b"")
    message = BytesParser(policy=policy.default).parsebytes(candidate)
    assert message.get_content_charset() == "utf-8"
    assert message.get_payload(decode=True).decode("utf-8") == "你好\n正文"
    assert validate_canonical_message(candidate, artifacts)


def test_canonical_message_round_trips_source_supported_jpeg_attachment():
    image = RecoveredArtifact("image", _valid_jpeg_bytes(), "image/jpeg", ((200, 900),))
    artifacts = RecoveredArtifacts("正文", (image,), (), ((100, 150),), (RecoveredText("正文", ((100, 150),)),))
    candidate = canonical_message(b"Subject: damaged\n\nraw", artifacts)
    message = BytesParser(policy=policy.default).parsebytes(candidate)
    attachments = tuple(message.iter_attachments())
    assert len(attachments) == 1
    assert attachments[0].get_content_type() == "image/jpeg"
    assert attachments[0].get_payload(decode=True) == image.data
```

- [ ] **Step 5: Run canonicalization tests and verify RED**

Run: `pytest -q tests/formats/eml/test_display_safety.py -k canonical`

Expected: collection fails because `canonicalize.py` does not exist.

- [ ] **Step 6: Implement canonical text message generation**

Use `email.message.EmailMessage(policy=policy.SMTP)` to create a UTF-8 message. Copy only strictly decoded source headers from the allow-list `Date`, `From`, `To`, `Cc`, `Subject`, `Message-ID`, encoding non-ASCII values through the stdlib header machinery. Call `set_content(artifacts.text, subtype="plain", charset="utf-8", cte="base64")`. For every source-supported `image/jpeg` artifact, call `add_attachment(artifact.data, maintype="image", subtype="jpeg", filename=f"recovered-{ordinal}.jpg", cte="base64")`. Serialize with `BytesGenerator(..., policy=policy.SMTP)`. Reject empty text plus empty attachments, U+FFFD, NUL, or a serialization whose decoded body/attachments do not round-trip exactly.

- [ ] **Step 7: Integrate the canonical plan behind existing source recovery**

In `_displayable_recovered_text_plan`, replace manual byte assembly with `canonical_message`. Build one `PatchOpKind.REPLACE` covering the message and retain assumptions that bind the decoded body and attachment digests to `extract_eml_artifacts(data, structure)`. Keep existing structural repair plans ahead of canonicalization when they preserve more of the source.

- [ ] **Step 8: Run EML tests and commit**

Run: `pytest -q tests/formats/eml`

Expected: all EML tests pass.

Commit: `git commit -m "feat: canonicalize source-supported EML text"`

### Task 3: Conservative PDF Body-First Text

**Files:**
- Create: `src/recover_tool/formats/pdf/text_select.py`
- Modify: `src/recover_tool/formats/pdf/extract.py:559-606,769-792`
- Modify: `src/recover_tool/pipeline.py:624-640,744-781`
- Test: `tests/formats/pdf/test_extract.py`

**Interfaces:**
- Consumes: page-ordered tuples `tuple[tuple[int, str, tuple[int, int]], ...]`.
- Produces: `select_pdf_body(page_texts: tuple[tuple[int, str, tuple[int, int]], ...]) -> TextSelection`.
- Produces audit metrics `full_text_chars`, `submission_text_chars`, and serialized `text_exclusions`.

- [ ] **Step 1: Write failing page-furniture tests**

```python
def test_select_pdf_body_removes_only_repeated_margin_lines_and_page_numbers():
    pages = (
        (1, "REPORT\nFirst body paragraph\n1", (100, 200)),
        (2, "REPORT\nSecond body paragraph\n2", (300, 400)),
    )
    selected = select_pdf_body(pages)
    assert selected.submission_text == "First body paragraph\nSecond body paragraph"
    assert {item.reason for item in selected.exclusions} == {"repeated_header", "page_number"}


def test_select_pdf_body_retains_unique_heading_and_ambiguous_short_line():
    pages = ((1, "Executive Summary\nA\nBody text", (0, 80)),)
    assert select_pdf_body(pages).submission_text == "Executive Summary\nA\nBody text"
```

- [ ] **Step 2: Run PDF selector tests and verify RED**

Run: `pytest -q tests/formats/pdf/test_extract.py -k select_pdf_body`

Expected: collection fails because `select_pdf_body` is undefined.

- [ ] **Step 3: Implement high-confidence line filtering**

Normalize lines with NFC and collapsed whitespace. Mark a repeated header/footer only when the same normalized non-empty line appears on at least two pages within the first or last two non-empty lines. Mark a page number only when the complete trimmed line matches `(?:第\s*)?\d+(?:\s*页)?` and is the final non-empty line. Convert line offsets to non-overlapping `TextExclusion` records with confidence `1.0`.

- [ ] **Step 4: Preserve page identity during PDF extraction**

Change `_extract_text` to collect `(page_index, extracted_text, source_range)` before flattening. Feed the tuples to `select_pdf_body`; return `selection.submission_text` as `RecoveredArtifacts.text`, retain all per-page `RecoveredText` chunks, and add warnings `text_furniture_filtered:<reason>:<count>`.

- [ ] **Step 5: Emit reversible audit metadata**

Extend `_artifact_audit_records`/`_audit_payload` with counts and exclusion reasons already present in artifact warnings. Do not publish the full-text audit as an extra competition TXT.

- [ ] **Step 6: Run PDF and pipeline tests and commit**

Run: `pytest -q tests/formats/pdf tests/integration/test_pipeline_cli.py`

Expected: all selected tests pass and existing PDF image extraction is unchanged.

Commit: `git commit -m "feat: select conservative PDF body text"`

### Task 4: Correlated JPEG Evidence and Honest Coverage

**Files:**
- Create: `src/recover_tool/formats/jpeg/evidence.py`
- Modify: `src/recover_tool/formats/jpeg/detect.py:117-246`
- Modify: `src/recover_tool/formats/jpeg/validate.py:62-149,245-360`
- Modify: `src/recover_tool/core/candidates.py:19-88`
- Test: `tests/formats/jpeg/test_parse_detect.py`
- Test: `tests/formats/jpeg/test_repair_validate.py`
- Test: `tests/core/test_candidates.py`

**Interfaces:**
- Produces: `JpegEvidenceProfile(app_identifier: bool, dqt_count: int, dht_count: int, frame_count: int, scan_count: int, eoi: bool, entropy_start: int | None, entropy_end: int | None, stuffed_bytes: int, host_container: str | None)`.
- Produces: `profile_jpeg_evidence(data: bytes, structure: JpegStructure) -> JpegEvidenceProfile`.
- Produces metrics `source_entropy_bytes`, `preserved_entropy_bytes`, `entropy_preservation`, `coefficient_coverage`, `full_stream_verified`.

- [ ] **Step 1: Write failing evidence tests**

```python
def test_profile_distinguishes_large_jpeg_entropy_from_random_marker_collisions():
    jpeg = _header_with_jfif_dqt_dht() + b"\x11\xff\x00\x22" * 1024 + b"\xff\xd9"
    random = b"prefix\xff\xd8middle\xff\xdbtail"
    assert profile_jpeg_evidence(jpeg, parse_jpeg(jpeg)).stuffed_bytes == 1024
    assert profile_jpeg_evidence(random, parse_jpeg(random)).entropy_start is None


def test_ooxml_host_with_embedded_jpeg_is_not_promoted():
    data = _minimal_xlsx_with_embedded_jpeg()
    profile = profile_jpeg_evidence(data, parse_jpeg(data))
    assert profile.host_container == "ooxml_spreadsheet"
    assert detect_jpeg(data).score == 0.0
```

- [ ] **Step 2: Run detection tests and verify RED**

Run: `pytest -q tests/formats/jpeg/test_parse_detect.py -k "profile or ooxml_host"`

Expected: collection fails because `evidence.py` does not exist.

- [ ] **Step 3: Implement bounded correlated evidence profiling**

Use parsed segments for grammar-valid markers. Count `FF00` only inside a scan's entropy interval or, for the hard-headerless pattern, from the end of the last valid DQT/DHT segment to EOI when SOI/JFIF and at least two DQT tables are present. Detect OOXML from bounded ZIP local entries and report it as a host conflict.

- [ ] **Step 4: Make detection consume the profile**

Award hard-headerless JPEG evidence only for the complete combination `SOI/JFIF + 2 DQT + 1 DHT + EOI + entropy span >= 64 KiB + stuffed_bytes >= 128`. Do not award from raw marker counts. Preserve deleted-length-field recovery for non-container inputs.

- [ ] **Step 5: Write failing coverage tests**

```python
def test_headerless_prefix_reports_source_relative_entropy_coverage():
    plan = _headerless_plan(source_entropy_bytes=10000, preserved_entropy_bytes=100)
    result = validate_jpeg_bytes(_loadable_16_pixel_jpeg(), recovery_plan=plan)
    assert result.metrics["entropy_preservation"] == pytest.approx(0.01)
    assert result.content_yield == pytest.approx(0.01)
```

- [ ] **Step 6: Run coverage test and verify RED**

Run: `pytest -q tests/formats/jpeg/test_repair_validate.py -k source_relative_entropy`

Expected: fails because loadable output currently returns `content_yield=1.0`.

- [ ] **Step 7: Derive content yield from proof metrics**

Read `source_entropy_bytes` and `preserved_entropy_bytes` from plan assumptions, validate their bounds, and set `entropy_preservation`. Set `content_yield` to `min(entropy_preservation, coefficient_coverage)` when either is source-relative; use `1.0` only for a complete original or a plan carrying `full_stream_verified=1` with both coverages equal to one.

- [ ] **Step 8: Prefer honest coverage in candidate ranking**

In `_semantic_gain` and `_total_score`, weight `full_stream_verified`, `coefficient_coverage`, and `entropy_preservation` ahead of decoded pixel count. A loadable preview with 0.01 coverage must rank below a loadable candidate with 0.5 coverage.

- [ ] **Step 9: Run Task 4 tests and commit**

Run: `pytest -q tests/formats/jpeg/test_parse_detect.py tests/formats/jpeg/test_repair_validate.py tests/core/test_candidates.py`

Expected: all selected tests pass.

Commit: `git commit -m "fix: require JPEG evidence and honest coverage"`

### Task 5: Optimized-Huffman Full-Stream Solver Core

**Files:**
- Create: `src/recover_tool/formats/jpeg/optimized_huffman.py`
- Modify: `src/recover_tool/formats/jpeg/huffman_inference.py:230-317,396-751`
- Create: `tests/formats/jpeg/test_optimized_huffman.py`

**Interfaces:**
- Produces: `BlockBoundary(component: int, block_index: int, start_bit: int, end_bit: int, dc_value: int, symbols: tuple[int, ...])`.
- Produces: `McuConstraintState(bit_cursor: int, mcu_index: int, block_phase: int, dc_predictors: tuple[int, int, int], tables: tuple[HuffmanTable, ...], frequencies: tuple[tuple[int, ...], ...], boundaries: tuple[BlockBoundary, ...])`.
- Produces: `OptimizedHuffmanProof(tables: tuple[HuffmanTable, ...], boundaries: tuple[BlockBoundary, ...], mcu_count: int, entropy_bits: int, clean_end: bool, roundtrip_exact: bool, fixed_point: bool)`.
- Produces: `generate_optimal_huffman_table(frequencies: tuple[int, ...], table_class: int, selector: int) -> HuffmanTable`.
- Produces: `solve_optimized_huffman(entropy: bytes, known_tables: tuple[HuffmanTable, ...], *, horizons: tuple[int, ...], beam_size: int) -> tuple[OptimizedHuffmanProof, ...]`.

- [ ] **Step 1: Write failing independent-block-boundary tests**

```python
def test_four_y_blocks_keep_independent_legal_boundaries_before_chroma():
    entropy, known, expected = _synthetic_420_optimized_entropy(mcus=2)
    proofs = solve_optimized_huffman(entropy, known, horizons=(1, 2), beam_size=64)
    proof = next(item for item in proofs if item.roundtrip_exact)
    first = proof.boundaries[:6]
    assert [item.block_index for item in first] == [0, 1, 2, 3, 0, 0]
    assert all(left.end_bit == right.start_bit for left, right in zip(first, first[1:]))
```

- [ ] **Step 2: Run the boundary test and verify RED**

Run: `pytest -q tests/formats/jpeg/test_optimized_huffman.py -k independent_legal_boundaries`

Expected: collection fails because `optimized_huffman.py` does not exist.

- [ ] **Step 3: Implement canonical 1-to-16-bit partial-tree state**

Reuse `_legal_code_addition`, `_canonical_count_vectors`, and known table decoding from `huffman_inference.py`, exposing public wrappers without changing their semantics. State expansion must reject prefix conflicts, invalid DC category symbols, invalid AC run/size symbols, coefficient overflow beyond zigzag 63, and incomplete blocks.

- [ ] **Step 4: Implement six-block MCU advancement**

Advance phases in the exact order `Y0,Y1,Y2,Y3,Cb,Cr`. Commit a `BlockBoundary` only after DC amplitude and all AC symbols complete the block. Carry separate DC predictors for Y/Cb/Cr.

- [ ] **Step 5: Write and run failing 16-bit-code tests**

```python
def test_solver_accepts_legal_sixteen_bit_ac_code():
    entropy, known = _entropy_requiring_sixteen_bit_ac_symbol()
    proofs = solve_optimized_huffman(entropy, known, horizons=(1,), beam_size=64)
    assert any(max(code.bit_length for code in proof.tables[-1].codes) == 16 for proof in proofs)
```

Run: `pytest -q tests/formats/jpeg/test_optimized_huffman.py -k sixteen_bit`

Expected before implementation: no proof survives because the existing inference path caps unknown AC code lengths at eight.

- [ ] **Step 6: Implement IJG-compatible optimal-table generation**

Port the length-limited Huffman procedure from IJG's `jpeg_gen_optimal_table`: add a pseudo-symbol 256, merge the two least frequent symbols, derive code lengths, redistribute lengths greater than sixteen, remove the pseudo-symbol, and serialize canonical counts/symbols. Preserve deterministic symbol ordering on frequency ties.

- [ ] **Step 7: Write and run fixed-point tests**

```python
def test_optimal_table_is_a_frequency_fixed_point():
    frequencies = tuple(9 if i == 0 else 3 if i in (1, 2) else 0 for i in range(256))
    table = generate_optimal_huffman_table(frequencies, 1, 0)
    assert generate_optimal_huffman_table(frequencies, 1, 0) == table
    assert table.symbols == (0, 1, 2)
```

Run: `pytest -q tests/formats/jpeg/test_optimized_huffman.py -k fixed_point`

Expected after implementation: pass.

- [ ] **Step 8: Add staged horizons and deterministic beam ranking**

At each requested horizon retain states ranked by completed MCUs, clean block boundaries, fixed known-table matches, prior-table distance, and lexical table serialization. Deduplicate by `(bit_cursor, phase, dc_predictors, serialized_partial_tables)`.

- [ ] **Step 9: Add clean-end and byte-exact round-trip proof**

Full survivors must consume the logical entropy, leave at most seven all-one pad bits, regenerate canonical tables from their frequencies, and re-encode all recorded symbols/amplitudes through byte stuffing to exactly the source entropy bytes.

- [ ] **Step 10: Run solver tests and commit**

Run: `pytest -q tests/formats/jpeg/test_optimized_huffman.py tests/formats/jpeg/test_huffman_inference.py`

Expected: all selected tests pass.

Commit: `git commit -m "feat: solve optimized JPEG Huffman tables"`

### Task 6: Integrate Full Solver into Hard JPEG Repair

**Files:**
- Modify: `src/recover_tool/formats/jpeg/repair.py:3384-3959,5741-6251`
- Modify: `src/recover_tool/formats/jpeg/validate.py:245-360`
- Modify: `src/recover_tool/pipeline.py:744-781`
- Test: `tests/formats/jpeg/test_hard_recovery.py`
- Test: `tests/formats/jpeg/test_repair_validate.py`

**Interfaces:**
- Consumes: `solve_optimized_huffman(...) -> tuple[OptimizedHuffmanProof, ...]`.
- Produces plan `jpeg.optimized_huffman_full_recovery` with assumptions `source_entropy_bytes`, `preserved_entropy_bytes`, `full_stream_verified=1`, `roundtrip_exact=1`, `optimal_table_fixed_point=1`, `mcu_count`, `width`, and `height`.

- [ ] **Step 1: Write failing full-plan serialization test**

```python
def test_proven_optimized_tables_publish_full_entropy_without_prefix_fallback():
    damaged, proof = _damaged_header_with_proven_full_entropy()
    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), optimized_proofs=(proof,))
    plan = next(item for item in plans if item.name == "jpeg.optimized_huffman_full_recovery")
    repaired = apply_patch_plan(damaged, plan)
    result = validate_jpeg_bytes(repaired, recovery_plan=plan)
    assert result.loadable
    assert result.metrics["full_stream_verified"] == 1
    assert result.content_yield == 1.0
```

- [ ] **Step 2: Run integration test and verify RED**

Run: `pytest -q tests/formats/jpeg/test_hard_recovery.py -k optimized_tables_publish_full_entropy`

Expected: fails because `generate_hard_jpeg_plans` has no optimized-proof path.

- [ ] **Step 3: Serialize SOF0, DHT, and SOS around unchanged entropy**

Build standard three-component 4:2:0 SOF0 and `Y=00,Cb/Cr=11` SOS for the first profile. Serialize all four proven DHTs. Copy APP/DQT/ICC bytes and the complete source entropy unchanged. Generate dimension candidates only where `ceil(width/16) * ceil(height/16) == proof.mcu_count`; rank with existing EXIF/prior geometry and seam evidence.

- [ ] **Step 4: Run the full solver before partial fallbacks**

In `generate_hard_jpeg_plans`, attempt full optimized recovery after exact structural/header recovery and before `_headerless_420_recovery_plans`, Annex-K, or preview plans. Do not return early merely because a short prior prefix exists.

- [ ] **Step 5: Bind validation metrics to the exact output**

Add `output_sha256=<digest>` and all proof assumptions. `validate_jpeg` must verify the digest, equal source/preserved entropy counts, coefficient coverage one, and the three proof flags before reporting full content yield.

- [ ] **Step 6: Add a non-regression test for unresolved entropy**

```python
def test_unproven_hard_jpeg_remains_partial_and_honest():
    plans = generate_hard_jpeg_plans(_ambiguous_entropy(), parse_jpeg(_ambiguous_entropy()))
    assert all("full_stream_verified=1" not in plan.assumptions for plan in plans)
    assert all(plan.name != "jpeg.optimized_huffman_full_recovery" for plan in plans)
```

- [ ] **Step 7: Run hard-JPEG tests and commit**

Run: `pytest -q tests/formats/jpeg/test_hard_recovery.py tests/formats/jpeg/test_repair_validate.py`

Expected: all selected tests pass.

Commit: `git commit -m "feat: integrate full optimized JPEG recovery"`

### Task 7: Targeted Preliminary Evaluation

**Files:**
- Modify when diagnostics expose a tested defect: only files from Tasks 1-6.
- Output: `.artifacts/recovertool-6.0-targeted/`

**Interfaces:**
- Consumes the normal CLI and preliminary inputs.
- Produces targeted audit JSON and repaired outputs for EML, PDF, `09`, `26`, `69`, and `70`.

- [ ] **Step 1: Run focused unit suites**

Run: `pytest -q tests/core tests/evaluation tests/formats/eml tests/formats/pdf tests/formats/jpeg`

Expected: zero failures.

- [ ] **Step 2: Run all twenty EML inputs with unlimited configured repair budget**

Use the documented CLI with bundled priors, no deadline, and output `.artifacts/recovertool-6.0-targeted/eml`. Parse every output using `BytesParser(policy=policy.default)` and assert strict transfer decoding, CRLF, no U+FFFD/NUL, non-empty text where source evidence exists, and `.txt` equality after newline normalization.

- [ ] **Step 3: Run all twenty PDF inputs**

Output to `.artifacts/recovertool-6.0-targeted/pdf`. Assert every selected PDF opens through both the internal parser and an installed PDF renderer, every TXT is valid UTF-8, and text exclusions are high-confidence and reversible in audit JSON.

- [ ] **Step 4: Run the four hard JPEGs with no deadline**

Output to `.artifacts/recovertool-6.0-targeted/jpeg`. Record for each sample: dimensions, source entropy bytes, preserved entropy bytes, entropy preservation, coefficient coverage, clean-end, fixed-point, round-trip proof, and whether a full candidate exists.

- [ ] **Step 5: Compare against the 5.x baseline**

Reject any EML/PDF artifact whose source-supported text or image coverage falls. Reject any JPEG artifact that reports higher content yield without higher source-relative coverage. Keep unresolved hard JPEGs explicitly partial.

- [ ] **Step 6: Commit only tested diagnostic fixes**

For each reproduced defect, add a failing regression test, verify RED, implement the minimal fix, verify GREEN, then commit the affected files with a specific `fix:` message.

### Task 8: Full Preliminary Gate and 6.0 Release

**Files:**
- Modify: `README.md`
- Modify: `pyproject.toml`
- Create: `初赛正式提交_6.0/recover/*`
- Create: `初赛正式提交_6.0/results.xlsx`

**Interfaces:**
- Produces a closed competition submission package and final audit report.

- [ ] **Step 1: Run the complete test suite**

Run: `pytest -q`

Expected: zero failures and exit code 0.

- [ ] **Step 2: Run all ninety inputs without a deadline**

Use bundled offline priors and all repair/extraction features. Write intermediate output to `.artifacts/recovertool-6.0-full` so the verified 5.x package remains untouched.

- [ ] **Step 3: Audit classification and package closure**

Assert counts `PDF=20`, `JPEG=20`, `EML=20`, `UNKNOWN=30`; assert `50` has no target row and `62` has `JPG | 62.jpg | 62.jpg`; assert exactly sixty result rows; assert every filename referenced by `results.xlsx` exists and every submitted target/artifact is referenced.

- [ ] **Step 4: Audit display and content validity**

Strictly parse/load all EML, PDF, and JPEG outputs. Reject blank, black/gray-only, garbled, or zero-content main outputs. Validate TXT as UTF-8 and scan for U+FFFD, NUL, residual QP/base64 blocks, and unjustified truncation warnings. Confirm all JPEG content metrics are source-relative.

- [ ] **Step 5: Publish the score-monotonic package**

Copy only artifacts that pass the 6.0 gates to `初赛正式提交_6.0`. If a 6.0 candidate is worse than the current verified candidate, retain the verified candidate and record the reason in the audit. Generate `results.xlsx` from the final selected set.

- [ ] **Step 6: Update version and README**

Set the project version to `6.0.0`. Document installation, normal single/batch commands, unlimited-budget command, default offline priors, input/output layout, audit metrics, submission generation, and honest known limits for ambiguous optimized JPEG tables.

- [ ] **Step 7: Run fresh release verification**

Run the complete test suite again, rerun the submission closure checker, and compute SHA-256 manifests for `初赛正式提交_6.0`. Read the full outputs and confirm zero failures before claiming completion.

- [ ] **Step 8: Commit RecoverTool 6.0**

Stage only source, tests, README, project metadata, and intentional packaged outputs. Commit with:

`git commit -m "release: package RecoverTool 6.0"`

Do not push; the user will push later.
