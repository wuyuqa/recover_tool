# Damaged File Recovery Tool Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Windows-native Python 3.11 offline tool that identifies damaged JPEG/PDF/EML files or UNKNOWN, locates structural damage, creates evidence-based repair candidates, and selects a validated result without using filenames or reference answers.

**Architecture:** Use a `src`-layout package with immutable shared contracts, format-specific detector/parser/repair/validator modules, and a common bounded candidate pipeline. Keep reference-aware corpus loading and official-like scoring under an `evaluation` package that the runtime CLI never imports. Implement format support as independently testable vertical increments, then integrate confidence fusion, UNKNOWN escalation, batch isolation, and competition gates.

**Tech Stack:** Python 3.11; standard library (`dataclasses`, `email`, `hashlib`, `json`, `multiprocessing`, `pathlib`, `zlib`); Pillow 12.3.0; pypdf 6.14.2; pikepdf 10.11.0; pypdfium2 5.12.1; pytest 9.1.1; Hypothesis 6.164.0; pytest-timeout 2.4.0.

## Global Constraints

- Target Windows 10/11 x64 and Python `==3.11.*`; CPU execution is mandatory and GPU is out of scope for the first release.
- Runtime code must contain no network request, upload, telemetry, or remote model path.
- Runtime inference must not use filename, file number, difficulty suffix, directory position, reference hash, or preset answer as a feature.
- Runtime package `recover_tool` must never import `recover_tool.evaluation`; reference data is evaluation-only.
- Core type detection, structure diagnosis, patch planning, JPEG/PDF/EML reconstruction, and candidate ranking are self-developed.
- Third-party libraries are validators and renderers only; do not invoke them to perform the core repair.
- Input files are read-only. Write candidates to a temporary directory and atomically publish only the selected result.
- Preserve original compressed streams, JPEG entropy/DCT data, and encoded MIME bodies whenever structurally possible.
- Every high-cost search is bounded; JPEG dimension candidates are capped at three.
- UNKNOWN is not an early-drop condition. Ambiguous and low-confidence files receive bounded format-specific diagnosis before final UNKNOWN.
- The complete 90-file batch must finish clearly below 120 minutes on the target Windows machine.
- Follow TDD: each behavior starts with a failing test, then minimal implementation, verification, and a focused commit.

---

## Planned File Structure

```text
pyproject.toml
requirements.txt
requirements-dev.txt
THIRD_PARTY_LICENSES.md
src/recover_tool/
  __init__.py
  cli.py
  pipeline.py
  core/
    model.py
    io.py
    patches.py
    candidates.py
    audit.py
  detection/
    fusion.py
  formats/
    jpeg/
      model.py
      detect.py
      parse.py
      entropy.py
      coefficients.py
      repair.py
      validate.py
    pdf/
      model.py
      detect.py
      tokenize.py
      parse.py
      repair.py
      serialize.py
      validate.py
    eml/
      model.py
      detect.py
      parse.py
      repair.py
      validate.py
  evaluation/
    corpus.py
    mutations.py
    metrics.py
    gate.py
tests/
  builders/
    jpeg.py
    pdf.py
    eml.py
  core/
  formats/jpeg/
  formats/pdf/
  formats/eml/
  detection/
  evaluation/
  integration/
```

Each file has one responsibility. Format modules may depend on `core.model` and their own format model; core modules never depend on a format implementation. `pipeline.py` is the only runtime orchestration layer allowed to import all three formats.

---

### Task 1: Project Foundation and Immutable Contracts

**Files:**
- Create: `pyproject.toml`
- Create: `requirements.txt`
- Create: `requirements-dev.txt`
- Create: `THIRD_PARTY_LICENSES.md`
- Create: `src/recover_tool/__init__.py`
- Create: `src/recover_tool/core/model.py`
- Test: `tests/core/test_model.py`

**Interfaces:**
- Produces: `FileType`, `DecisionState`, `Evidence`, `FormatEvidence`, `DetectionResult`, `DamagePrecision`, `DamageIssue`, `PatchOpKind`, `PatchOp`, `PatchPlan`, `ValidationResult`, and `CandidateResult`.
- All later tasks import these exact names from `recover_tool.core.model`.

- [ ] **Step 1: Write failing contract tests**

```python
from dataclasses import FrozenInstanceError
import pytest

from recover_tool.core.model import (
    DecisionState,
    Evidence,
    FileType,
    FormatEvidence,
    PatchOp,
    PatchOpKind,
    PatchPlan,
)


def test_contracts_are_immutable_and_type_names_are_stable():
    evidence = Evidence("jpeg.dqt", 0.25, 12, "valid DQT")
    result = FormatEvidence(FileType.JPEG, 0.75, (evidence,), (), 1.0)
    assert result.file_type is FileType.JPEG
    assert DecisionState.UNKNOWN_CANDIDATE.value == "unknown_candidate"
    with pytest.raises(FrozenInstanceError):
        evidence.weight = 1.0


def test_patch_plan_rejects_negative_offsets():
    with pytest.raises(ValueError, match="offset"):
        PatchPlan("bad", (PatchOp(PatchOpKind.INSERT, -1, 0, b"x", "bad"),), (), 1.0)
```

- [ ] **Step 2: Run tests and confirm import failure**

Run: `py -3.11 -m pytest tests/core/test_model.py -v`

Expected: FAIL with `ModuleNotFoundError: No module named 'recover_tool'`.

- [ ] **Step 3: Add exact package metadata and pinned dependencies**

```toml
[build-system]
requires = ["setuptools>=80.9.0"]
build-backend = "setuptools.build_meta"

[project]
name = "recover-tool"
version = "0.1.0"
requires-python = "==3.11.*"
dependencies = [
  "Pillow==12.3.0",
  "pypdf==6.14.2",
  "pikepdf==10.11.0",
  "pypdfium2==5.12.1",
]

[project.scripts]
recover-tool = "recover_tool.cli:main"

[tool.setuptools.packages.find]
where = ["src"]

[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = "-ra --strict-markers"
markers = ["integration: requires the local competition dataset"]
```

Set `requirements.txt` to the four exact runtime pins above. Set `requirements-dev.txt` to those four lines plus `pytest==9.1.1`, `hypothesis==6.164.0`, and `pytest-timeout==2.4.0`. Record package name, version, license expression, project URL, and runtime purpose in `THIRD_PARTY_LICENSES.md`.

- [ ] **Step 4: Implement the shared contracts**

```python
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Mapping


class FileType(str, Enum):
    JPEG = "JPEG"
    PDF = "PDF"
    EML = "EML"
    UNKNOWN = "UNKNOWN"


class DecisionState(str, Enum):
    CONFIDENT = "confident"
    AMBIGUOUS = "ambiguous"
    UNKNOWN_CANDIDATE = "unknown_candidate"
    FINAL_UNKNOWN = "final_unknown"


@dataclass(frozen=True, slots=True)
class Evidence:
    code: str
    weight: float
    offset: int | None
    detail: str


@dataclass(frozen=True, slots=True)
class FormatEvidence:
    file_type: FileType
    score: float
    evidence: tuple[Evidence, ...]
    conflicts: tuple[Evidence, ...]
    coverage: float


@dataclass(frozen=True, slots=True)
class DetectionResult:
    selected: FileType | None
    state: DecisionState
    scores: Mapping[FileType, float]
    evidence: tuple[Evidence, ...]
    conflicts: tuple[Evidence, ...]
    coverage: float


class DamagePrecision(str, Enum):
    EXACT = "exact"
    BOUNDED = "bounded"


@dataclass(frozen=True, slots=True)
class DamageIssue:
    file_type: FileType
    offset: int
    end_offset: int
    precision: DamagePrecision
    category: str
    severity: int
    evidence: tuple[Evidence, ...]
    strategies: tuple[str, ...]


class PatchOpKind(str, Enum):
    INSERT = "insert"
    REPLACE = "replace"
    DELETE = "delete"


@dataclass(frozen=True, slots=True)
class PatchOp:
    kind: PatchOpKind
    offset: int
    delete_length: int
    data: bytes
    reason: str

    def __post_init__(self) -> None:
        if self.offset < 0:
            raise ValueError("offset must be non-negative")
        if self.delete_length < 0:
            raise ValueError("delete_length must be non-negative")


@dataclass(frozen=True, slots=True)
class PatchPlan:
    name: str
    operations: tuple[PatchOp, ...]
    assumptions: tuple[str, ...]
    estimated_cost: float
    source_preservation: float


@dataclass(frozen=True, slots=True)
class ValidationResult:
    loadable: bool
    structural_score: float
    content_yield: float
    warnings: tuple[str, ...]
    metrics: Mapping[str, float | int | str | bool]


@dataclass(frozen=True, slots=True)
class CandidateResult:
    plan: PatchPlan
    output_path: Path
    validation: ValidationResult
    total_score: float
```

- [ ] **Step 5: Run tests and commit**

Run: `py -3.11 -m pip install -e . -r requirements-dev.txt && py -3.11 -m pytest tests/core/test_model.py -v`

Expected: 2 tests PASS.

```bash
git add pyproject.toml requirements.txt requirements-dev.txt THIRD_PARTY_LICENSES.md src/recover_tool tests/core/test_model.py
git commit -m "build: add recovery tool contracts and dependencies"
```

---

### Task 2: Read-Only I/O, Patch Execution, and Audit Records

**Files:**
- Create: `src/recover_tool/core/io.py`
- Create: `src/recover_tool/core/patches.py`
- Create: `src/recover_tool/core/audit.py`
- Test: `tests/core/test_io_patches_audit.py`

**Interfaces:**
- Consumes: `PatchPlan`, `DetectionResult`, `DamageIssue`, `CandidateResult`.
- Produces: `SourceArtifact`, `read_source(path, max_bytes)`, `apply_patch_plan(source, plan)`, `atomic_publish(data, target)`, and `write_audit(path, payload)`.

- [ ] **Step 1: Write failing tests for non-overlapping patches and atomic output**

```python
import json
from pathlib import Path
import pytest

from recover_tool.core.model import PatchOp, PatchOpKind, PatchPlan
from recover_tool.core.patches import apply_patch_plan
from recover_tool.core.io import atomic_publish, read_source


def test_patch_operations_use_original_source_offsets():
    plan = PatchPlan(
        "repair",
        (
            PatchOp(PatchOpKind.INSERT, 1, 0, b"X", "insert"),
            PatchOp(PatchOpKind.REPLACE, 3, 2, b"YZ", "replace"),
        ),
        (),
        0.1,
        0.8,
    )
    assert apply_patch_plan(b"abcdef", plan) == b"aXbcYZf"


def test_overlapping_patch_operations_are_rejected():
    plan = PatchPlan(
        "overlap",
        (
            PatchOp(PatchOpKind.DELETE, 1, 3, b"", "first"),
            PatchOp(PatchOpKind.REPLACE, 2, 1, b"x", "second"),
        ),
        (),
        0.1,
        0.5,
    )
    with pytest.raises(ValueError, match="overlap"):
        apply_patch_plan(b"abcdef", plan)


def test_read_and_atomic_publish(tmp_path: Path):
    source = tmp_path / "source"
    source.write_bytes(b"abc")
    artifact = read_source(source, max_bytes=8)
    assert artifact.data == b"abc"
    assert len(artifact.sha256) == 64
    target = tmp_path / "recover" / "01.jpg"
    atomic_publish(b"fixed", target)
    assert target.read_bytes() == b"fixed"
```

- [ ] **Step 2: Run the focused tests and verify failure**

Run: `py -3.11 -m pytest tests/core/test_io_patches_audit.py -v`

Expected: FAIL because `core.io` and `core.patches` do not exist.

- [ ] **Step 3: Implement source-offset patching and read-only artifacts**

```python
@dataclass(frozen=True, slots=True)
class SourceArtifact:
    path: Path
    size: int
    sha256: str
    data: bytes


def apply_patch_plan(source: bytes, plan: PatchPlan) -> bytes:
    operations = sorted(plan.operations, key=lambda op: (op.offset, op.delete_length))
    cursor = 0
    output: list[bytes] = []
    for op in operations:
        if op.offset < cursor:
            raise ValueError("patch operations overlap")
        if op.offset + op.delete_length > len(source):
            raise ValueError("patch operation exceeds source")
        output.append(source[cursor:op.offset])
        output.append(op.data)
        cursor = op.offset + op.delete_length
    output.append(source[cursor:])
    return b"".join(output)
```

Implement `read_source` with `Path.open("rb")`, a size check before reading, and SHA-256 over the exact bytes. Implement `atomic_publish` by writing to a UUID-named sibling temporary file, flushing and calling `os.fsync`, then `os.replace`. Never modify source permissions or bytes.

- [ ] **Step 4: Implement deterministic JSON audit serialization**

`write_audit` must convert enums to `.value`, paths to strings, bytes to hexadecimal only when explicitly supplied as evidence, sort dictionary keys, use UTF-8, and publish atomically. Add a test that reads the JSON and asserts keys `source_sha256`, `detection`, `issues`, `candidates`, and `selected` occur exactly once.

- [ ] **Step 5: Run tests and commit**

Run: `py -3.11 -m pytest tests/core -v`

Expected: all core tests PASS.

```bash
git add src/recover_tool/core tests/core
git commit -m "feat: add safe patch execution and audit output"
```

---

### Task 3: Evaluation-Only Corpus, Mutation, and Official-Like Metrics

**Files:**
- Create: `src/recover_tool/evaluation/corpus.py`
- Create: `src/recover_tool/evaluation/mutations.py`
- Create: `src/recover_tool/evaluation/metrics.py`
- Test: `tests/evaluation/test_corpus_mutations_metrics.py`
- Test: `tests/evaluation/test_runtime_isolation.py`

**Interfaces:**
- Produces: `CorpusPair`, `iter_training_pairs(root)`, `MutationSpec`, `apply_mutation(data, spec)`, `normalized_lcs(reference, recovered)`, and `pixel_match(reference_path, recovered_path)`.
- Runtime modules must not import any of these interfaces.

- [ ] **Step 1: Write failing tests for exact deletion mutations and LCS**

```python
from recover_tool.evaluation.metrics import normalized_lcs
from recover_tool.evaluation.mutations import MutationSpec, apply_mutation


def test_multiple_deletions_use_original_offsets():
    spec = MutationSpec(seed=7, deletions=((1, 3), (6, 8)), replacements=(), zero_ranges=())
    assert apply_mutation(b"abcdefghij", spec) == b"adefij"


def test_normalized_lcs_tolerates_reordered_or_missing_text_only_by_lcs():
    assert normalized_lcs("abcdef", "abxef") == 4 / 6
    assert normalized_lcs("", "anything") == 0.0
```

- [ ] **Step 2: Run tests and verify missing-module failure**

Run: `py -3.11 -m pytest tests/evaluation -v`

Expected: FAIL on missing evaluation modules.

- [ ] **Step 3: Implement deterministic mutation and memory-bounded LCS**

Implement deletion spans as sorted, non-overlapping half-open source ranges. Apply replacements and zero ranges only after validating that no operation overlaps another. Implement LCS with two rows of length `min(len(a), len(b)) + 1`, returning `lcs_length / max(1, len(reference))`.

```python
@dataclass(frozen=True, slots=True)
class MutationSpec:
    seed: int
    deletions: tuple[tuple[int, int], ...]
    replacements: tuple[tuple[int, int], ...]
    zero_ranges: tuple[tuple[int, int], ...]
```

- [ ] **Step 4: Implement dataset pairing without exposing it to runtime**

`iter_training_pairs(root)` must match `damaged/NN_score` to exactly one main file with suffix `.jpg`, `.pdf`, or `.eml` under `reference/NN`. It must reject duplicates, missing references, and unexpected extensions. `CorpusPair` stores `file_id`, `difficulty`, `file_type`, `damaged_path`, and `reference_path`; no runtime model accepts `CorpusPair`.

- [ ] **Step 5: Add pixel metric and import-isolation test**

Use Pillow to convert both images to RGB. Return 0 when dimensions differ. Otherwise compute exact equal RGB channel values divided by `width * height * 3`; do not resize either image.

Parse all Python files outside `src/recover_tool/evaluation` with `ast` and fail if an `Import` or `ImportFrom` contains `recover_tool.evaluation`.

- [ ] **Step 6: Run tests and commit**

Run: `py -3.11 -m pytest tests/evaluation -v`

Expected: all evaluation tests PASS.

```bash
git add src/recover_tool/evaluation tests/evaluation
git commit -m "test: add isolated corruption and scoring harness"
```

---

### Task 4: JPEG Structural Parser and Multi-Evidence Detector

**Files:**
- Create: `src/recover_tool/formats/jpeg/model.py`
- Create: `src/recover_tool/formats/jpeg/entropy.py`
- Create: `src/recover_tool/formats/jpeg/parse.py`
- Create: `src/recover_tool/formats/jpeg/detect.py`
- Create: `tests/builders/jpeg.py`
- Test: `tests/formats/jpeg/test_parse_detect.py`

**Interfaces:**
- Produces: `JpegSegment`, `JpegFrame`, `JpegScan`, `JpegStructure`, `parse_jpeg(data)`, `iter_entropy_events(data, start)`, and `detect_jpeg(data) -> FormatEvidence`.
- Later JPEG repair functions consume `JpegStructure` without reparsing bytes.

- [ ] **Step 1: Write failing tests for headerless JPEG and entropy escaping**

```python
from recover_tool.core.model import FileType
from recover_tool.formats.jpeg.detect import detect_jpeg
from recover_tool.formats.jpeg.entropy import iter_entropy_events
from tests.builders.jpeg import baseline_jpeg


def test_headerless_jpeg_is_detected_from_independent_segments():
    clean = baseline_jpeg(size=(16, 16), color=(10, 20, 30))
    damaged = clean[2:]
    evidence = detect_jpeg(damaged)
    assert evidence.file_type is FileType.JPEG
    assert evidence.score >= 0.70
    assert {item.code for item in evidence.evidence} >= {"jpeg.dqt", "jpeg.sof", "jpeg.sos"}


def test_entropy_ff00_is_data_and_rst_is_marker():
    events = list(iter_entropy_events(b"\x11\xff\x00\x22\xff\xd0\x33\xff\xd9", 0))
    assert [(event.kind, event.marker) for event in events] == [
        ("stuffed", 0x00),
        ("restart", 0xD0),
        ("end", 0xD9),
    ]


def test_single_jfif_word_does_not_identify_random_data():
    assert detect_jpeg(b"random JFIF\x00 text").score < 0.35
```

- [ ] **Step 2: Run tests and verify failure**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_parse_detect.py -v`

Expected: FAIL on missing JPEG modules.

- [ ] **Step 3: Implement the marker and entropy state machine**

In `HEADER`, accept standalone SOI/EOI/RST markers and length-bearing APPn/DQT/DHT/SOF/DRI/SOS/COM markers. A length-bearing segment is valid only when `length >= 2` and its declared end is within the source. When declared length is invalid, record a bounded issue and search forward for the next `FF` followed by a legal marker; do not treat `FF 00` as a header marker.

In `ENTROPY`, use this exact branch order:

```python
if next_byte == 0x00:
    yield EntropyEvent("stuffed", offset, 0x00)
elif 0xD0 <= next_byte <= 0xD7:
    yield EntropyEvent("restart", offset, next_byte)
elif next_byte == 0xD9:
    yield EntropyEvent("end", offset, next_byte)
elif next_byte == 0xFF:
    yield EntropyEvent("fill", offset, next_byte)
else:
    yield EntropyEvent("marker", offset, next_byte)
```

- [ ] **Step 4: Implement deterministic evidence scoring**

Award independent positive weights: APP identifier `0.10`, valid DQT `0.20`, valid SOF `0.20`, valid DHT `0.15`, valid SOS `0.20`, coherent entropy escaping/restart/end `0.20`, EOI `0.05`. Cap the sum at 1.0. Apply conflicts: impossible segment length `-0.15`, invalid SOF dimensions/components `-0.25`, SOS references missing frame components `-0.20`, and no evidence outside a literal identifier `-0.30`. Store every contribution as `Evidence`; never inspect the path or filename.

- [ ] **Step 5: Add mutation properties and run tests**

Use Hypothesis to delete 0 to 10 bytes from the first 32 bytes of a Pillow-generated JPEG. Assert `detect_jpeg` never raises, scores remain within `[0, 1]`, and removing only SOI still scores at least 0.70.

Run: `py -3.11 -m pytest tests/formats/jpeg/test_parse_detect.py -v`

Expected: all JPEG parser/detector tests PASS.

- [ ] **Step 6: Commit**

```bash
git add src/recover_tool/formats/jpeg tests/builders/jpeg.py tests/formats/jpeg/test_parse_detect.py
git commit -m "feat: add resilient JPEG structure detection"
```

---

### Task 5: JPEG Deterministic Diagnosis, Repair, and Validation

**Files:**
- Create: `src/recover_tool/formats/jpeg/repair.py`
- Create: `src/recover_tool/formats/jpeg/validate.py`
- Test: `tests/formats/jpeg/test_repair_validate.py`

**Interfaces:**
- Produces: `diagnose_jpeg(data, structure) -> tuple[DamageIssue, ...]`, `generate_jpeg_plans(data, structure, max_candidates=3) -> tuple[PatchPlan, ...]`, and `validate_jpeg(path) -> ValidationResult`.
- Candidate generation returns deterministic minimal plans before inferred plans.

- [ ] **Step 1: Write failing tests for SOI/EOI repair and source preservation**

```python
from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.repair import generate_jpeg_plans
from tests.builders.jpeg import baseline_jpeg


def test_missing_soi_and_eoi_are_restored_without_changing_middle_bytes():
    clean = baseline_jpeg(size=(24, 16), color=(50, 60, 70))
    damaged = clean[2:-2]
    plans = generate_jpeg_plans(damaged, parse_jpeg(damaged))
    repaired = apply_patch_plan(damaged, plans[0])
    assert repaired[:2] == b"\xff\xd8"
    assert repaired[-2:] == b"\xff\xd9"
    assert repaired[2:-2] == damaged
    assert plans[0].assumptions == ()
```

- [ ] **Step 2: Run test and verify missing repair module**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_repair_validate.py -v`

Expected: FAIL on missing `repair.py`.

- [ ] **Step 3: Implement exact and bounded damage issues**

Create exact issues for absent SOI/EOI, invalid marker lengths, missing required table references, and invalid SOS component selectors. Create bounded issues from the last valid segment end to the next resynchronized marker when bytes are missing but the exact original position is unknowable.

Tier 1 plans may only insert `FFD8`, `FFD9`, or a field value fully determined by surviving syntax. Tier 2 may replace a segment length with `next_valid_marker_offset - marker_offset` only when the inferred payload passes that marker's internal grammar.

- [ ] **Step 4: Implement independent JPEG validation**

Open the path with Pillow, call `image.verify()`, reopen, call `image.load()`, convert to RGB, and count non-uniform pixels. Return metrics `width`, `height`, `decoded_pixels`, `non_uniform_pixels`, `scan_count`, and `warning_count`. `loadable` is false on any exception or zero dimensions. Do not set `ImageFile.LOAD_TRUNCATED_IMAGES` in the strict validator.

- [ ] **Step 5: Add invalid-length and no-regression tests**

Build a JPEG, delete two bytes inside a DQT payload, and assert the diagnosis reports `jpeg.segment_length_mismatch` with `DamagePrecision.BOUNDED`. Assert no plan replaces a DQT value with a guessed value. Validate a Tier 1 repaired JPEG and assert `loadable is True` and `decoded_pixels == width * height`.

- [ ] **Step 6: Run tests and commit**

Run: `py -3.11 -m pytest tests/formats/jpeg -v`

Expected: all JPEG tests PASS.

```bash
git add src/recover_tool/formats/jpeg tests/formats/jpeg
git commit -m "feat: add deterministic JPEG repair and validation"
```

---

### Task 6: JPEG Hard-Recovery Candidates Without Pixel Re-encoding

**Files:**
- Create: `src/recover_tool/formats/jpeg/coefficients.py`
- Modify: `src/recover_tool/formats/jpeg/repair.py`
- Modify: `src/recover_tool/formats/jpeg/validate.py`
- Test: `tests/formats/jpeg/test_hard_recovery.py`

**Interfaces:**
- Produces: `HuffmanTable`, `CoefficientGrid`, `recover_dimension_candidates(exact_metadata: tuple[int, int] | None, thumbnail_ratio: tuple[int, int] | None, mcu_count: int, sampling: tuple[int, int], limit: int = 3) -> tuple[tuple[int, int], ...]`, `build_huffman_table(payload: bytes) -> HuffmanTable`, `decode_scan_coefficients(scan_bytes: bytes, frame: JpegFrame, scan: JpegScan, huffman_tables: Mapping[tuple[int, int], HuffmanTable], restart_interval: int | None) -> CoefficientGrid`, `encode_scan_coefficients(grid: CoefficientGrid, frame: JpegFrame, scan: JpegScan, huffman_tables: Mapping[tuple[int, int], HuffmanTable], restart_interval: int | None) -> bytes`, and `generate_hard_jpeg_plans(data: bytes, structure: JpegStructure, max_candidates: int = 3) -> tuple[PatchPlan, ...]`.
- Guarantees: no hard candidate decodes pixels and re-encodes them through Pillow.

- [ ] **Step 1: Write failing tests for dimension priority and candidate cap**

```python
from recover_tool.formats.jpeg.repair import recover_dimension_candidates


def test_exact_exif_dimensions_beat_ratio_search():
    candidates = recover_dimension_candidates(
        exact_metadata=(1920, 1080),
        thumbnail_ratio=(16, 9),
        mcu_count=8160,
        sampling=(2, 2),
        limit=3,
    )
    assert candidates[0] == (1920, 1080)
    assert len(candidates) <= 3


def test_ratio_does_not_claim_unique_dimensions():
    candidates = recover_dimension_candidates(None, (4, 3), 1200, (2, 2), limit=3)
    assert 1 < len(candidates) <= 3
```

- [ ] **Step 2: Write failing tests for Huffman legality and byte-stuffing**

Construct canonical code lengths with an oversubscribed tree and assert `build_huffman_table` raises `ValueError("oversubscribed Huffman tree")`. Encode coefficients containing an output byte `FF` and assert the entropy encoder writes `FF00`. Decode the result and assert the coefficient sequence is identical.

- [ ] **Step 3: Implement bounded dimension recovery**

Parse TIFF endian markers and IFD entries inside APP1 without Pillow. Read exact tags `0xA002`, `0xA003`, `0x0100`, and `0x0101`, applying Exif orientation when present. Only if exact tags are absent, derive aspect ratio from the embedded thumbnail. Enumerate MCU grid factor pairs consistent with sampling and MCU count, rank by exact ratio error then common ratios `(4,3)`, `(3,2)`, `(16,9)`, `(1,1)`, and return at most three unique dimensions.

- [ ] **Step 4: Implement baseline sequential coefficient decode/encode**

Implement a bit reader that removes `FF00`, stops at RST/EOI, and never consumes markers as data. Build canonical Huffman tables from the 16 code-length counts plus symbols. Decode DC differences and AC run/size symbols, honoring EOB and ZRL, into 64-coefficient zigzag blocks. Encode the same coefficients using the same DQT identifiers and selected Huffman tables. The encoder may change Huffman bit representation but must not dequantize or requantize coefficients.

- [ ] **Step 5: Implement DHT candidate ranking and RST recovery**

Rank surviving DHT first, tables referenced by other scans second, and Annex K standard tables last. Score only by prefix validity, legal categories, exact MCU consumption, restart alignment, coefficient bounds, and clean end-of-scan. Do not inspect raw byte frequencies.

When DRI/RST exists, decode intervals independently. Preserve intact coefficient intervals, insert neutral all-zero AC/DC-prediction-safe MCU blocks for missing intervals, reset predictors at each RST, and re-emit the scan. When no RST exists, stop the coefficient-preserving candidate at the last fully decoded MCU; do not claim the suffix is synchronized.

- [ ] **Step 6: Add progressive JPEG scan support**

Extend coefficient state with spectral selection `Ss/Se` and successive approximation `Ah/Al`. Apply DC-first, DC-refinement, AC-first, and AC-refinement scans to the same coefficient grid. Add a Pillow-generated progressive fixture, remove SOI/EOI, repair it without pixel re-encoding, and assert exact RGB pixel equality with the clean image.

- [ ] **Step 7: Run focused and full JPEG tests**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_hard_recovery.py -v --timeout=30`

Expected: hard-recovery tests PASS and every search returns at most three candidates.

Run: `py -3.11 -m pytest tests/formats/jpeg -v --timeout=60`

Expected: all JPEG tests PASS.

- [ ] **Step 8: Commit**

```bash
git add src/recover_tool/formats/jpeg tests/formats/jpeg
git commit -m "feat: add coefficient-preserving JPEG recovery"
```

---

### Task 7: PDF Tokenizer, Object Graph, and Multi-Evidence Detector

**Files:**
- Create: `src/recover_tool/formats/pdf/model.py`
- Create: `src/recover_tool/formats/pdf/tokenize.py`
- Create: `src/recover_tool/formats/pdf/parse.py`
- Create: `src/recover_tool/formats/pdf/detect.py`
- Create: `tests/builders/pdf.py`
- Test: `tests/formats/pdf/test_parse_detect.py`

**Interfaces:**
- Produces: `PdfToken`, `PdfObject`, `PdfStream`, `PdfGraph`, `tokenize_pdf(data)`, `parse_pdf(data)`, and `detect_pdf(data) -> FormatEvidence`.

- [ ] **Step 1: Write failing tests for a headerless PDF and fake tokens inside streams**

```python
from recover_tool.core.model import FileType
from recover_tool.formats.pdf.detect import detect_pdf
from recover_tool.formats.pdf.parse import parse_pdf
from tests.builders.pdf import minimal_pdf


def test_headerless_pdf_is_detected_from_object_graph():
    clean = minimal_pdf(text="hello")
    damaged = clean[len(b"%PDF-1.7\n") :]
    evidence = detect_pdf(damaged)
    assert evidence.file_type is FileType.PDF
    assert evidence.score >= 0.70


def test_obj_and_endstream_bytes_inside_stream_are_not_objects():
    data = minimal_pdf(stream_payload=b"fake 99 0 obj endobj endstream bytes")
    graph = parse_pdf(data)
    assert 99 not in {obj.number for obj in graph.objects}
```

- [ ] **Step 2: Run tests and verify missing-module failure**

Run: `py -3.11 -m pytest tests/formats/pdf/test_parse_detect.py -v`

Expected: FAIL on missing PDF modules.

- [ ] **Step 3: Implement a byte-oriented PDF tokenizer**

Recognize whitespace, comments, names, integers, strings with nested parentheses and escapes, hex strings, arrays, dictionaries, keywords, and indirect references. After `stream`, determine the stream start after the required EOL. Prefer a valid direct `/Length`; otherwise locate candidate `endstream` boundaries and accept only one followed by syntactically valid object tokens. Never tokenize compressed stream payload as object syntax.

- [ ] **Step 4: Build the object graph and xref diagnostics**

Scan `number generation obj` declarations independently of xref, record current byte offsets, parse dictionaries, and collect indirect references. Parse classic xref, trailer, xref streams, and Flate-compressed object streams. Record dangling references and compare each xref offset with the actual object offset.

- [ ] **Step 5: Implement deterministic PDF evidence scoring**

Weights: coherent object pair `0.15`, two or more cross-references `0.15`, valid stream pair `0.15`, Catalog/Pages/Page evidence `0.25`, valid xref/trailer/startxref `0.20`, PDF header/EOF `0.10`. Conflicts: random literal-only `%PDF` `-0.30`, impossible object syntax `-0.20`, unmatched stream delimiters `-0.15`, and no graph edges `-0.15`. Cap to `[0,1]` and store contribution evidence.

- [ ] **Step 6: Run tests, add arbitrary-byte property, and commit**

Use Hypothesis binary inputs up to 4096 bytes; assert tokenizer/parser never hangs or reads out of bounds and detector scores stay in `[0,1]`.

Run: `py -3.11 -m pytest tests/formats/pdf/test_parse_detect.py -v --timeout=30`

Expected: all PDF parser/detector tests PASS.

```bash
git add src/recover_tool/formats/pdf tests/builders/pdf.py tests/formats/pdf/test_parse_detect.py
git commit -m "feat: add PDF object graph detection"
```

---

### Task 8: PDF Canonical Reconstruction and Independent Rendering Validation

**Files:**
- Create: `src/recover_tool/formats/pdf/serialize.py`
- Create: `src/recover_tool/formats/pdf/repair.py`
- Create: `src/recover_tool/formats/pdf/validate.py`
- Test: `tests/formats/pdf/test_repair_validate.py`

**Interfaces:**
- Produces: `diagnose_pdf(data: bytes, graph: PdfGraph) -> tuple[DamageIssue, ...]`, `generate_pdf_plans(data: bytes, graph: PdfGraph) -> tuple[PatchPlan, ...]`, `serialize_pdf(graph: PdfGraph, selected_object_numbers: tuple[int, ...]) -> bytes`, and `validate_pdf(path: Path) -> ValidationResult`.

- [ ] **Step 1: Write failing tests for xref reconstruction**

```python
from pathlib import Path

from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.pdf.parse import parse_pdf
from recover_tool.formats.pdf.repair import generate_pdf_plans
from recover_tool.formats.pdf.validate import validate_pdf
from tests.builders.pdf import minimal_pdf


def test_missing_xref_is_rebuilt_without_changing_stream_payload(tmp_path: Path):
    clean = minimal_pdf(text="preserve this stream")
    damaged = clean[: clean.index(b"xref")]
    plan = generate_pdf_plans(damaged, parse_pdf(damaged))[0]
    candidate = apply_patch_plan(damaged, plan)
    output = tmp_path / "fixed.pdf"
    output.write_bytes(candidate)
    assert b"preserve this stream" in candidate
    result = validate_pdf(output)
    assert result.loadable is True
    assert result.metrics["rendered_pages"] == 1
```

- [ ] **Step 2: Run tests and verify failure**

Run: `py -3.11 -m pytest tests/formats/pdf/test_repair_validate.py -v`

Expected: FAIL on missing repair modules.

- [ ] **Step 3: Implement canonical serialization**

Write `%PDF-1.7` plus a binary comment, then each selected object in original object-number order. Preserve raw stream bytes exactly; rewrite `/Length` only when the actual boundary is unambiguous. Record each output offset, emit a complete classic xref with free entries for missing object numbers, emit trailer `/Size` and `/Root`, then exact `startxref` and `%%EOF`. Remove `/Linearized` from rewritten documents. Wrap each canonical byte result in a `PatchPlan` containing one full-source `REPLACE` operation; compute `source_preservation` from the fraction of original object and stream bytes carried into the canonical output.

- [ ] **Step 4: Implement page-tree salvage**

Find a surviving Catalog and Pages root; if absent, allocate object numbers above the current maximum for a new Catalog and Pages. Select Page objects whose required MediaBox and content/resource references are resolvable. Repoint each selected Page `/Parent` to the new Pages object, set `/Kids` and `/Count`, remove optional dangling annotations/metadata references, and exclude pages with no renderable content. Never synthesize page text or image bytes.

- [ ] **Step 5: Implement independent validation and warning capture**

Open with pikepdf and pypdf in separate subprocess calls. Capture warnings; a parser repair warning reduces `structural_score`. Render every page at 36 DPI with pypdfium2, count non-white/non-transparent pixels, and report `page_count`, `rendered_pages`, `non_blank_pages`, `object_count`, `dangling_refs`, and `warning_count`. `loadable` requires both parsers to open and at least one non-blank page.

- [ ] **Step 6: Add medium and hard PDF tests**

Delete startxref digits from a two-page fixture and assert rebuilt offsets point to the exact `obj` bytes. Delete one Page object and assert reconstruction returns a valid one-page PDF containing the surviving page, with no dangling `/Kids` reference. Insert `endstream` bytes into a Flate payload and assert the tokenizer chooses the correct stream boundary.

- [ ] **Step 7: Run tests and commit**

Run: `py -3.11 -m pytest tests/formats/pdf -v --timeout=60`

Expected: all PDF tests PASS.

```bash
git add src/recover_tool/formats/pdf tests/formats/pdf
git commit -m "feat: add canonical PDF reconstruction"
```

---

### Task 9: EML Byte Parser and Multi-Evidence Detector

**Files:**
- Create: `src/recover_tool/formats/eml/model.py`
- Create: `src/recover_tool/formats/eml/parse.py`
- Create: `src/recover_tool/formats/eml/detect.py`
- Create: `tests/builders/eml.py`
- Test: `tests/formats/eml/test_parse_detect.py`

**Interfaces:**
- Produces: `HeaderField`, `MimePart`, `EmlStructure`, `parse_eml(data)`, and `detect_eml(data) -> FormatEvidence`.

- [ ] **Step 1: Write failing tests for missing MIME-Version and header/body separator**

```python
from recover_tool.core.model import FileType
from recover_tool.formats.eml.detect import detect_eml
from recover_tool.formats.eml.parse import parse_eml
from tests.builders.eml import multipart_eml


def test_eml_without_mime_version_remains_detectable():
    data = multipart_eml().replace(b"MIME-Version: 1.0\r\n", b"")
    evidence = detect_eml(data)
    assert evidence.file_type is FileType.EML
    assert evidence.score >= 0.70


def test_missing_header_body_separator_is_diagnosed():
    data = multipart_eml().replace(b"\r\n\r\n", b"", 1)
    structure = parse_eml(data)
    assert "eml.missing_header_body_separator" in {issue.category for issue in structure.issues}
```

- [ ] **Step 2: Run tests and verify missing-module failure**

Run: `py -3.11 -m pytest tests/formats/eml/test_parse_detect.py -v`

Expected: FAIL on missing EML modules.

- [ ] **Step 3: Implement byte-preserving header and MIME parsing**

Split lines while retaining original terminators and offsets. Header names must match ASCII RFC field-name syntax; continuation lines begin with space or tab. Locate repeated `--token` and `--token--` lines even when the declaring Content-Type is absent. Parse Base64 alphabet/padding/line lengths and quoted-printable escapes without modifying the source bytes. Decode display text using declared charset, then UTF-8, then GB18030, always with an explicit error record.

- [ ] **Step 4: Implement deterministic EML evidence scoring**

Weights: coherent RFC header block `0.25`, From/Date/Message-ID combination `0.15`, MIME headers `0.15`, repeated boundary with close delimiter `0.20`, valid transfer-encoding body `0.15`, multiple coherent parts `0.10`. Conflicts: binary NUL ratio above 1% `-0.25`, isolated `From:` literal without header grammar `-0.25`, impossible boundary nesting `-0.20`, invalid header names above 30% `-0.20`.

- [ ] **Step 5: Run tests, add random-text negatives, and commit**

Test plain text containing `From: example` and JSON containing `Content-Type` both score below 0.35. Use Hypothesis arbitrary bytes up to 4096 bytes to assert parser termination.

Run: `py -3.11 -m pytest tests/formats/eml/test_parse_detect.py -v --timeout=30`

Expected: all EML parser/detector tests PASS.

```bash
git add src/recover_tool/formats/eml tests/builders/eml.py tests/formats/eml/test_parse_detect.py
git commit -m "feat: add resilient EML and MIME detection"
```

---

### Task 10: EML Container Reconstruction and Content-Safe Validation

**Files:**
- Create: `src/recover_tool/formats/eml/repair.py`
- Create: `src/recover_tool/formats/eml/validate.py`
- Test: `tests/formats/eml/test_repair_validate.py`

**Interfaces:**
- Produces: `diagnose_eml(data, structure)`, `generate_eml_plans(data, structure)`, and `validate_eml(path)`.

- [ ] **Step 1: Write failing tests for exact CRLF and boundary repair**

```python
from email import policy
from email.parser import BytesParser

from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.eml.parse import parse_eml
from recover_tool.formats.eml.repair import generate_eml_plans
from tests.builders.eml import multipart_eml


def test_missing_separator_and_mime_version_are_repaired_without_body_change():
    clean = multipart_eml(text=b"body remains exact")
    damaged = clean.replace(b"MIME-Version: 1.0\r\n", b"").replace(b"\r\n\r\n", b"", 1)
    plan = generate_eml_plans(damaged, parse_eml(damaged))[0]
    repaired = apply_patch_plan(damaged, plan)
    message = BytesParser(policy=policy.default).parsebytes(repaired)
    assert message["MIME-Version"] == "1.0"
    assert b"body remains exact" in repaired
```

- [ ] **Step 2: Run tests and verify failure**

Run: `py -3.11 -m pytest tests/formats/eml/test_repair_validate.py -v`

Expected: FAIL on missing repair module.

- [ ] **Step 3: Implement deterministic and inferred MIME plans**

Tier 1 inserts `\r\n\r\n` only at the transition from a valid final header or folded header to a non-header body line. Insert `MIME-Version: 1.0\r\n` only when Content-Type, transfer encoding, or repeated boundary provides independent MIME evidence.

Tier 2 derives a boundary only from at least two identical delimiter lines or one delimiter plus its closing form. Reconstruct Content-Type with that exact token. Infer Base64 only when alphabet, line widths, and padding are coherent; infer quoted-printable only from valid escape density and soft line breaks.

Tier 3 builds a minimal multipart tree around surviving parts. Classify a decoded attachment only when JPEG/PDF/internal signatures agree; otherwise use `application/octet-stream`. Preserve original body encoding bytes. Never invent deleted Base64 characters beyond syntactic terminal padding.

- [ ] **Step 4: Implement validation using strict defects and round-trip parsing**

Parse with `BytesParser(policy=policy.default)`, record every defect, walk MIME parts, and attempt strict Base64/quoted-printable decode. Serialize once with SMTP policy and parse again. Report `header_count`, `part_count`, `decoded_text_bytes`, `attachment_count`, `decoded_attachment_bytes`, `defect_count`, and `roundtrip_part_count`. `loadable` requires no fatal defect and at least one readable body or attachment.

- [ ] **Step 5: Add missing-content honesty tests**

Delete four Base64 characters from the middle of an attachment. Assert no repair plan inserts guessed payload characters, the audit includes `eml.base64_content_gap`, and any recovered suffix is emitted as a separately identified partial part rather than concatenated as if complete.

- [ ] **Step 6: Run tests and commit**

Run: `py -3.11 -m pytest tests/formats/eml -v --timeout=45`

Expected: all EML tests PASS.

```bash
git add src/recover_tool/formats/eml tests/formats/eml
git commit -m "feat: add evidence-based EML reconstruction"
```

---

### Task 11: Confidence Fusion and UNKNOWN Diagnostic Escalation

**Files:**
- Create: `src/recover_tool/detection/fusion.py`
- Create: `src/recover_tool/core/candidates.py`
- Test: `tests/detection/test_fusion_escalation.py`

**Interfaces:**
- Produces: `fuse_evidence(results: tuple[FormatEvidence, ...], confident_threshold: float = 0.70, unknown_threshold: float = 0.35, margin: float = 0.15) -> DetectionResult`, `DiagnosticAdapter`, `escalate_detection(data: bytes, detection: DetectionResult, adapters: Mapping[FileType, DiagnosticAdapter], budget_seconds: float) -> DetectionResult`, and `rank_candidates(source_validation: ValidationResult, candidates: tuple[CandidateResult, ...]) -> tuple[CandidateResult, ...]`.

- [ ] **Step 1: Write failing fusion-state tests**

```python
from recover_tool.core.model import DecisionState, FileType, FormatEvidence
from recover_tool.detection.fusion import fuse_evidence


def ev(kind: FileType, score: float) -> FormatEvidence:
    return FormatEvidence(kind, score, (), (), 1.0)


def test_confident_ambiguous_and_unknown_candidate_states():
    confident = fuse_evidence((ev(FileType.JPEG, .82), ev(FileType.PDF, .30), ev(FileType.EML, .10)))
    ambiguous = fuse_evidence((ev(FileType.JPEG, .76), ev(FileType.PDF, .69), ev(FileType.EML, .10)))
    unknown = fuse_evidence((ev(FileType.JPEG, .20), ev(FileType.PDF, .18), ev(FileType.EML, .12)))
    assert confident.selected is FileType.JPEG and confident.state is DecisionState.CONFIDENT
    assert ambiguous.selected is None and ambiguous.state is DecisionState.AMBIGUOUS
    assert unknown.selected is None and unknown.state is DecisionState.UNKNOWN_CANDIDATE
```

- [ ] **Step 2: Run tests and verify failure**

Run: `py -3.11 -m pytest tests/detection/test_fusion_escalation.py -v`

Expected: FAIL on missing fusion module.

- [ ] **Step 3: Implement deterministic fusion**

Clamp detector scores to `[0,1]`, sort by score then stable type order JPEG/PDF/EML, and apply the exact thresholds in the interface. Merge evidence without double-counting identical `code` and `offset`. Coverage is the minimum detector coverage for ambiguous files and the selected detector coverage for confident files.

- [ ] **Step 4: Implement diagnostic escalation and reverse promotion**

Define the adapter contract exactly:

```python
class DiagnosticAdapter(Protocol):
    file_type: FileType

    def validate_source(self, data: bytes) -> ValidationResult:
        raise NotImplementedError

    def build_candidates(self, data: bytes) -> tuple[tuple[PatchPlan, bytes], ...]:
        raise NotImplementedError

    def validate_candidate(self, path: Path) -> ValidationResult:
        raise NotImplementedError
```

For AMBIGUOUS, run only candidates within `0.20` of the top score. For UNKNOWN_CANDIDATE, run JPEG/PDF/EML adapters in descending score order under equal sub-budgets. Promote a type only when at least one candidate has `loadable=True`, `structural_score >= 0.80`, `content_yield > source_content_yield`, and no fatal warning. If none qualify, return `FileType.UNKNOWN` with `DecisionState.FINAL_UNKNOWN` and retain every failure reason.

- [ ] **Step 5: Implement common hard gates and ranking**

Reject a candidate when it is not loadable, has zero content yield, has a fatal warning, lowers content yield, or has `source_preservation < 0` or `> 1`. Score accepted candidates as:

```python
total = (
    0.40 * validation.structural_score
    + 0.35 * normalized_content_gain
    + 0.20 * plan.source_preservation
    - 0.03 * len(validation.warnings)
    - 0.02 * len(plan.assumptions)
)
```

Break ties by higher source preservation, fewer operations, lower estimated cost, then plan name.

- [ ] **Step 6: Add reverse-promotion and final-UNKNOWN tests, then commit**

Use fake adapters: one low initial PDF score that returns a valid high-structure candidate must promote to PDF; three failed adapters must return final UNKNOWN rather than raise or silently skip.

Run: `py -3.11 -m pytest tests/detection -v`

Expected: all detection tests PASS.

```bash
git add src/recover_tool/detection src/recover_tool/core/candidates.py tests/detection
git commit -m "feat: add open-set detection and reverse promotion"
```

---

### Task 12: Batch Pipeline, Process Isolation, CLI, and Output Naming

**Files:**
- Create: `src/recover_tool/pipeline.py`
- Create: `src/recover_tool/cli.py`
- Modify: `src/recover_tool/core/audit.py`
- Test: `tests/integration/test_pipeline_cli.py`

**Interfaces:**
- Produces: `RecoveryConfig`, `RecoveryOutcome`, `recover_one(path: Path, output_dir: Path, config: RecoveryConfig) -> RecoveryOutcome`, `recover_batch(input_dir: Path, output_dir: Path, config: RecoveryConfig) -> tuple[RecoveryOutcome, ...]`, and CLI commands `inspect`, `repair`, and `batch`.

- [ ] **Step 1: Write failing end-to-end CLI tests with randomized filenames**

```python
from pathlib import Path

from recover_tool.pipeline import RecoveryConfig, recover_one
from tests.builders.jpeg import baseline_jpeg


def test_random_filename_does_not_change_detection_or_repair(tmp_path: Path):
    damaged = baseline_jpeg(size=(16, 16))[2:-2]
    first = tmp_path / "01_6"
    second = tmp_path / "random.bin"
    first.write_bytes(damaged)
    second.write_bytes(damaged)
    config = RecoveryConfig(per_file_seconds=20, max_bytes=16 * 1024 * 1024, max_candidates=3)
    out1 = recover_one(first, tmp_path / "out1", config)
    out2 = recover_one(second, tmp_path / "out2", config)
    assert out1.file_type == out2.file_type
    assert out1.selected_sha256 == out2.selected_sha256
```

- [ ] **Step 2: Run tests and verify failure**

Run: `py -3.11 -m pytest tests/integration/test_pipeline_cli.py -v`

Expected: FAIL on missing pipeline.

- [ ] **Step 3: Implement a single-file bounded pipeline**

Define the pipeline records exactly:

```python
@dataclass(frozen=True, slots=True)
class RecoveryConfig:
    per_file_seconds: float = 60.0
    max_bytes: int = 256 * 1024 * 1024
    max_candidates: int = 3
    workers: int = min(os.cpu_count() or 1, 4)
    batch_seconds: float = 6600.0


@dataclass(frozen=True, slots=True)
class RecoveryOutcome:
    source_path: Path
    file_type: FileType
    detection_state: DecisionState
    output_path: Path | None
    audit_path: Path
    selected_sha256: str | None
    warnings: tuple[str, ...]
```

Read the source once, call all detectors, fuse evidence, validate the source under plausible formats, run confident or escalated diagnosis, materialize each bounded candidate in a temporary directory, validate candidates in child processes, rank them, and atomically publish only the selected candidate. Write the audit JSON even for final UNKNOWN or total repair failure.

Use output extension `.jpg`, `.pdf`, or `.eml` based on the final promoted type. For a numeric competition stem, normalize to two digits; for arbitrary names, retain a sanitized stem. Never use the stem to select the type or strategy.

- [ ] **Step 4: Isolate validators and enforce timeouts**

Run each third-party validator through `multiprocessing.get_context("spawn")`, pass only a path and validator name, and terminate the process after its budget. Convert crashes and timeouts into warnings `validator_crash:<name>` and `validator_timeout:<name>`; never abort the batch.

- [ ] **Step 5: Implement deterministic batch scheduling**

Sort input paths only for output/report determinism. Use at most `min(os.cpu_count() or 1, 4)` worker processes by default, with one file per process and no nested validator pool. Set defaults: `per_file_seconds=60`, `max_bytes=256 MiB`, `max_candidates=3`, and `batch_seconds=6600`. Stop scheduling new files at the batch deadline and record `batch_deadline_exceeded` for unprocessed paths.

- [ ] **Step 6: Implement CLI and offline guard test**

CLI examples must be exact:

```powershell
recover-tool inspect "赛前训练数据集\damaged\01_12"
recover-tool repair input.bin --output recover
recover-tool batch damaged --output recover --workers 4 --audit reports
```

Patch `socket.socket`, `urllib.request.urlopen`, and `http.client.HTTPConnection` to raise in a test, run all three commands against local fixtures, and assert no network primitive is called.

- [ ] **Step 7: Run integration tests and commit**

Run: `py -3.11 -m pytest tests/integration/test_pipeline_cli.py -v --timeout=120`

Expected: pipeline tests PASS, randomized names yield identical repaired bytes, and a failed file does not stop the batch.

```bash
git add src/recover_tool/pipeline.py src/recover_tool/cli.py src/recover_tool/core/audit.py tests/integration
git commit -m "feat: add isolated batch recovery pipeline"
```

---

### Task 13: Competition Gates, Threshold Calibration, and Training-Set Regression

**Files:**
- Create: `src/recover_tool/evaluation/gate.py`
- Create: `tests/integration/test_training_dataset.py`
- Modify: `src/recover_tool/detection/fusion.py`
- Create: `docs/benchmarking.md`

**Interfaces:**
- Produces: evaluation CLI `py -m recover_tool.evaluation.gate --root <training-root> --report <json>` and `ThresholdConfig(version: str, confident_threshold: float, unknown_threshold: float, margin: float)` consumed by fusion.

- [ ] **Step 1: Write failing gate-report tests using a miniature corpus**

Create three clean format fixtures, five mutations per format, and negative PNG/ZIP/DOCX/MP4/plain-text/random fixtures. Assert the gate JSON contains `known_recall`, `unknown_false_positive_rate`, `easy_load_rate`, `medium_structure_rate`, `hard_non_regression_rate`, `elapsed_seconds`, and per-file evidence.

- [ ] **Step 2: Run tests and verify failure**

Run: `py -3.11 -m pytest tests/integration/test_training_dataset.py -v`

Expected: FAIL on missing gate module.

- [ ] **Step 3: Implement grouped holdout generation**

Group all clean and mutated samples by original file identity. Use a deterministic five-fold split seeded with `20260731`, stratified by JPEG/PDF/EML. Calibrate only `confident_threshold`, `unknown_threshold`, and `margin` on four folds; report the fifth fold without modifying thresholds. Detector evidence weights remain the format-generic constants covered by unit tests. Never emit file-specific weights.

Define and serialize the configuration exactly:

```python
@dataclass(frozen=True, slots=True)
class ThresholdConfig:
    version: str = "1"
    confident_threshold: float = 0.70
    unknown_threshold: float = 0.35
    margin: float = 0.15
```

- [ ] **Step 4: Implement exact entry gates**

Exit code is zero only when:

```text
training known recall == 1.00
synthetic holdout known recall >= 0.98
unknown false positive rate <= 0.01
easy compatibility load rate == 1.00
medium structural repair rate == 1.00
hard official-like score non-regression rate == 1.00
randomized-name decision mismatch count == 0
reference-isolation violation count == 0
batch elapsed seconds < 6600
```

Every failed condition must list affected sample IDs in evaluation output only. Runtime audit must not contain reference IDs or scores.

- [ ] **Step 5: Run current training dataset in evaluation mode**

Run:

```powershell
$env:RECOVERY_TRAINING_ROOT = (Resolve-Path '赛前训练数据集')
py -3.11 -m recover_tool.evaluation.gate --root $env:RECOVERY_TRAINING_ROOT --report .artifacts\training-gate.json
```

Expected before threshold tuning: report is created; any failed gate is explicit rather than hidden.

Tune only generic evidence weights and thresholds using the grouped development folds. Re-run until the exact gates pass or document a concrete algorithmic gap; do not add an ID/hash/path rule.

- [ ] **Step 6: Document benchmark evidence and commit**

`docs/benchmarking.md` must record CPU model, RAM, Python version, dependency versions, corpus counts, wall time, peak worker count, all gate metrics, and the SHA-256 of the gate report. It must state that preliminary-round hidden labels were not used for tuning.

```bash
git add src/recover_tool/evaluation/gate.py src/recover_tool/detection/fusion.py tests/integration/test_training_dataset.py docs/benchmarking.md
git commit -m "test: enforce competition recovery gates"
```

---

### Task 14: Offline Packaging, Clean-Machine Smoke Test, and Initial-Round Preflight

**Files:**
- Create: `scripts/build_offline_bundle.ps1`
- Create: `scripts/smoke_test_bundle.ps1`
- Create: `README.md`
- Modify: `THIRD_PARTY_LICENSES.md`
- Test: `tests/integration/test_bundle_manifest.py`

**Interfaces:**
- Produces: `.artifacts/recover-tool-offline/` containing the wheel, pinned wheels, install script, smoke-test fixtures, licenses, README, and SHA-256 manifest.

- [ ] **Step 1: Write failing manifest test**

Assert every file in a sample bundle appears exactly once in `SHA256SUMS.txt`, every hash matches, runtime source contains no `http://` or `https://` literal except license/documentation files, and the bundle contains no `赛前训练数据集`, `reference`, gate report, or evaluation corpus.

- [ ] **Step 2: Run manifest test and verify failure**

Run: `py -3.11 -m pytest tests/integration/test_bundle_manifest.py -v`

Expected: FAIL because packaging scripts do not exist.

- [ ] **Step 3: Implement the offline bundle script**

Create a clean staging tree containing `pyproject.toml`, README, licenses, and `src/recover_tool` except `src/recover_tool/evaluation`; build the runtime wheel from that staging tree with `py -3.11 -m pip wheel --no-deps`. Download the exact pinned Windows x64 CPython 3.11 dependency wheels into `wheels/`, copy licenses, write an `install.ps1` that creates `.venv` and runs pip with `--no-index --find-links wheels`, and generate sorted SHA-256 entries. Exclude tests, datasets, ZIP inputs, Git metadata, reports, gate code/data, and temporary candidates from the runtime wheel and bundle.

- [ ] **Step 4: Implement smoke test and operator README**

The smoke script creates a fresh virtual environment with network disabled by policy, installs from the bundle, repairs one self-contained damaged fixture of each type, verifies each output, and runs an UNKNOWN negative. README must document the three CLI commands, output tree, audit fields, timeout behavior, final UNKNOWN meaning, and the rule that source files are never overwritten.

- [ ] **Step 5: Run the full verification sequence**

Run:

```powershell
py -3.11 -m pytest -v --timeout=180
powershell -ExecutionPolicy Bypass -File scripts\build_offline_bundle.ps1
powershell -ExecutionPolicy Bypass -File scripts\smoke_test_bundle.ps1
```

Expected: all tests PASS; bundle smoke test reports JPEG/PDF/EML repaired and the negative classified UNKNOWN; no network call occurs.

- [ ] **Step 6: Run preliminary-round preflight without tuning on hidden labels**

Run `recover-tool batch 初赛数据集\damaged --output .artifacts\preliminary\recover --audit .artifacts\preliminary\audit`. Review only structural audits, validator warnings, runtime, and final UNKNOWN counts. Any algorithm change must first be reproduced with a format-generic synthetic fixture and added as a regression test. Do not add or infer a filename/ID mapping.

- [ ] **Step 7: Commit**

```bash
git add scripts README.md THIRD_PARTY_LICENSES.md tests/integration/test_bundle_manifest.py
git commit -m "build: add verified offline Windows bundle"
```

---

## Final Verification Checklist

- [ ] Run `py -3.11 -m pytest -v --timeout=180`; expected: all tests PASS.
- [ ] Run `git grep -n -E "requests|urlopen|HTTPConnection|socket\.socket" -- src/recover_tool ':!src/recover_tool/evaluation'`; expected: no runtime network implementation.
- [ ] Run `git grep -n -E "01_6|01_12|01_20|reference/|reference\\\\|file_id.*FileType" -- src/recover_tool ':!src/recover_tool/evaluation'`; expected: no answer mapping or runtime reference path.
- [ ] Run the training gate; expected: every entry gate from Task 13 passes.
- [ ] Run the offline bundle smoke test; expected: all four fixture outcomes pass without network.
- [ ] Inspect a sample audit from each type and UNKNOWN; expected: evidence, conflicts, damage locations, patch operations, validator results, and final decision are present.
- [ ] Confirm `git status --short`; expected: only intentionally untracked competition datasets and generated `.artifacts` ignored by packaging, with no uncommitted source changes.
