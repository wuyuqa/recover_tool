# Conservative Localization Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Improve EML and JPEG damage localization with conservative, format-internal evidence while preserving zero false positives as the first priority.

**Architecture:** Add diagnosis-only rules inside the existing format repair modules. EML rules use MIME/header/transfer-encoding structure from `parse_eml`; JPEG rules use parsed segment records plus the project-owned entropy coefficient decoder under fixed budgets.

**Tech Stack:** Python 3.11, pytest, existing `recover_tool` parser/model APIs, existing JPEG coefficient decoder.

## Global Constraints

- Runtime decisions use only bytes in the input file and parsed format structures.
- No filename, path, sample identifier, reference file, label, hash, dataset order, or difficulty metadata is used by runtime code.
- Detection produces `DamageIssue` records. It must not create a repair plan unless existing repair evidence independently authorizes that plan.
- CPU-first operation is bounded. JPEG entropy diagnosis must have fixed scan byte and MCU budgets.
- Each new positive rule has a normal or ambiguous near-neighbor regression test.
- Do not start third-stage repair work in this increment.

---

### Task 1: EML Strong-Evidence Rules

**Files:**
- Modify: `src/recover_tool/formats/eml/repair.py`
- Test: `tests/formats/eml/test_repair_validate.py`

**Interfaces:**
- Consumes: `parse_eml(data: bytes) -> EmlStructure`, `MimePart`, `DamageIssue`, `DamagePrecision`.
- Produces: diagnosis categories `eml.header_run_after_separator`, `eml.invalid_declared_transfer`, `eml.merged_transfer_header_body`, `eml.base64_content_gap`, and `eml.base64_record_separator_gap`.

- [ ] **Step 1: Write failing tests**

```python
def test_diagnosis_locates_a_header_run_after_a_premature_separator():
    damaged = (
        b"From: sender@example.test\r\n"
        b"To: recipient@example.test\r\n"
        b"Date: Tue, 01 Jan 2024 00:00:00 +0000\r\n"
        b"Message-ID: <example@test>\r\n"
        b"\r\n"
        b"Received: from relay.example.test\r\n"
        b"X-Trace: relay evidence\r\n"
        b"\r\n"
        b"readable body\r\n"
    )
    issue = next(item for item in diagnose_eml(damaged, parse_eml(damaged)) if item.category == "eml.header_run_after_separator")
    assert issue.precision.value == "bounded"
    assert issue.offset <= damaged.index(b"Received:") <= issue.end_offset

def test_diagnosis_locates_an_unlabelled_base64_record_gap_without_repairing_it():
    encoded_line = b"QUJD" * 19
    damaged = b"From: sender@example.test\r\nSubject: attachment\r\n\r\n" + encoded_line + b"\r\n" + encoded_line[:-4] + b"\r\n" + encoded_line + b"\r\n"
    issue = next(item for item in diagnose_eml(damaged, parse_eml(damaged)) if item.category == "eml.base64_content_gap")
    assert issue.strategies == ("preserve_prefix", "emit_partial_suffix")
    assert generate_eml_plans(damaged, parse_eml(damaged)) == ()
```

- [ ] **Step 2: Run focused EML tests and verify failures**

Run: `& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/eml/test_repair_validate.py -q --timeout=45`

Expected: new tests fail before implementation.

- [ ] **Step 3: Implement minimal EML diagnosis**

Add helpers in `src/recover_tool/formats/eml/repair.py`:

```python
_HEADER_NAME = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

def _header_run_after_separator(data: bytes, part: MimePart) -> tuple[int, int] | None:
    ...

def _merged_transfer_header(data: bytes, part: MimePart) -> tuple[int, int] | None:
    ...

def _unlabelled_base64_gaps(data: bytes, part: MimePart) -> tuple[tuple[int, int], ...]:
    ...

def _unlabelled_base64_record_separator_gaps(data: bytes, part: MimePart) -> tuple[tuple[int, int], ...]:
    ...
```

Wire them into `diagnose_eml` as `DamageIssue` records only. Keep `generate_eml_plans` unchanged for unlabelled Base64 cases.

- [ ] **Step 4: Run focused EML tests and format tests**

Run: `& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/eml -q --timeout=60`

Expected: PASS.

### Task 2: JPEG Bounded Entropy Decode Diagnosis

**Files:**
- Modify: `src/recover_tool/formats/jpeg/repair.py`
- Test: `tests/formats/jpeg/test_repair_validate.py`

**Interfaces:**
- Consumes: `JpegStructure`, `JpegFrame`, `JpegScan`, `_required_huffman_classes`, `decode_scan_coefficients`, `parse_huffman_tables`.
- Produces: diagnosis category `jpeg.entropy_decode_failure`.

- [ ] **Step 1: Write failing tests**

```python
def test_entropy_byte_deletion_has_bounded_decode_diagnosis():
    clean = baseline_jpeg(size=(32, 24), color=(31, 97, 151))
    scan = parse_jpeg(clean).scans[0]
    deletion_offset = scan.entropy_start + 2
    damaged = clean[:deletion_offset] + clean[deletion_offset + 4 :]
    issues = diagnose_jpeg(damaged, parse_jpeg(damaged))
    assert any(issue.category == "jpeg.entropy_decode_failure" and issue.precision is DamagePrecision.BOUNDED and issue.offset <= deletion_offset <= issue.end_offset for issue in issues)

def test_entropy_decode_diagnosis_respects_scan_byte_budget(monkeypatch):
    clean = baseline_jpeg(size=(32, 24), color=(31, 97, 151))
    import recover_tool.formats.jpeg.coefficients as coefficients
    def unexpected_decode(*args, **kwargs):
        raise AssertionError("entropy diagnosis must skip scans beyond its byte budget")
    monkeypatch.setattr(jpeg_repair, "_MAX_ENTROPY_DIAGNOSTIC_SCAN_BYTES", 0, raising=False)
    monkeypatch.setattr(coefficients, "decode_scan_coefficients", unexpected_decode)
    diagnose_jpeg(clean, parse_jpeg(clean))
```

- [ ] **Step 2: Run focused JPEG tests and verify failures**

Run: `& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/jpeg/test_repair_validate.py -q --timeout=45`

Expected: new tests fail before implementation.

- [ ] **Step 3: Implement bounded entropy diagnosis**

Add constants and helpers in `src/recover_tool/formats/jpeg/repair.py`:

```python
_MAX_ENTROPY_DIAGNOSTIC_SCAN_BYTES = 16 << 10
_MAX_ENTROPY_DIAGNOSTIC_MCUS = 1024

def _estimated_scan_mcus(frame: JpegFrame, scan: JpegScan) -> int | None:
    ...

def _entropy_decode_issues(source: bytes, structure: JpegStructure, limit: int) -> list[DamageIssue]:
    ...
```

Call `_entropy_decode_issues(source, structure, remaining())` from `diagnose_jpeg` after structural segment checks. Skip scans with unsupported frame type, missing Huffman tables, invalid DHT payloads, or over-budget size.

- [ ] **Step 4: Run focused JPEG tests and format tests**

Run: `& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/jpeg -q --timeout=60`

Expected: PASS.

### Task 3: Training Measurement And Gate

**Files:**
- Modify only if measurement scripts expose a bug in evaluation tolerance: `scripts/*`, `tests/*`
- Do not modify runtime code from reference labels.

**Interfaces:**
- Consumes: existing training dataset and evaluation-only scripts.
- Produces: measured localization coverage by format and precision status.

- [ ] **Step 1: Run focused regression suites**

Run:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/eml/test_repair_validate.py -q --timeout=45
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/jpeg/test_repair_validate.py -q --timeout=45
```

Expected: PASS.

- [ ] **Step 2: Run full validation**

Run:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest -q --timeout=120
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m compileall -q src tests
git -c safe.directory='*' diff --check
```

Expected: PASS.

- [ ] **Step 3: Run training localization measurement**

Use existing evaluation-only command discovered in the repository. Report known-type localization coverage by format, false positives on normal/unknown negatives, and remaining misses. If a miss has no independent structural evidence, leave it unresolved.

- [ ] **Step 4: Commit**

```powershell
git -c safe.directory='*' add docs/superpowers/plans/2026-08-02-conservative-localization.md src/recover_tool/formats/eml/repair.py src/recover_tool/formats/jpeg/repair.py tests/formats/eml/test_repair_validate.py tests/formats/jpeg/test_repair_validate.py
git -c safe.directory='*' commit -m "feat: add conservative damage localization"
```

## Self-Review

- Spec coverage: EML strong evidence, JPEG bounded entropy diagnosis, zero-reference runtime constraint, no new repair plans, and verification gate are all represented.
- Placeholder scan: no implementation placeholders remain in required commands or interfaces.
- Type consistency: all named functions and categories match the existing module and tests.
