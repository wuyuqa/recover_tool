# JPEG Full Entropy Inference Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Recover a missing baseline JPEG header only when one candidate parses the damaged source entropy through its actual end without synthetic coefficients.

**Architecture:** Separate reusable stuffed-bit preparation from candidate parsing so table candidates do not repeatedly expand multi-megabyte entropy streams. A full-stream verifier then checks canonical Huffman candidates across the complete MCU grid and exposes evidence needed by the existing JPEG candidate ranking. Training JPEGs are used only to simulate deleted headers and measure whether the verifier ranks the hidden original table first.

**Tech Stack:** Python 3.11, existing JPEG coefficient decoder and Huffman inference modules, pytest.

## Global Constraints

- Never copy entropy bytes, pixels, or missing image content from a prior library.
- A formal JPEG output requires a complete, clean source entropy decode, exact MCU coverage, and zero synthetic MCU values.
- Keep generic and training priors structural only; do not make score-only or visual-naturalness a publication condition.
- Run targeted JPEG tests during development and the complete `tests/formats/jpeg` suite before reporting results.

---

### Task 1: Reuse Prepared Entropy Bits

**Files:**
- Modify: `src/recover_tool/formats/jpeg/huffman_inference.py`
- Test: `tests/formats/jpeg/test_huffman_inference.py`

**Interfaces:**
- Consumes: stuffed source entropy bytes.
- Produces: `PreparedEntropy(bits: str, source_bytes: int)` and a decoder entry point accepting that object.

- [ ] **Step 1: Write the failing test**

```python
def test_prepared_entropy_reuses_one_stuffed_bitstream(monkeypatch):
    prepared = prepare_entropy_bits(b"\x12\xff\x00\x34")
    assert prepared.bits == "000100101111111100110100"
    assert prepared.source_bytes == 4
```

- [ ] **Step 2: Run test to verify it fails**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_huffman_inference.py -k prepared_entropy -q`

Expected: FAIL because `prepare_entropy_bits` is not defined.

- [ ] **Step 3: Write minimal implementation**

```python
@dataclass(frozen=True, slots=True)
class PreparedEntropy:
    bits: str
    source_bytes: int


def prepare_entropy_bits(raw: bytes) -> PreparedEntropy | None:
    bits = _entropy_bits(raw)
    return None if bits is None else PreparedEntropy(bits, len(raw))
```

- [ ] **Step 4: Run test to verify it passes**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_huffman_inference.py -k prepared_entropy -q`

Expected: PASS.

### Task 2: Add Complete-Stream Candidate Verification

**Files:**
- Modify: `src/recover_tool/formats/jpeg/huffman_inference.py`
- Test: `tests/formats/jpeg/test_huffman_inference.py`

**Interfaces:**
- Consumes: `PreparedEntropy`, a baseline frame/scan, and `(DC0, AC0, DC1, AC1)` tables.
- Produces: `FullEntropyVerification(complete: bool, decoded_mcus: int, expected_mcus: int, clean_end: bool)`.

- [ ] **Step 1: Write the failing test**

```python
def test_full_entropy_verification_accepts_only_the_original_tables():
    clean = baseline_jpeg(size=(32, 16))
    verification = verify_baseline_entropy(clean_entropy, frame, scan, original_tables)
    assert verification.complete is True
    assert verification.decoded_mcus == verification.expected_mcus == 2
```

- [ ] **Step 2: Run test to verify it fails**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_huffman_inference.py -k full_entropy_verification -q`

Expected: FAIL because `verify_baseline_entropy` is not defined.

- [ ] **Step 3: Write minimal implementation**

```python
def verify_baseline_entropy(prepared, frame, scan, tables):
    grid = decode_scan_coefficients(pack_entropy_bits(prepared.bits), frame, scan, tables, None)
    outcome = grid.scan_outcomes[-1]
    return FullEntropyVerification(
        outcome.complete and outcome.clean_end and outcome.synthetic_mcus == 0,
        outcome.decoded_mcus,
        outcome.expected_mcus,
        outcome.clean_end,
    )
```

- [ ] **Step 4: Run test to verify it passes**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_huffman_inference.py -k full_entropy_verification -q`

Expected: PASS.

### Task 3: Calibrate Candidate Ranking on Simulated Header Loss

**Files:**
- Modify: `tests/formats/jpeg/test_hard_recovery.py`
- Modify: `src/recover_tool/formats/jpeg/repair.py`

**Interfaces:**
- Consumes: a complete test JPEG with its SOF/SOS/DHT segments removed except one surviving DC table.
- Produces: a candidate only when full-stream verification accepts it; otherwise returns no formal plan.

- [ ] **Step 1: Write the failing test**

```python
def test_headerless_full_stream_candidate_requires_complete_hidden_header():
    damaged, original_tables = simulated_headerless_baseline_jpeg()
    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), jpeg_priors=())
    assert all("full_entropy_verified=1" in plan.assumptions for plan in plans)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_hard_recovery.py -k full_stream_candidate -q`

Expected: FAIL because no full-stream verification assumption exists.

- [ ] **Step 3: Write minimal implementation**

```python
if verification.complete and verification.decoded_mcus == verification.expected_mcus:
    assumptions = (*assumptions, "full_entropy_verified=1")
else:
    continue
```

- [ ] **Step 4: Run test to verify it passes**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_hard_recovery.py -k full_stream_candidate -q`

Expected: PASS.

### Task 4: Verify the Full JPEG Regression Suite

**Files:**
- Test: `tests/formats/jpeg`

- [ ] **Step 1: Run the targeted tests**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_huffman_inference.py tests/formats/jpeg/test_hard_recovery.py -q`

Expected: PASS.

- [ ] **Step 2: Run the full JPEG suite**

Run: `py -3.11 -m pytest tests/formats/jpeg -q`

Expected: PASS with no failures.

- [ ] **Step 3: Run the four-file targeted audit**

Run: `py -3.11 -m recover_tool.cli repair <dataset>/damaged/26_20 --output <audit-output> --jpeg-prior-library <dataset>/damaged --timeout 600 --max-candidates 32`

Expected: Either a formal RGB candidate whose audit records full MCU coverage, or no RGB output. A partial prefix must not be labelled as a full recovery.
