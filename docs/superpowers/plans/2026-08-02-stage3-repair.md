# Stage 3 Repair Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Improve repair output by turning high-confidence EML damage diagnoses into bounded repair candidates.

**Architecture:** Extend the existing `recover_tool.formats.eml.repair` module. The parser and diagnosis logic already identify the first target class, so this increment adds candidate generation with tests and leaves PDF/JPEG deep repair for subsequent bounded tasks.

**Tech Stack:** Python 3.11, pytest, standard `email` parser, existing `PatchPlan`/`PatchOp` APIs.

## Global Constraints

- Runtime decisions use only bytes in the input file and parsed format structures.
- No filename, path, sample identifier, reference file, label, hash, dataset order, or difficulty metadata is used by runtime code.
- Reference files remain evaluation-only.
- Repair candidates must be generated only from independent structural evidence.
- Candidate count and per-file runtime stay bounded.
- JPEG repair must not perform lossy pixel-domain re-encoding when original entropy bytes can be preserved.

---

### Task 1: EML Merged Transfer Header Repair

**Files:**
- Modify: `src/recover_tool/formats/eml/repair.py`
- Test: `tests/formats/eml/test_repair_validate.py`

**Interfaces:**
- Consumes: `_merged_transfer_header(data: bytes, part: MimePart) -> tuple[int, int] | None`
- Produces: a `PatchPlan` named `eml.header_and_transfer_repair` containing an `INSERT` at the first encoded suffix byte.

- [ ] **Step 1: Write the failing test**

```python
def test_merged_transfer_header_body_is_repaired_without_payload_guessing(tmp_path):
    damaged = (
        b"From: sender@example.test\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Transfer-Encoding: base64QUJDRA==\r\n"
        b"\r\n"
    )
    plan = generate_eml_plans(damaged, parse_eml(damaged))[0]
    repaired = apply_patch_plan(damaged, plan)
    output = tmp_path / "merged-transfer.eml"
    output.write_bytes(repaired)
    validation = validate_eml(output)
    assert b"Content-Transfer-Encoding: base64\r\n\r\nQUJDRA==" in repaired
    assert repaired.count(b"QUJDRA==") == 1
    assert validation.loadable is True
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/eml/test_repair_validate.py::test_merged_transfer_header_body_is_repaired_without_payload_guessing -q`

Expected: FAIL because no repair plan is generated.

- [ ] **Step 3: Implement the minimal repair**

In `generate_eml_plans`, call `_merged_transfer_header(data, root)` before generic separator logic. When it returns `(start, end)`, insert `b"\r\n\r\n"` at `start`. This truncates the parsed header value at the known transfer token boundary and starts the encoded suffix as body bytes without inventing payload.

- [ ] **Step 4: Run focused tests**

Run: `& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/eml/test_repair_validate.py -q --timeout=60`

Expected: PASS.

### Task 2: EML Premature Header Separator Repair

**Files:**
- Modify: `src/recover_tool/formats/eml/repair.py`
- Test: `tests/formats/eml/test_repair_validate.py`

**Interfaces:**
- Consumes: `_header_run_after_separator(data: bytes, part: MimePart) -> tuple[int, int] | None`
- Produces: a bounded `PatchPlan` that removes the premature blank separator and keeps the recovered header run in the top-level header block.

- [ ] **Step 1: Write the failing test**

```python
def test_premature_separator_before_transport_headers_is_repaired(tmp_path):
    damaged = (
        b"From: sender@example.test\r\n"
        b"To: recipient@example.test\r\n"
        b"\r\n"
        b"Received: from relay.example.test\r\n"
        b"X-Trace: relay evidence\r\n"
        b"\r\n"
        b"readable body\r\n"
    )
    plan = generate_eml_plans(damaged, parse_eml(damaged))[0]
    repaired = apply_patch_plan(damaged, plan)
    output = tmp_path / "premature-separator.eml"
    output.write_bytes(repaired)
    validation = validate_eml(output)
    assert repaired.index(b"Received:") < repaired.index(b"\r\n\r\nreadable body")
    assert validation.loadable is True
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/eml/test_repair_validate.py::test_premature_separator_before_transport_headers_is_repaired -q`

Expected: FAIL because the diagnosis is not converted into a repair plan.

- [ ] **Step 3: Implement the minimal repair**

Replace the bytes from the previous header end through the recovered header-run
end with normalized header bytes plus one blank line. Preserve all header text
and body text; only the misplaced blank line changes position.

- [ ] **Step 4: Run focused tests**

Run: `& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/eml -q --timeout=60`

Expected: PASS.

### Task 3: Verification And Measurement

**Files:**
- Modify docs only if results need benchmark notes.

**Interfaces:**
- Consumes: `recover_tool.evaluation.gate`
- Produces: `.artifacts/training-gate-stage3-eml.json`

- [ ] **Step 1: Run full verification**

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest -q --timeout=120
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m compileall -q src tests
git -c safe.directory='*' diff --check
```

- [ ] **Step 2: Run the training gate**

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m recover_tool.evaluation.gate --root '赛前训练数据集' --report '.artifacts\training-gate-stage3-eml.json'
```

- [ ] **Step 3: Commit**

```powershell
git -c safe.directory='*' add docs/superpowers/specs/2026-08-02-stage3-repair-design.md docs/superpowers/plans/2026-08-02-stage3-repair.md src/recover_tool/formats/eml/repair.py tests/formats/eml/test_repair_validate.py
git -c safe.directory='*' commit -m "feat: add conservative eml repair candidates"
```

## Self-Review

- Spec coverage: the first third-stage repair target, constraints, and later PDF/JPEG work are represented.
- Placeholder scan: no TBD/TODO placeholders remain.
- Type consistency: function names, test names, and plan names match existing modules.
