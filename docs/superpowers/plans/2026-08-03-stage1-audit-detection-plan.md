# Stage 1 Audit And Detection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Separate stage-1 audit from final repair output, then tighten EML and JPEG stage-1 scoring so damaged-but-valid files are classified correctly without label leakage.

**Architecture:** Keep the pure detector result from `_detect(...)` as a first-class audit snapshot, and keep the post-escalation result as the published final decision. For EML, factor shared byte-level analysis into a small helper so detector and validator read the same decoded-text and round-trip signals. For JPEG, keep the parser untouched and only raise confidence when the surviving marker topology is actually coherent.

**Tech Stack:** Python 3.11, `pytest`, existing `recover_tool` parsers/validators, JSON audit serialization.

## Global Constraints

- Runtime decisions use only bytes and parsed structure from the file.
- No filename, difficulty, sample order, or ground-truth label is used.
- Stage 1 audit must stay visible even if later repair escalation ends in `UNKNOWN`.
- Stage 1 changes must not add repair behavior.

---

### Task 1: Preserve stage-1 detection in audit JSON

**Files:**
- Modify: `src/recover_tool/pipeline.py`
- Modify: `tests/integration/test_pipeline_cli.py`

**Interfaces:**
- Produces: `_audit_payload(..., detection: DetectionResult, stage1_detection: DetectionResult, ...)`
- Produces: audit JSON keys `detection_stage1` and `detection`

- [ ] **Step 1: Write the failing test**

```python
def test_zero_budget_audit_exposes_stage1_and_final_detection(tmp_path: Path):
    source = tmp_path / "source"
    source.write_bytes(baseline_jpeg()[2:])

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=0.0))
    audit = json.loads(outcome.audit_path.read_text(encoding="utf-8"))

    assert audit["detection_stage1"]["selected"] == "JPEG"
    assert audit["detection"]["state"] == "final_unknown"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/integration/test_pipeline_cli.py::test_zero_budget_audit_exposes_stage1_and_final_detection -v`

- [ ] **Step 3: Write minimal implementation**

```python
stage1_detection, warnings = _detect(artifact.data, threshold_config=selected_config.threshold_config)
detection = stage1_detection
if detection.state in {DecisionState.AMBIGUOUS, DecisionState.UNKNOWN_CANDIDATE}:
    detection = escalate_detection(
        artifact.data,
        detection,
        adapters,
        budget_seconds=max(0.0, deadline - monotonic()),
    )
payload = _audit_payload(
    source_path,
    artifact.size,
    artifact.sha256,
    detection,
    stage1_detection,
    source_validations,
    issues,
    diagnostic_candidates,
    selected,
    output_path,
    selected_sha256,
    warnings,
)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/integration/test_pipeline_cli.py::test_zero_budget_audit_exposes_stage1_and_final_detection tests/integration/test_pipeline_cli.py::test_escalated_final_unknown_audit_retains_diagnostics_and_candidates -v`

- [ ] **Step 5: Commit**

```bash
git add src/recover_tool/pipeline.py tests/integration/test_pipeline_cli.py
git commit -m "feat: preserve stage1 audit detection"
```

### Task 2: Share EML byte analysis between detection and validation

**Files:**
- Create: `src/recover_tool/formats/eml/analysis.py`
- Modify: `src/recover_tool/formats/eml/detect.py`
- Modify: `src/recover_tool/formats/eml/validate.py`
- Modify: `tests/formats/eml/test_parse_detect.py`
- Modify: `tests/formats/eml/test_repair_validate.py`

**Interfaces:**
- Produces: `analyze_eml_bytes(data: bytes) -> EmlAnalysis`
- Produces: `EmlAnalysis.body_offset`, `EmlAnalysis.decoded_text_bytes`, `EmlAnalysis.decoded_attachment_bytes`, `EmlAnalysis.roundtrip_integrity`, `EmlAnalysis.part_count`, `EmlAnalysis.header_count`, `EmlAnalysis.nul_ratio`
- Consumes: `detect_eml(data: bytes) -> FormatEvidence`, `validate_eml(path: Path) -> ValidationResult`

- [ ] **Step 1: Write the failing test**

```python
def test_body_only_eml_with_rtf_like_payload_remains_detectable():
    data = (
        b"   NR   +/-  \r\n"
        b"\\par E165   Grants Receivable  1539 12   NR   +    \r\n"
        b"\\par E166   Receivables Due from Officers  1551 12   NR   +    \r\n"
    )

    evidence = detect_eml(data)

    assert evidence.score >= 0.70
    assert any(item.code == "eml.body_text_bytes" for item in evidence.evidence)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/formats/eml/test_parse_detect.py::test_body_only_eml_with_rtf_like_payload_remains_detectable -v`

- [ ] **Step 3: Write minimal implementation**

```python
signals = analyze_eml_bytes(data)
if signals.decoded_text_bytes >= 256 and signals.nul_ratio <= 0.01:
    evidence.append(Evidence("eml.body_text_bytes", 0.25, signals.body_offset, "decoded body survives header damage"))
if signals.roundtrip_integrity and signals.decoded_text_bytes >= 256:
    evidence.append(Evidence("eml.roundtrip_integrity", 0.20, 0, "parsed body round-trips cleanly"))
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/formats/eml/test_parse_detect.py tests/formats/eml/test_repair_validate.py -v`

- [ ] **Step 5: Commit**

```bash
git add src/recover_tool/formats/eml/analysis.py src/recover_tool/formats/eml/detect.py src/recover_tool/formats/eml/validate.py tests/formats/eml/test_parse_detect.py tests/formats/eml/test_repair_validate.py
git commit -m "feat: strengthen eml stage1 detection"
```

### Task 3: Tighten JPEG confidence to require real marker topology

**Files:**
- Modify: `src/recover_tool/formats/jpeg/detect.py`
- Modify: `tests/formats/jpeg/test_parse_detect.py`

**Interfaces:**
- Consumes: `detect_jpeg(data: bytes) -> FormatEvidence`
- Produces: helper logic that only awards `jpeg.correlated_marker_topology` when a valid frame and scan survive together

- [ ] **Step 1: Write the failing test**

```python
def test_marker_fragment_without_frame_and_scan_stays_below_confident_threshold():
    dqt = bytes([0]) + bytes(range(64))
    dht = bytes([0]) + bytes([1]) + bytes(15) + bytes([0])
    damaged = b"\xff\xd8" + _segment(0xE1, b"Exif\x00\x00") + _segment(0xDB, dqt) + _segment(0xC4, dht) + b"\xff\xd9"

    evidence = detect_jpeg(damaged)

    assert evidence.score < 0.70
    assert not any(item.code == "jpeg.correlated_marker_topology" for item in evidence.evidence)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `pytest tests/formats/jpeg/test_parse_detect.py::test_marker_fragment_without_frame_and_scan_stays_below_confident_threshold -v`

- [ ] **Step 3: Write minimal implementation**

```python
if valid_frame is not None and valid_scan is not None and (dqt_segment is not None or dht_segment is not None):
    award(
        "jpeg.correlated_marker_topology",
        0.35,
        valid_frame.offset,
        "frame, scan, and table markers form a coherent JPEG topology",
    )
if app_segment is not None and all(item.code == "jpeg.app_identifier" for item in evidence):
    conflict("jpeg.identifier_only", -0.30, app_segment.offset, "no structural evidence beyond identifier")
```

- [ ] **Step 4: Run test to verify it passes**

Run: `pytest tests/formats/jpeg/test_parse_detect.py -v`

- [ ] **Step 5: Commit**

```bash
git add src/recover_tool/formats/jpeg/detect.py tests/formats/jpeg/test_parse_detect.py
git commit -m "feat: tighten jpeg stage1 confidence"
```

## Verification

- Run the focused regression suite:

  `pytest tests/detection/test_fusion_escalation.py tests/formats/eml tests/formats/jpeg tests/integration/test_pipeline_cli.py tests/integration/test_training_dataset.py -v`

- Run the full test suite:

  `pytest -v`

- Re-run the preliminary corpus batch with the new audit field:

  `py -3.11 -m recover_tool.cli batch ".artifacts\\preliminary_source_20260803\\damaged" --output ".artifacts\\preliminary_stage1_check\\recover" --audit ".artifacts\\preliminary_stage1_check\\audit" --workers 4 --timeout 60 --batch-seconds 6600 --max-candidates 3`

- Aggregate stage-1 counts from the new audit key:

  ```powershell
  $audits = Get-ChildItem '.artifacts\preliminary_stage1_check\audit' -Filter '*.audit.json' |
    ForEach-Object { Get-Content $_.FullName -Raw | ConvertFrom-Json }
  $audits |
    Group-Object {
      if ($_.detection_stage1.selected) { $_.detection_stage1.selected }
      else { $_.detection_stage1.state }
    } |
    Sort-Object Name |
    Format-Table -AutoSize
  ```

- Expected preliminary stage-1 counts after the change:

  `EML = 20`, `JPEG = 20`, `PDF = 20`, `unknown_candidate = 30`

## Out Of Scope

- PDF repair logic.
- Final publication logic.
- GPU work.
