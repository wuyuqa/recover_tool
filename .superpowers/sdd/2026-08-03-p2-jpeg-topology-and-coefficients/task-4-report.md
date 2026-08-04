# Task 4 Report: Explicit DHT Provenance and Complete Decode Proof

## Scope

- Added `select_huffman_configurations()` with deterministic provenance tiers:
  exact selector definitions, compatible scan-selected definitions of the same
  class/component mapping, then Annex K for 8-bit baseline sequential scans.
- Parses only valid surviving DHT definitions, remaps selector-compatible
  copies, deduplicates table-definition maps, and prunes the product frontier to
  64 before decoding.
- Returns only configurations that decode every expected MCU, end cleanly, have
  no first error, and use no synthetic MCU contribution.
- Added explicit `ScanOutcome.expected_mcus`, `decoded_mcus`, `complete`, and
  `first_error_offset` dataclass fields/metrics. Synthetic neutral fill no longer
  makes `complete` true.
- Hard DHT planning now selects the first full-decode configuration in source
  provenance order and rejects partial/unknown/optimized table candidates.
- Removed coefficient entropy rewriting from hard DHT planning. Emitted plans
  retain source entropy byte-for-byte and never call Pillow or the coefficient
  encoder.
- Kept output candidates capped at three. No filename/reference inference,
  entropy byte-frequency inference, or restart-interval recovery was added.

## TDD Evidence

The checkout is not installed into the `py310` environment, so test commands
require `PYTHONPATH=src`.

RED after adding the Task 4 outcome/configuration assertions:

```text
2 failed, 1 passed, 37 deselected
- ScanOutcome has no decoded_mcus
- repair has no select_huffman_configurations
```

Focused GREEN after implementation:

```text
8 passed, 32 deselected
```

Task 4 suite, excluding the explicitly later Task 5 RST interval test:

```text
$env:PYTHONPATH='src'; conda run -n py310 python -m pytest tests/formats/jpeg/test_hard_recovery.py tests/formats/jpeg/test_repair_validate.py -q --timeout=60 -k "not restart_recovery_retains_a_later_verified_interval_without_synthesis"
75 passed, 1 deselected
```

The unfiltered requested pair reports `75 passed, 1 failed`; the sole failure is
`test_restart_recovery_retains_a_later_verified_interval_without_synthesis`,
which is assigned to Task 5 and expects removal of two synthetic RST-interval
MCUs. Task 4 intentionally does not implement that recovery.

Bytecode compilation and `git diff --check` pass. Ruff is not installed in the
`py310` environment (`No module named ruff`), so no Ruff result is claimed.

## Review Round 1

- Exact-key provenance now follows JPEG active-table semantics: only the last
  valid definition before `scan.offset` is eligible. Superseded definitions and
  DHT segments after SOS/entropy are never candidates.
- Another selector is compatible only when its definition precedes the target
  scan and a prior scan of the same process/component mapping actually selected
  that active definition.
- Added real-decode negative fixtures for a superseded exact definition and a
  future exact definition, plus a positive/negative prior-mapping fixture for a
  compatible selector.
- Removed Pillow-backed validation from hard planning's exact-marker shortcut.
  Exact marker plans are checked by patch application and bounded JPEG reparse.
- Added a structural-only `generate_jpeg_plans` mode used by hard planning so
  the indirect Pillow-dependent missing-segment inference branch is deferred.
  Standalone easy-plan behavior retains its existing strict-validation default.

Round 1 focused verification reports `5 passed, 39 deselected`. The broader
Task 4 command reports `79 passed, 1 deselected`; the deselected assertion is
the named Task 5 RST interval recovery test.
