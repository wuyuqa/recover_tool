# Conservative Damage Localization Design

Date: 2026-08-02
Status: approved for implementation by the user

## Goal

Improve the second-stage damage localizers for EML and JPEG without starting
third-stage repair work. The priority is zero false positives on normal files.
Coverage gaps remain candidates for later work only when a new rule has
independent structural evidence.

## Constraints

- Runtime decisions use only bytes in the input file and parsed format
  structures.
- No filename, path, sample identifier, reference file, label, hash, dataset
  order, or difficulty metadata is used by runtime code.
- Detection produces `DamageIssue` records. It must not create a repair plan
  unless existing repair evidence independently authorizes that plan.
- CPU-first operation is bounded. JPEG entropy diagnosis must have fixed scan
  byte and MCU budgets.
- Each new positive rule has a normal or ambiguous near-neighbor regression
  test.

## EML Localization

### Strong evidence rules

1. A run of at least two syntactically valid transport headers immediately
   after a header/body separator is a bounded separator-placement issue only
   when the run contains a strong transport header (`Received`, `Return-Path`,
   `DKIM-Signature`, or an `X-` field).
2. A declared Base64 or quoted-printable body that fails strict decoding is a
   bounded body issue. The finding preserves the decodable prefix and suffix;
   it does not invent encoded bytes.
3. A known transfer-encoding token directly followed by syntax-valid encoded
   body bytes in the same header value is a bounded header/body-join issue.
4. For a part with no declared transfer encoding, a diagnosis-only Base64-like
   record rule applies only to a run of at least three alphabet-only lines.
   All non-final lines must be 76 characters except exactly one anomalous line:
   a shortened line for a missing payload range or an overlong line for a
   missing record separator. The final line must have a valid Base64 length.

The unlabelled rules emit no repair plan because no MIME declaration
independently identifies the body as Base64.

## JPEG Localization

Entropy failure diagnosis runs only when a valid baseline/progressive frame,
scan header, and all referenced Huffman tables are present. The self-developed
coefficient decoder checks bounded scans only. A failed or incomplete decode
creates `jpeg.entropy_decode_failure` spanning the scan prefix through the
observed failure boundary. Large scans, missing tables, and unsupported scan
conditions are skipped rather than guessed.

## Testing And Measurement

- Run focused EML and JPEG regression tests, then each format test suite.
- Run the full suite, `compileall`, and `git diff --check` before committing.
- Re-run training localization measurement in evaluation-only code. Report
  coverage per format separately from precision and do not use that measurement
  in runtime decisions.
- Keep unresolved cases unresolved unless a rule passes the strong-evidence and
  near-neighbor tests.

## Non-goals

- No new repair plans or changes to candidate output selection.
- No reference-driven inference or training-sample-specific branches.
- No GPU implementation for this localization increment.
