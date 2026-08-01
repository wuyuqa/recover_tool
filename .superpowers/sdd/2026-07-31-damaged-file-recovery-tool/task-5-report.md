# Task 5 Report: JPEG Deterministic Diagnosis, Repair, and Validation

## Scope

Implemented deterministic JPEG damage diagnosis, source-offset repair plans, strict Pillow validation, and focused regression coverage. The implementation is limited to source-boundary SOI/EOI insertion and segment lengths proven by surviving JPEG grammar. It does not re-encode pixels, invent DQT/DHT tables or entropy bytes, or include Task 6 coefficient recovery.

## Takeover and TDD Evidence

The task brief records the planned initial RED as collection failure on missing `repair.py`. That original run was not available to this takeover agent. At takeover, `repair.py`, `validate.py`, and the first five tests were untracked; the focused suite was already GREEN with `5 passed in 0.60s`.

Review of the existing implementation found four contract gaps. Focused regressions were added before corrections and produced the following RED result:

`C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest tests/formats/jpeg/test_repair_validate.py -v`

Result: `4 failed, 4 passed in 0.92s`.

The failures demonstrated:

- a decoded uniform JPEG received `content_yield == 0.0`;
- an in-bounds overdeclared DHT length generated a repair but no generic mismatch diagnosis, and replacement preservation accounting was source-independent;
- progressive DC scans incorrectly required AC Huffman tables;
- strict validation failures could return no deterministic reason.

After targeted corrections, the same command produced `8 passed in 0.61s`.

## Design Decisions

- SOI and EOI are recognized only at byte offsets `0` and `len(source) - 2`. Tier 1 inserts `FFD8` at source offset `0` and `FFD9` at the original source length; both operations therefore preserve all original bytes.
- All patch offsets are original source offsets. Plans are ordered deterministically with the exact boundary-marker plan before inferred length plans, capped by `max_candidates`. Clean inputs, non-positive candidate budgets, and inputs with no syntax-safe repair return no plan.
- Inferred length repair is restricted to DQT, DHT, SOF, SOS, and DRI markers with implemented internal grammar. The written length is exactly `next_marker_offset - (marker_offset + 2)`. The shortened payload must consume its complete internal grammar before a replacement plan is emitted.
- Parsed APP/COM payloads are not searched for repair candidates. This avoids repeated slicing work for marker types that can never pass the repair grammar.
- Deleted bytes inside a declared segment produce bounded `jpeg.segment_length_mismatch` evidence when a plausible resynchronization marker survives. No missing DQT values, Huffman definitions, or entropy bytes are guessed.
- Frame quantization references and scan Huffman references are diagnosed exactly but never repaired by table invention. Sequential scans require DC and AC Huffman tables. Progressive DC scans require DC tables; progressive AC scans require AC tables.
- Invalid SOS component references are reported at the source selector byte when a surviving valid frame proves the contradiction.
- `source_preservation` is the fraction of original source bytes retained. Insert-only plans score `1.0`; a two-byte length replacement scores `(source_length - 2) / source_length`.
- Validation calls Pillow `verify()`, then reopens and calls `load()` before RGB conversion. It never enables `ImageFile.LOAD_TRUNCATED_IMAGES`.
- Pixel metrics are counted by iteration rather than materializing `list(rgb.getdata())`. A successfully decoded uniform image has zero non-uniform pixels but still has full content yield.
- Warnings are sorted deterministically. Decode exceptions add a path-independent `validation_error:<ExceptionType>` reason, and `warning_count` always matches the returned warning tuple.

## Verification

Focused Task 5 tests:

`C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest tests/formats/jpeg/test_repair_validate.py -v`

Result: `8 passed in 0.61s`.

All JPEG tests:

`C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest tests/formats/jpeg -v`

Result: `32 passed in 1.04s`.

Full suite:

`C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest -v`

Result: `63 passed in 1.30s`.

Additional direct contract probes covered clean/no-budget empty plans, an exact invalid marker length with a syntax-derived repair, a missing quantization-table reference, and an invalid SOS component selector.

`git diff --check`

Result: exit code `0`, with no whitespace errors.

## Concerns and Deferred Scope

- Length inference deliberately supports only markers whose payload grammar is implemented locally. APP, COM, DAC, DNL, DHP, and EXP content is retained and diagnosed by the parser but is not rewritten in Task 5.
- Missing table references remain diagnosis-only. Task 5 does not copy or synthesize tables, even when a common standard table might appear plausible.
- Strict validation is all-or-nothing. Truncated decoding is not enabled, and hard recovery, coefficient decoding, dimension search, and entropy reconstruction remain Task 6 work.

## Fix Round 1

### RED Evidence

Round 1 added 18 focused review regressions, including parametrized cases, for all seven findings. At the resumed checkpoint, most corrections had already been applied and the exact focused command was:

`C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest tests/formats/jpeg/test_repair_validate.py -q`

Result: `24 passed, 3 failed in 1.12s`.

The remaining RED cases proved that:

- deleting two DQT payload bytes could leave the declared payload locally grammar-valid by consuming the following marker, suppressing the required bounded diagnosis;
- a progressive-table regression searched for the non-contiguous phrase `missing ac Huffman table`, while the correct evidence text was `missing preceding ac Huffman table`;
- a resynchronization marker encoded as `FF FF C4` was rejected when its fill run crossed the declared segment end, so no syntax-proven length plan was produced.

The progressive implementation was already JPEG-correct: DC scans required only DC tables, and surviving AC scans received missing-AC issues. The regression assertion was corrected from `"missing ac Huffman table"` to `"ac Huffman table"`; its assertion excluding every DC selector offset was retained. This changes only the wording match and does not weaken the semantic regression.

### Review Finding Coverage

1. Inner marker false positives are covered by valid DQT payloads containing marker-like bytes and a valid multi-table DQT containing raw EOI bytes. Candidate discovery skips inner-marker inspection whenever the complete payload passes grammar. The deleted-DQT case is diagnosed from the parser-visible unparsed header gap after the locally valid segment, not by authorizing an embedded marker as a repair boundary.
2. Unsafe grammar proof is covered by zero-valued DQT entries and DHT cases with an oversubscribed prefix tree, illegal DC symbols, and duplicate symbols. None can authorize inferred replacement.
3. Table availability and JPEG process semantics are covered by future-table rejection, progressive DC/AC class selection with and without a known frame, and the absence of table-availability issues for an unscanned frame. Definitions are accumulated only when their source offsets precede each scan.
4. Grammar-invalid but in-bounds DQT, DHT, DRI, SOF, and SOS segments each require bounded mismatch diagnosis even when no inner marker is present, while remaining diagnosis-only without syntax proof for a replacement.
5. Resource bounds are covered by marker-dense payload hit/issue caps, repeated malformed-segment caps, early `max_candidates` enforcement, and a regression proving inferred discovery is skipped once an exact plan exhausts the candidate limit.
6. Validation exception conversion is covered for both corrupt content and a missing path. Both return deterministic exception-type warnings and the same complete metric schema instead of raising.
7. Fill-run normalization is covered by `FF FF <marker>` resynchronization. Discovery retains the first `FF` as the boundary, permits the marker code to cross the declared end, and computes the replacement field from the actual length-field source offset.

Boundary-only SOI/EOI recognition is also retained as a defense-in-depth regression: marker-like bytes at the opposite boundary do not suppress exact insertions.

### Design Changes

- DQT validation now rejects zero quantization values; DHT validation checks canonical prefix capacity, symbol legality by table class, and duplicate symbols before a candidate can be grammar-proven.
- Candidate discovery is entered only for parsed grammar failure. A separate header-contiguity check reports a bounded mismatch when a locally valid non-SOS grammar segment is followed by unparsed header bytes, which handles the two-byte DQT deletion without guessing a replacement.
- Marker layout is normalized across fill bytes. Search budgets apply to the first `FF`, while code lookup may continue across the declared boundary; corrected length is `next_marker_offset - length_field_offset`.
- Candidate discovery has explicit suspect-segment, searched-byte, marker-hit, diagnostic-issue, and returned-candidate limits. Exact plans consume `max_candidates` before inferred discovery begins.
- Quantization and Huffman definitions are evaluated in source order at each scan. Required Huffman classes derive from the latest preceding valid frame and scan process: sequential uses DC and AC, progressive DC uses DC, and progressive AC uses AC.
- Every parsed supported grammar failure produces bounded evidence even without a repair candidate. Validation path reads and structural parsing now occur inside deterministic exception conversion.

### GREEN Evidence

Focused Task 5 tests:

`C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest tests/formats/jpeg/test_repair_validate.py -v`

Result: `27 passed in 0.77s`.

All JPEG tests:

`C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest tests/formats/jpeg -v`

Result: `51 passed in 1.27s`.

Full suite:

`C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest -v`

Result: `82 passed in 1.58s`.

`git diff --check`

Result: exit code `0`; Git emitted only its configured LF-to-CRLF working-copy notices, with no whitespace errors.

## Fix Round 2

### Findings and Changes

- Source-ordered frame association previously skipped invalid SOFs and retained an older valid frame. The scan walk now updates context for every preceding SOF and explicitly clears it when the latest frame is invalid. A regression verifies that a later scan receives no exact component or quantization-table finding from stale frame metadata.
- Marker discovery previously bounded the ordinary search span but could traverse an arbitrarily long `FF` fill run beyond that span. Fill traversal now consumes the same remaining byte budget before marker plausibility is evaluated. Normal bounded fill runs still retain their first `FF` as the repair boundary; an over-budget run stops without materializing a candidate.

### Verification Evidence

The two new regressions cover stale-frame clearing and an `FF` fill run longer than `_MAX_SEARCH_BYTES`. The implementing agent completed the code but was interrupted by model capacity before writing its final report. The controller then verified the exact working tree with Python 3.11:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/jpeg/test_repair_validate.py -q
```

Result: `29 passed in 0.95s`.

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/jpeg -q
```

Result: `53 passed in 1.42s`.

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest -q
```

Result: `84 passed in 1.61s`.

`git diff --check` returned exit code `0`; only the configured LF-to-CRLF working-copy notices were printed.

## Fix Round 3

### RED Evidence

The parser-issue resynchronization regression was added first and run with:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/jpeg/test_repair_validate.py::test_invalid_length_resynchronization_fill_run_uses_candidate_budget -q -vv
```

Result: `1 failed in 1.27s`. The assertion expected zero plausibility calls but observed one. This proved that a declared length below two followed by an over-budget `FF` run reached `_future_marker_is_plausible` through its unbudgeted `_segment_fields` fallback.

### Design Change

Parser-issue resynchronization now resolves the parser-provided first-`FF` offset through `_candidate_marker_offsets` with the same `_DiscoveryBudget` already charged for the preceding payload span. The resolver charges the initial marker byte and any fill continuation, stops when the shared byte budget is exhausted, and passes the already-resolved marker-code offset into plausibility validation. Diagnosis and plan generation therefore have no direct unbudgeted fill-run fallback. The normal bounded `FF FF <marker>` path still uses the first `FF` for its inferred length.

### GREEN Evidence

The new regression plus both bounded and normal fill-run regressions:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/formats/jpeg/test_repair_validate.py::test_invalid_length_resynchronization_fill_run_uses_candidate_budget tests/formats/jpeg/test_repair_validate.py::test_filled_resynchronization_marker_uses_first_ff_for_length_repair tests/formats/jpeg/test_repair_validate.py::test_over_budget_fill_run_stops_before_marker_plausibility -q -vv
```

Result: `3 passed in 1.11s`.

Focused Task 5: `30 passed in 1.29s`.

All JPEG tests: `54 passed in 1.78s`.

Full suite: `85 passed in 2.02s`.

`git diff --check` returned exit code `0`; only configured LF-to-CRLF notices were printed.
