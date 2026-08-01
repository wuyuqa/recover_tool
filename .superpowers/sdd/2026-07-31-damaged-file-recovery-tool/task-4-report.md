# Task 4 Report: JPEG Structural Parser and Detector

## Scope

Implemented the byte-only JPEG structural model, parser, entropy event iterator, deterministic multi-evidence detector, Pillow-only test fixture builder, and focused tests. Runtime parser and detector modules do not inspect paths, names, IDs, references, or use Pillow.

## TDD Evidence

### RED

1. `C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest tests\formats\jpeg\test_parse_detect.py -v`
   initially failed during collection with `ModuleNotFoundError: No module named 'recover_tool.formats'`, confirming the requested JPEG modules were absent.
2. After the initial implementation, the progressive JPEG contract test failed with `AttributeError: 'JpegScan' object has no attribute 'entropy_start'`. This drove entropy source bounds and scan/component metadata into the immutable model.
3. The mixed-validity frame test failed because a valid SOF hid a separate invalid SOF. This drove independent invalid-SOF conflict collection while retaining the one-time positive SOF score.
4. The progressive scan approximation test failed with `AttributeError: 'JpegScan' object has no attribute 'successive_high'`. This drove explicit `Ah` and `Al` fields rather than storing only their combined byte.

### GREEN

`C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest tests\formats\jpeg\test_parse_detect.py -v`

Result: `13 passed`.

The focused cases cover headerless JPEG evidence, SOI deletion, bounded header deletion mutations, FF00 stuffing, RST, FF fill followed by EOI, dangling FF, invalid segment-length resynchronization, invalid SOF dimensions/components, missing SOS frame-component references, progressive SOF2 multi-scan parsing, exact segment end offsets, and retained DQT/DHT/DRI metadata.

## Implementation Decisions

- `JpegStructure` is the one-pass handoff object for later repair work. It retains segments, frames, scans, entropy events, bounded `DamageIssue` records, DQT/DHT segment references, and the DRI restart interval.
- Frame components retain component ID, horizontal/vertical sampling, and quantization-table selector. Scan components retain component ID and DC/AC Huffman selectors; scans retain entropy start/end and `Ss`, `Se`, `Ah`, and `Al`.
- Parsing has explicit `HEADER` and `ENTROPY` states. Entropy handling follows the required branch order for FF00, RST, EOI, FF fill, and other markers. A non-EOI entropy marker returns to HEADER and is reprocessed, supporting progressive multi-SOS images.
- Header segment lengths must be at least two bytes and terminate within the source. Invalid lengths create bounded issues and forward-resynchronize only at legal `FF` markers; `FF00` is never accepted as a header marker.
- Detector contributions are stored as individual `Evidence` records and each positive category is awarded at most once. Scores use only source bytes, sum exact required weights, apply the specified conflicts, and clamp to `[0, 1]`.

## Verification

`C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest -v`

Result: `44 passed in 1.24s`.

`git diff --check`

Result: exit code `0`, with no whitespace errors.

## Self-Review and Concerns

Reviewed parser state transitions, marker-length arithmetic (`segment.end_offset = marker_offset + 2 + declared_length` for normal markers), bounded resynchronization progress, and one-time evidence/conflict categories. The parser intentionally records syntax and source bounds only; table canonicality, coefficient decoding, and repair inference remain for later tasks. DQT/DHT payload validation here is structural, not a substitute for Task 6 Huffman legality checks.

## Fix Round 1

### Root Causes and Changes

- Unterminated entropy scans retained their initialized empty range because the entropy state returned directly at EOF. The parser now closes that scan at `len(data)`, retains immutable `JpegStructure.source` bytes for later consumers, and records one bounded `unterminated_entropy` issue.
- Header resynchronization called a run-scanning helper for every byte in long FF runs, and every malformed candidate appended an issue. Resynchronization now consumes each FF run monotonically, while issue collection has the documented deterministic `_MAX_ISSUES = 32` cap.
- Frame and scan validation conflated structural syntax with baseline/progressive semantics. Component IDs now permit all unique byte values including zero, sampling factors are restricted to `1..4`, C0 requires 8-bit precision, C1 permits 8/12-bit sequential scans, and C2 applies DC/AC spectral plus `Ah`/`Al` constraints. Unsupported legal SOF processes remain structurally retained but do not receive a positive SOS validity claim.
- Scan context used only a component tuple, so unknown and stale frames were indistinguishable. Scans now retain their originating frame marker; invalid SOFs clear active context, and the detector reports a missing component only where a known valid frame contradicts the scan.
- Entropy evidence was selected globally. It is now selected from qualifying events inside the same valid scan's entropy bounds. DHP and EXP were added to the length-bearing marker taxonomy, and the literal-identifier-only conflict is emitted only for an actual recognized APP identifier without other positive evidence.

### RED/GREEN Evidence

1. `C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest tests\formats\jpeg\test_parse_detect.py -v`
   after adding regressions: `10 failed, 12 passed`. Failures reproduced every reviewed finding: stale/unknown frame conflicts, EOF entropy bounds, issue flood, component domains, baseline/progressive semantics, entropy association, DHP/EXP taxonomy, and identifier-only diagnostics.
2. The first GREEN run exposed one incorrect regression value: `0x32` is a valid progressive approximation because `Ah == Al + 1`. The test was corrected to invalid `0x31` before rerunning.
3. `C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest tests\formats\jpeg\test_parse_detect.py -v`
   result: `22 passed in 0.95s`.
4. `C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest -v`
   result: `53 passed in 1.31s`.
5. `git diff --check`
   result: exit code `0`.

### Remaining Scope

This round remains parser/detector-only. It does not perform EOI repair, coefficient decoding, or Huffman canonicality validation; those remain later task responsibilities.

## Fix Round 2

### Root Causes and Changes

- SOS syntax was coupled to a known frame process, so a scan with a deleted SOF became invalid despite surviving coherent scan syntax and entropy bytes. Unknown-frame scans now retain syntax validity and qualify for same-scan entropy evidence; known C0/C1/C2 frames still receive their process-specific validation, and unknown frames still cannot create a missing-component contradiction.
- The detector converted every parser issue into an impossible-segment-length conflict. It now selects only `invalid_segment_length` issues for the `-0.15` conflict, leaving the bounded missing-EOI/unterminated-entropy diagnostic independent.

### RED/GREEN Evidence

1. `C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest tests\formats\jpeg\test_parse_detect.py -v`
   after adding regressions: `2 failed, 21 passed`. The failures showed the missing-EOI file receiving `jpeg.impossible_segment_length`, and a SOF-removed SOS/FF00/EOI stream retaining only `jpeg.eoi` rather than SOS and entropy evidence.
2. `C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest tests\formats\jpeg\test_parse_detect.py -v`
   result: `23 passed in 0.93s`.
3. `C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest -v`
   result: `54 passed in 1.39s`.
4. `git diff --check`
   result: exit code `0`.

## Fix Round 3

### Root Cause and Change

The unknown-frame branch accepted every syntactically shaped SOS, including a scan incompatible with both local sequential and progressive rules. Unknown frames now require compatibility with at least one supported semantic family: exact sequential constants or the local progressive DC/AC and successive-approximation rules. This retains evidence for the surviving valid sequential/progressive forms without a frame while rejecting known-invalid hybrids.

### RED/GREEN Evidence

1. `C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest tests\formats\jpeg\test_parse_detect.py -v`
   after adding the unknown-frame hybrid regression: `1 failed, 23 passed`. The invalid `Ss=0, Se=62` stream incorrectly emitted `jpeg.sos`.
2. `C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest tests\formats\jpeg\test_parse_detect.py -v`
   result: `24 passed in 0.96s`.
3. `C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe -m pytest -v`
   result: `55 passed in 1.27s`.
4. `git diff --check`
   result: exit code `0`.
