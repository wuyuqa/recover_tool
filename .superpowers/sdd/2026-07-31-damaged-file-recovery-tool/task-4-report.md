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
