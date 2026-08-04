# Task 3 Report: Executable JPEG Header Topologies

## Scope

Implemented source-evidenced dimension recovery and bounded JPEG header topology synthesis in `src/recover_tool/formats/jpeg/repair.py`.

- Parses exact Exif dimensions and validated embedded JPEG thumbnails without Pillow.
- Requires a complete coefficient decode before accepting dimensions or MCU geometry.
- Uses only surviving DQT selectors and surviving DHT definitions.
- Accepts an absent frame layout only from a standard 8-bit, three-component 4:2:0 Exif thumbnail.
- Emits a single `SOF0 -> DHT -> SOS` insertion before the discovered entropy region.
- Rejects missing DHT definitions, component/selector mismatches, incompatible dimensions, invalid segment payloads, and non-reparsable candidates.
- Retains source entropy bytes verbatim and caps deterministic candidates at three.
- Runs before the pre-existing missing-frame/missing-scan early return in hard planning.

No DHT reconstruction, coefficient recovery changes, entropy fabrication, pixel recompression, runtime filename/reference logic, or network access were added.

## TDD Evidence

Initial Task 3 slice: 7 failures. The failures were the missing helpers (`recover_dimension_evidence`, `recover_header_topologies`, and `build_topology_operations`) and the absence of a topology plan.

After implementation:

```text
7 passed, 29 deselected
```

The full hard-recovery suite after Task 3 reports 33 passed and three failures assigned to later tasks: one missing Task 4 Huffman-configuration API and two Task 5 synthetic-MCU semantics assertions.

## Fixture Correction

The precommitted positive fixture deleted all DHT segments while expecting a topology. That contradicted the governing source-only requirement and Task 3's surviving-table contract. The positive fixture now:

- preserves source DHT segments;
- includes an independently parsed Exif thumbnail;
- deletes only SOF/SOS;
- uses a 64x32 image so the exposed entropy exceeds the entropy discovery minimum.

Separate negative tests assert that fully missing DHT yields no topology and that a scan/frame component mismatch yields no operations.

## Verification

- Task 3 focused tests: 7 passed.
- JPEG module bytecode compilation: passed.
- Synthesized fixture candidate strict in-memory validation: loadable, 64x32, one scan, zero warnings.
- `git diff --check`: passed.

## Review Round 1

Accepted review findings were implemented as follows:

- A valid surviving SOF whose complete entropy decode matches now produces `sof_exact` evidence ahead of `exif_exact`, thumbnail-ratio, and bounded-MCU evidence.
- APP1 metadata, SOF layouts, SOS templates, DQT selectors, and DHT definitions used for a raw entropy region must occur before `entropy.start`. Later records are rejected, and final topology serialization reparses using the same preceding-table cutoff.

The suggestion to remove bounded test coefficient decoding was not accepted because Task 3 explicitly requires a whole-MCU test decode before thumbnail-ratio or bounded-MCU dimensions can be considered evidence. That probe remains bounded to 512 dimension trials, performs no Pillow calls or pixel-domain recompression, and cannot fabricate entropy or coefficients.

Round 1 verification: 10 Task 3 tests passed. The full hard-recovery file reported 36 passed and the same three later-task failures described above.
