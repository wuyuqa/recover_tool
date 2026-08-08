# Headerless Baseline JPEG Entropy Recovery Design

## Goal

Recover useful JPEG content when a baseline image retains quantization tables,
one or more Huffman tables and an entropy region, but has lost its SOF0, SOS
and other DHT segments. The runtime must use only the damaged source bytes.

## Evidence and scope

Training samples 23 and 46 retain SOI, an ICC APP2 segment, two DQT segments,
one AC Huffman table and EOI. SOF0, DC tables, chroma AC table and SOS are
absent. Their entropy regions also contain a single interior deletion. This is
not a valid case for copying a reference header or for asserting a source
dimension from a file name.

The new path applies only when all of these conditions hold:

- a valid JPEG SOI and EOI are present;
- at least one DQT and one independently parsed DHT table survive;
- no valid frame and no valid scan survive;
- a non-empty byte range follows the final valid DHT and precedes EOI.

All other JPEG paths retain their current behavior.

## Architecture

1. Detect a headerless baseline entropy region and construct only standard
   source-compatible baseline layouts: grayscale, or RGB/YCC 4:2:0 when two
   DQT table identifiers and a colour ICC profile support it.
2. Generate bounded missing-Huffman candidates from source tables, Annex-K
   tables, and table-shape permutations that retain only legal JPEG symbols.
   The generator never reads a reference file and tags every non-source table
   as an inference.
3. Decode candidates incrementally. A candidate is retained only when it
   reaches a coherent MCU boundary. It may terminate at the first proven
   entropy deletion, but must not invent entropy bytes.
4. Enumerate dimensions consistent with the recovered MCU grid and retain
   reparsable JPEGs. Candidate ranking favours complete verified MCUs, then
   retained entropy, then pixel-domain non-uniformity; it does not use a
   reference image or sample identifier.

## Safety and correctness

- No hard-coded file names, dimensions, image bytes, reference paths or
  reference DHT definitions are permitted in runtime code.
- The source entropy bytes before a discovered deletion remain byte-for-byte
  unchanged.
- Missing DHT definitions are marked inferred; candidates that fail decoding
  or Pillow loadability are discarded.
- Existing exact-marker and source-proven topology repairs retain precedence.

## Verification

- Unit tests cover recognition of the headerless pattern, rejection of files
  without DQT/DHT evidence, and preservation of entropy bytes in a generated
  plan.
- The 23/46 integration tests require publishing a loadable candidate when a
  bounded source-derived reconstruction exists.
- JPEG and EML regression suites, then the full training gate, must remain
  green except for already documented unrecoverable-content gates.
