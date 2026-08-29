# JPEG Paired Full-Entropy Solver Design

## Objective

Recover the maximum source-supported image content from preliminary JPEG samples 09, 26, 69, and 70. The solver must improve competition repair and pixel-content yield without using an unavailable reference image or fabricating entropy bytes.

## Evidence

- 09 and 26 share an identical encoder prefix through byte 157 and diverge in the damaged DHT region.
- 69 and 70 share an identical encoder prefix through byte 631 and diverge in the damaged DHT region.
- Each file retains a large byte-stuffed entropy region and an EOI marker.
- Existing candidates validate only 2, 32, 128, and 2 MCUs respectively, so short-prefix validity is not a useful ranking target.

## Architecture

The prior library will group compatible JPEG headers by normalized APP, DQT, and surviving DHT signatures. A paired search will intersect candidate structural headers and Huffman table sets across every source in a sibling group. Candidates then pass increasing MCU horizons and a mandatory full entropy scan. Frame dimensions are enumerated only from MCU totals that consume the stream to a legal JPEG padding boundary.

The paired layer orchestrates existing parsing, prior, Huffman, and entropy verification primitives. It does not duplicate the repair decoder. A candidate is publishable only when it preserves the source entropy, contains no synthetic MCU, loads as a nonblank JPEG, and strictly improves verified source coverage over the current result.

## Candidate Ranking

1. All sibling sources reach a clean full-stream end.
2. One source reaches a clean full-stream end and the others increase verified MCU horizons.
3. Maximum minimum verified entropy coverage across the sibling group.
4. Maximum total verified MCU count.
5. Existing structural and image-quality tie breakers.

Natural-image statistics may break ties between structurally equivalent candidates, but cannot override entropy validity.

## Failure Handling

If no full-stream candidate exists, retain the best independently verified prefix or resynchronized content island. Search databases remain resumable and record rejection reasons. No candidate is copied into the formal submission merely because it is loadable.

## Verification

- Synthetic tests prove pair intersection rejects candidates that pass only one source.
- Full-stream tests prove short false parses cannot win.
- Dimension tests require exact MCU count and legal terminal padding.
- Real-sample gates report verified MCU count, entropy coverage, clean-end status, dimensions, and output size for 09/26/69/70.
- Existing JPEG and integration tests must remain green.

