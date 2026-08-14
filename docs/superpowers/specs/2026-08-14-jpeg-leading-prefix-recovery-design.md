# JPEG Leading Prefix Recovery Design

## Goal

Recover JPEG files that contain exactly one complete source-derived JPEG island
surrounded by unrelated prefix or suffix bytes. The first target is preliminary
sample `50_20`.

## Evidence

`50_20` contains a complete JPEG island at offsets `1156..1646`: SOI, APP, DQT,
SOF, DHT, SOS, source entropy, and EOI all survive. The source has 1156 bytes of
unrelated prefix data and 42420 bytes of unrelated suffix data. The existing
exact-marker candidate treats the entire source as one JPEG and fails independent
image decoding.

## Recovery Rule

Add a candidate generator that identifies complete parser-verified JPEG islands
inside the source. It may delete only bytes outside the unique island and must
publish the island byte-for-byte without adding, replacing, or re-encoding it.

The candidate is eligible only when all conditions hold:

- The island contains SOI, EOI, valid DQT, SOF, DHT, SOS, and source entropy data.
- Exactly one complete, independently decodable island is found.
- No island byte is deleted or replaced, and no MCU, coefficient, table, or pixel
  data is synthesized.
- Existing JPEG validation and an independent Pillow decode both succeed.
- Existing ranking metrics report no synthetic MCUs and full source entropy
  preservation.

## Candidate Ranking

The island candidate ranks ahead of broad marker repair only after it passes the
same validation gate. Candidates with multiple complete islands, incomplete
topology, or failed decode are discarded rather than published.

## Testing

Create a fixture with a non-JPEG prefix, a complete JPEG island, and non-JPEG
suffix bytes. The regression must first fail because no island candidate exists,
then pass after implementation. Assert that selected bytes equal the exact island
slice and Pillow verifies it. Retain negative tests proving that multiple islands
and a truncated island produce no island candidate.

## Scope

This change is a generic source-only JPEG structural repair. It does not use
reference content, prior content completion, approximate matching, or synthetic
image data. It does not target headerless samples or embedded JPEG attachments
where more than one complete island is present.
