# JPEG Leading Prefix Recovery Design

## Goal

Recover JPEG files that contain exactly one complete source-derived JPEG island
surrounded by unrelated prefix or suffix bytes. The repair must reject sources
that contain several independently decodable islands, because source evidence
alone cannot prove which one is the intended primary image.

## Evidence

Direct raw-marker enumeration supersedes the earlier single-island observation
for preliminary sample `50_20`: it contains three independently parsed and
decoded JPEG islands at `1156..1646`, `1696..12453`, and `17465..20809`.
Consequently it is a negative safety case for this feature, not a valid automatic
publication target. An earlier audit stopped at the first EOI and incorrectly
classified the remaining bytes as unrelated suffix data.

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
