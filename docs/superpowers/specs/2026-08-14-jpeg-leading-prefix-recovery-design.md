# JPEG Leading Prefix Recovery Design

## Goal

Recover JPEG files whose source retains a coherent marker topology and entropy
payload but begins with bytes outside that topology and lacks only the SOI and/or
EOI markers. The first target is preliminary sample `50_20`.

## Evidence

`50_20` has verified APP, DQT, SOF, DHT, SOS, and entropy evidence beginning at
offset 1158. The existing exact-marker candidate inserts SOI at offset zero and
EOI at the source end. It fails independent image decoding because the 1158-byte
prefix remains between SOI and the first valid segment.

## Recovery Rule

Add a candidate generator that identifies the earliest source offset beginning a
continuous, parser-verified JPEG segment chain. It may delete only the source
prefix before that offset, insert SOI immediately before the chain, and append
EOI only when the audit establishes it is absent.

The candidate is eligible only when all conditions hold:

- The retained chain contains valid DQT, SOF, DHT, SOS, and source entropy data.
- No segment bytes at or after the chosen start are deleted or replaced.
- The source entropy bytes are unchanged and no MCU, coefficient, table, or pixel
  data is synthesized.
- Existing JPEG validation and an independent Pillow decode both succeed.
- Existing ranking metrics report no synthetic MCUs and full source entropy
  preservation.

## Candidate Ranking

The new candidate ranks ahead of the old start/end-marker-only plan only after it
passes the same validation gate. Candidates with an ambiguous marker start,
incomplete topology, or failed decode are discarded rather than published.

## Testing

Create a JPEG fixture with a non-JPEG prefix, a valid source-derived JPEG body,
and missing outer markers. The regression must first fail because no loadable
candidate exists, then pass after implementation. Assert that the selected bytes
equal `SOI + source[body_start:] + EOI`, the discarded prefix is the only deleted
source span, and Pillow verifies the result. Retain a negative test proving that
an interrupted or ambiguous marker chain produces no prefix-trim candidate.

## Scope

This change is a generic source-only JPEG structural repair. It does not use
reference content, prior content completion, approximate matching, or synthetic
image data. It does not target headerless samples that lack verified SOF/SOS/DHT
topology.
