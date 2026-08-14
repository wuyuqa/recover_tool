# Preliminary Content Ceiling Design

## Goal

Maximize verified recovery of the 60 real damaged preliminary files, distinguish
them from 30 confusion files, measure recovered content against an evidence-based
ceiling, and produce a competition-compliant submission package.

## Scope and Constraints

- The preliminary set contains 20 EML, 20 JPG, 20 PDF, and 30 confusion files.
- A valid recovered file must be independently parseable and every published
  content artifact must exist and be decodable.
- Training references may supply offline structural priors for all formats.
- Reference content bytes may be restored only when exactly one reference file
  proves the damaged source is its deletion-only subsequence. The audit must
  record that proof and the matched reference identity.
- Similarity, file numbering, and nearest-neighbour appearance are not evidence
  for copying content from a reference.
- A file that opens is not automatically content-complete.

## Content Ceiling Manifest

Introduce a read-only analysis report for each preliminary input. It records the
detected class, target/confusion classification, source-visible text and image
ranges, recoverable streams, reference deletion-only evidence, and a lower-bound
recovery ceiling. It then compares the selected repair and published artifacts to
that ceiling.

The report has three outcomes:

1. `at_ceiling`: all source-proven content is published.
2. `below_ceiling`: source-proven content remains unreported or unextracted.
3. `blocked`: a required region is absent or cannot be decoded with source and
   permitted prior evidence.

This is an evidence report, not a claim that unknown original content is exact.

## Repair Work

### JPEG

Investigate 09, 26, 50, 69, and 70 separately. Use source marker topology,
entropy resynchronization, and training-derived DQT/DHT/SOF/SOS candidates.
Permit deletion-only reference completion only on a unique proof. Retain only
candidates that decode without synthetic MCUs and whose decoded source prefix and
suffix are consistent with the original entropy stream.

### PDF

Investigate 03 and 79 for recoverable image streams. Extend artifact extraction
to validate image stream boundaries, recover source-evidenced unlinked XObjects,
and distinguish absent payload from a parser limitation. Re-check the 18 already
published PDFs so `invalid_image_stream` means a documented irrecoverable stream,
not a missed artifact.

### EML

Investigate 80's malformed MIME structure and preserve its two source-extracted
JPEG artifacts. Repair the main message only when boundaries, headers, and
transfer payloads have source or permitted deletion-only prior evidence.

## Verification

Use independent parsers after pipeline validation: Pillow for JPG, pypdf plus
page/render checks for PDF, and Python's email parser for EML. Verify every
artifact path, media decode, UTF-8 text encoding, source range, and reference in
the content ceiling manifest.

## Submission Compiler

Create a separate submission-preview compiler. It copies only selected files and
their allowed artifacts into a clean destination, renaming them to the required
two-digit identifiers. For direct JPG inputs, the recovered JPG itself is the
only content name. It writes the four-column `results.xlsx` template with newline
separated artifact names and validates all rows before the final destination is
touched.

