# Stage 3 Conservative Repair Design

Date: 2026-08-02
Status: approved for implementation by the user

## Goal

Improve third-stage repair output on the training gate while preserving the
completed first-stage type identification and second-stage localization
results. The first repair milestone is to convert high-confidence, already
diagnosed EML defects into publishable repair candidates.

## Constraints

- Runtime decisions use only bytes in the input file and parsed format
  structures.
- No filename, path, sample identifier, reference file, label, hash, dataset
  order, or difficulty metadata is used by runtime code.
- Reference files remain evaluation-only.
- Repair candidates must be generated only from independent structural
  evidence.
- Candidate count and per-file runtime stay bounded.
- JPEG repair must not perform lossy pixel-domain re-encoding when original
  entropy bytes can be preserved.

## Stage 3A: EML Candidate Coverage

The first repair increment targets EML cases where localization already reports
strong evidence but `generate_eml_plans` emits no candidate.

1. `eml.merged_transfer_header_body`: when a
   `Content-Transfer-Encoding` value starts with a known encoding token and is
   immediately followed by encoded body bytes, split the line at the token
   boundary and insert a header/body separator. The encoded suffix remains
   byte-for-byte unchanged as body content.
2. `eml.header_run_after_separator`: when a body begins with a strong run of
   transport headers, remove the premature separator by inserting a replacement
   header/body separator after the recovered header run. This remains
   conservative because the run requires multiple valid field names and strong
   mail-routing evidence.
3. Existing Base64 terminal-padding and multipart-boundary repairs remain in
   place. Unlabelled Base64 gap diagnoses stay diagnosis-only unless later
   evidence can prove a safe, non-invented candidate.

## Later Repair Work

PDF repair will extend canonical reconstruction to more stream-boundary and
xref-tail failures while keeping only independently renderable pages. JPEG
repair will continue coefficient-domain and container-level recovery, using
EXIF/RST/DHT evidence and avoiding lossy re-encoding.

## Testing

Each repair rule gets a failing regression test and a near-neighbor test that
proves ordinary or ambiguous content is not modified. Verification includes
focused format tests, full pytest, compile checks, whitespace checks, and the
training gate report.
