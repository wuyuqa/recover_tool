# Preliminary Submission Preview Verification

## Scope and Evidence Boundary

This verification produced a new preview in
`.artifacts/preliminary-submission-preview`; it did not alter the competition
dataset, the original first-batch results, or the targeted results. Its staged
inputs are `.artifacts/preliminary-final-staging/audit` and
`.artifacts/preliminary-final-staging/recover`: the first batch plus the latest
targeted audit records, with only the `06_6` and `68_6` targeted recoveries
added to the first-batch outputs.

The compiler manifest is
`.artifacts/preliminary-final-staging/content-ceiling.json`. It has 90 entries
whose audit `source_sha256` values were independently checked against the 90
damaged source files. Its evidence mode is source-only: it has no training
reference scan and every entry records `reference_proof.status` as
`not_provided`.

A full source-artifact re-analysis of all 90 damaged files was started without
a reference directory, but was stopped after several minutes while parsing
large damaged PDFs and before it wrote a manifest. Therefore the staging
manifest preserves the existing source-only hard-target outcomes and otherwise
records audited, hash-matched published outputs. It is a compiler selection
manifest, not proof of exact unseen original content.

## Selection Evidence

| Category | PDF | EML | JPEG | Total |
| --- | ---: | ---: | ---: | ---: |
| Target classification | 20 | 20 | 20 | 60 |
| Published target main files | 18 | 19 | 15 | 52 |
| Confusion classification | - | - | - | 30 |
| Published confusion main files | - | - | - | 0 |

The compiler consumed the 52 published target records and created 52 workbook
rows. It rejected no selected row and selected no confusion record.

## Independent Preview Validation

The independent checker used `openpyxl.load_workbook`, `PIL.Image.open(...).verify()`,
`pypdf.PdfReader(..., strict=True)`, `email.parser.BytesParser`, and UTF-8
decoding. It did not call the compiler's validation helpers.

| Check | Result |
| --- | ---: |
| Workbook rows | 52 |
| Valid PDF main files | 18 |
| Valid EML main files | 19 |
| Valid JPEG main files | 15 |
| Decoded image content files | 22 |
| UTF-8 text content files | 33 |
| Workbook content-file entries resolved | 55 |
| Preview files, including `results.xlsx` | 93 |

Every selected workbook row names an existing valid main file. Every nonempty
workbook content entry names an existing preview file that decoded with the
format-specific check above. The preview contains only `results.xlsx` and
files directly beneath `recover`; it contains no source or audit files.

## Below-Ceiling and Blocked Targets

| Source | Outcome | Evidence-based explanation |
| --- | --- | --- |
| `03_20` | `below_ceiling` | The existing source-only ceiling record has two independently decoded source image artifacts, but no matching published artifact. Reason: `unpublished_source_artifact`. |
| `09_20` | `blocked` | The JPEG audit records `jpeg.headerless_missing_topology`; no independently decodable source artifact or published main file is available. Reason: `missing_header_evidence`. |
| `26_20` | `blocked` | The JPEG audit records `jpeg.headerless_missing_topology`; no independently decodable source artifact or published main file is available. Reason: `missing_header_evidence`. |
| `50_20` | `blocked` | Three independently decoded JPEG islands exist in the source, but no source-only rule identifies one as the primary file. Reason: `ambiguous_source_artifacts`. |
| `69_20` | `blocked` | The JPEG audit records `jpeg.headerless_missing_topology`; no independently decodable source artifact or published main file is available. Reason: `missing_header_evidence`. |
| `70_20` | `blocked` | The JPEG audit records `jpeg.headerless_missing_topology`; no independently decodable source artifact or published main file is available. Reason: `missing_header_evidence`. |
| `79_20` | `below_ceiling` | The existing source-only ceiling record has one independently decoded source image artifact, but no matching published artifact. Reason: `unpublished_source_artifact`. |
| `80_6` | `blocked` | Two JPEG artifacts independently decode, but the EML audit records a malformed MIME boundary; no valid EML main file was selected. Reason: `malformed_mime_boundary`. |

No reference-derived byte restoration is asserted here. In particular, neither
the valid preview files nor the counts above establish the exact content of
unseen portions of an original damaged file.

## Automated Verification

`$env:PYTHONPATH='src'; py -3.11 -m pytest -q` completed with `620 passed in
177.39s`.
