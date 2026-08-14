# Preliminary Preview V3 Verification

## Scope

The isolated preview at `.artifacts/preliminary-submission-preview-v3` was
compiled from the 90-source staging manifest and audited recovery directory.
It does not modify `初赛数据集/recover` or `初赛数据集/results.xlsx`.

The `50_20` audit was refreshed with three exact source JPEG artifacts. Its
content-ceiling entry is `at_ceiling`: the decoded source ranges are
`1156:1646`, `1696:12453`, and `17465:20809`, and each published artifact has
the matching SHA-256 fingerprint.

The `03_20` and `79_20` audits were independently rerun with the current PDF
extractor. They expose two and one valid ASCII85+DCT JPEG streams respectively:
`03_20` ranges are `285:4267004` and `4267609:13056220`; `79_20` is
`285:5422066`. All three decoded artifacts were published with matching audit
source ranges. The remaining staging records preserve the previous
source-hash-matched results.

## Preview Results

| Check | Result |
| --- | ---: |
| Workbook rows | 56 |
| EML classifications | 20 |
| PDF classifications | 20 |
| JPG classifications | 16 |
| Content-file entries | 63 |
| Files under `recover` | 100 |
| Missing workbook-referenced files | 0 |
| Invalid main or content files | 0 |

Independent verification used `openpyxl.load_workbook`, Pillow JPEG
verification, strict `pypdf.PdfReader`, Python's MIME parser, and UTF-8 text
decoding.  It found no invalid selected file.

## Artifact-only Rows

Two rows have verified recovered content but no main file, because no valid
top-level repair exists:

| Identifier | Type | Published content |
| --- | --- | --- |
| `03` | PDF | `03-1.jpg`, `03-2.jpg` |
| `50` | JPG | `50-1.jpg`, `50-2.jpg`, `50-3.jpg` |
| `79` | PDF | `79-1.jpg` |
| `80` | EML | `80-1.jpg`, `80-2.jpg` |

These files are exact source-derived JPEG payloads that independently decode.
No unknown bytes, pixels, or MIME body data were synthesized. The large PDF
diagnostic was moved to an unconstrained background process because the
interactive command window is limited to 120 seconds; that process confirmed
the `03_20` and `79_20` payloads above.
