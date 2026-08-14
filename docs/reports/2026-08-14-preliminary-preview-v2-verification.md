# Preliminary Preview V2 Verification

## Scope

The isolated preview at `.artifacts/preliminary-submission-preview-v2` was
compiled from the 90-source staging manifest and audited recovery directory.
It does not modify `初赛数据集/recover` or `初赛数据集/results.xlsx`.

The `50_20` audit was refreshed with three exact source JPEG artifacts.  Its
content-ceiling entry is `at_ceiling`: the decoded source ranges are
`1156:1646`, `1696:12453`, and `17465:20809`, and each published artifact has
the matching SHA-256 fingerprint.  The staging manifest otherwise preserves
the previous source-hash-matched records; it is not a full re-analysis of the
large damaged PDFs.

## Preview Results

| Check | Result |
| --- | ---: |
| Workbook rows | 54 |
| EML classifications | 20 |
| PDF classifications | 18 |
| JPG classifications | 16 |
| Content-file entries | 60 |
| Files under `recover` | 97 |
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
| `50` | JPG | `50-1.jpg`, `50-2.jpg`, `50-3.jpg` |
| `80` | EML | `80-1.jpg`, `80-2.jpg` |

These files are exact source-derived JPEG payloads that independently decode.
No unknown bytes, pixels, or MIME body data were synthesized.  PDF `03_20`
and `79_20` remain excluded because their damaged source streams did not yield
a complete independently decodable image in the prior evidence audit; their
large-file parser runs also exceeded the 120-second diagnostic window.
