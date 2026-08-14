# Preliminary Hard Recovery Targets

## Scope and Evidence Boundary

This report covers extensionless preliminary source files `09_20`, `26_20`, `50_20`, `69_20`, `70_20`, `03_20`, `79_20`, and `80_6`. It uses the matching records in `.artifacts/preliminary-targeted/audit` and existing files in `.artifacts/preliminary-targeted/recover`.

Every cited audit applies to the matching source SHA-256. Its policy is `source_only_plus_generic` with `same_content_completion` disabled. Generic priors therefore cannot supply missing content. A full reference-enabled ceiling run was started on 2026-08-14 but exceeded its 10-minute limit while independently parsing damaged PDFs, before it emitted a manifest; this report does not claim that no deletion-only reference match exists and does not call any target unrecoverable.

## Classification

| Source | Audit evidence | Classification | Permitted route |
| --- | --- | --- | --- |
| `09_20` | JPEG selected; no selected output or decoded source artifact. `jpeg.headerless_missing_topology` records retained entropy after DQT/DHT but missing SOF0, SOS, DC-table, and chroma-table evidence. | `blocked`: `missing_header_evidence` | Preserve the source. Publish only after a complete header and source entropy independently decode; generic header inference cannot establish unseen image content. |
| `26_20` | JPEG selected; no selected output or decoded source artifact. The audit records the same `jpeg.headerless_missing_topology` condition. | `blocked`: `missing_header_evidence` | Same evidence requirement as `09_20`. |
| `50_20` | Raw marker enumeration finds three independently parsed and decoded JPEG islands: `1156..1646`, `1696..12453`, and `17465..20809`. The existing top-level parser stopped at the first EOI, so its earlier missing-SOI/EOI diagnosis applied only to the outer byte stream. | `blocked`: `ambiguous_source_artifacts` | Do not choose a primary image automatically. Publish only an explicitly requested multi-artifact extraction or a uniquely evidenced primary file. |
| `69_20` | JPEG selected; no selected output or decoded source artifact. The audit records `jpeg.headerless_missing_topology`. | `blocked`: `missing_header_evidence` | Same evidence requirement as `09_20`. |
| `70_20` | JPEG selected; no selected output or decoded source artifact. The audit records `jpeg.headerless_missing_topology`. | `blocked`: `missing_header_evidence` | Same evidence requirement as `09_20`. |
| `03_20` | PDF selected; no selected output or source-visible artifact. The audit records malformed object/stream structure and `invalid_image_stream`. | `blocked`: `absent_image_payload` | Retain only a DCT image payload whose boundaries and JPEG decode are independently verified from source bytes. |
| `79_20` | PDF selected; no selected output or source-visible artifact. The audit records malformed object/stream structure and `invalid_image_stream`. | `blocked`: `absent_image_payload` | Same evidence requirement as `03_20`. |
| `80_6` | EML selected. The audit records `eml.missing_mime_version` and `eml.missing_multipart_content_type`; two source-decoded JPEG payloads are listed and already exist as `80_6-1.jpg` and `80_6-2.jpg`. | `blocked`: `malformed_mime_boundary` | The independently decoded JPEG payloads may remain published. Any EML container recovery must use source-supported MIME boundary/header evidence and reparse successfully. |

`unpublished_source_artifact` remains the distinct `below_ceiling` reason for a source-decoded artifact with no matching, decodable audited publication. It does not apply to parser-only JPEG/PDF candidates above.
