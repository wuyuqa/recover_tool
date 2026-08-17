# RecoverTool 6.0: Scoring-Aware Content and Optimized-JPEG Recovery

## 1. Objective

RecoverTool 6.0 shall maximize the preliminary competition score without inventing missing user content. It shall:

1. identify exactly the twenty PDF, twenty JPEG, and twenty EML targets among ninety damaged inputs;
2. produce repaired files that standard desktop software can open without warnings and that display non-empty, non-garbled content;
3. extract as much source-supported text and image content as possible;
4. rank candidates by estimated competition content score rather than by loadability alone; and
5. package a submission whose filenames and `results.xlsx` references satisfy the supplied template.

The implementation remains fully offline. Training/reference files may contribute format-level priors, but the tool must not copy same-content payloads into a target or require a competition reference at run time.

## 2. Confirmed Evidence and Constraints

### 2.1 Competition scoring

The competition document states that text content is judged using a longest-common-subsequence algorithm but does not specify the normalization denominator. Therefore extra text cannot be assumed to be free. Image content is judged by pixel matching. Composite PDF and EML scores weight text and images by their payload distribution.

The submission template's PDF text artifact contains semantic body text and excludes page furniture, document metadata, captions, and page numbers. Version 6.0 will treat this as a formatting prior, not as permission to discard uncertain source text.

### 2.2 EML state

The current twenty submitted EML files parse successfully with Python's standards-compliant email parser. Their text parts declare UTF-8 and contain no replacement characters, NUL bytes, undecoded quoted-printable escapes, or long base64 strings mistaken for text. Reported garbling is therefore most likely caused by an older output, source-view display, or client-specific MIME/header handling. Version 6.0 must nevertheless canonicalize MIME transport and audit source coverage.

### 2.3 JPEG classification

`09_20`, `26_20`, `69_20`, and `70_20` are JPEG targets. Each contains SOI/JFIF, two valid quantization tables, one optimized Huffman table, a large byte-stuffed entropy stream, and EOI. `69_20` and `70_20` also contain a coherent Google sRGB ICC profile.

The thirty UNKNOWN inputs do not show the same correlated topology and entropy evidence. Random two-byte marker occurrences, embedded thumbnails, or synthetic-header decodability are insufficient for JPEG classification. `50_20` is UNKNOWN and `62_12` is the twentieth JPEG target.

### 2.4 Hard-JPEG damage model

The four hard JPEGs retain most or all scan entropy but have lost SOF0, SOS, and three of four content-optimized Huffman tables. Current small images consume less than 0.2 percent of their source entropy and are not meaningful content recovery. The current validator's `content_yield=1.0` for such outputs is misleading.

## 3. Architecture

Version 6.0 adds four bounded components while preserving the existing adapters and pipeline:

1. `TextCoverageLedger`: records decoded text, source byte ranges, transfer encoding, confidence, and excluded page-furniture spans.
2. `SubmissionTextSelector`: converts full source-supported text into the conservative submission text while retaining a complete audit representation.
3. `JpegEvidenceProfile`: separates strong correlated JPEG evidence from incidental marker bytes and measures entropy coverage.
4. `OptimizedHuffmanSolver`: jointly solves missing canonical tables over full MCU structure and verifies candidates by full-stream fixed points and byte-exact round trips.

These components expose deterministic data structures. Candidate ranking consumes their metrics but cannot silently replace source evidence with prior payload.

## 4. EML Design

### 4.1 Segmented decoding

For each text-bearing MIME part, the extractor shall:

1. identify source-supported plain, base64, or quoted-printable regions;
2. decode valid regions independently across real damage gaps;
3. trim only incomplete transfer units and incomplete UTF-8 boundary bytes;
4. retain the ordering that can be established from source offsets; and
5. record every retained segment in `TextCoverageLedger`.

No characters are synthesized across an unproven gap. Adjacent decoded segments may be joined with a single diagnostic newline only when a MIME/body boundary proves their logical order.

### 4.2 Submission-safe canonicalization

The repaired EML shall be emitted as RFC 5322-compatible bytes with:

- CRLF line endings;
- RFC 2047 encoding for non-ASCII header values;
- explicit UTF-8 charset for recovered text;
- standards-compliant base64 or quoted-printable line wrapping;
- unique, syntactically valid multipart boundaries;
- correct `Content-Disposition`, filename, `Content-ID`, and media type for source-supported attachments; and
- no undecoded transport syntax in displayed body text.

Canonicalization changes transport representation only. The decoded logical body and attachment bytes must remain source-supported.

### 4.3 EML validation and ranking

An EML candidate is submission-eligible only if:

- strict reparse succeeds;
- every declared transfer encoding decodes;
- decoded text has no replacement characters, NULs, or residual encoded blocks;
- multipart boundaries close correctly;
- decoded text round-trips to the `.txt` artifact, allowing only newline normalization and explicitly recorded display wrappers; and
- attachment artifacts match decoded MIME payloads byte-for-byte.

Ranking prioritizes verified decoded character coverage, attachment payload coverage, display validity, and source preservation in that order.

## 5. PDF Text Design

### 5.1 Two text views

Every repaired PDF produces two logical text views:

- **full extraction**: all source-supported page text in reading order, retained in the audit;
- **submission text**: body-first content written to `recover/*.txt`.

The repaired PDF itself retains all recoverable page content.

### 5.2 Conservative page-furniture filtering

`SubmissionTextSelector` may exclude a span only when it has high-confidence evidence such as:

- the same normalized line repeats at the same top or bottom page position on multiple pages;
- a standalone page-number pattern occurs in a page-margin region;
- a fixed document identifier/date/issue block is spatially separated from body paragraphs; or
- a caption/asset filename is directly associated with an extracted image and is not part of a prose paragraph.

Single occurrences and ambiguous headings remain. Every exclusion records text, page, reason, and confidence in the audit so the operation is reversible.

### 5.3 Text metrics

When a reference is available for development, the gate reports both:

- `lcs_recall = LCS(reference, candidate) / len(reference)`; and
- `lcs_f1 = 2 * LCS / (len(reference) + len(candidate))`.

Candidate selection shall never trade a material loss in LCS recall for a cosmetic precision gain. Without a reference, ranking uses source coverage, reading-order confidence, encoding validity, and page-furniture confidence.

## 6. JPEG Classification Design

### 6.1 Evidence levels

Strong JPEG classification requires correlated evidence, not isolated byte matches. Examples include:

- a coherent SOI/APP/JFIF or Exif prefix;
- grammar-valid DQT, DHT, SOF, SOS, and EOI topology;
- a large entropy region with plausible `FF00` stuffing and no contradictory container structure;
- ICC segments coherent with the JPEG marker sequence; or
- a uniquely repaired deleted marker-length topology that becomes strictly parseable.

Embedded JPEG islands are emitted only as extracted artifacts when the host format is otherwise identified. They do not make the host a JPEG target.

### 6.2 Negative audit

The release gate runs all ninety files through the evidence profiler and requires:

- exactly twenty JPEG, twenty PDF, twenty EML, and thirty UNKNOWN results;
- `50_20` remains UNKNOWN;
- `62_12` remains JPEG; and
- all thirty UNKNOWN files fail the strong-JPEG threshold even under high-budget hard-recovery probing.

Synthetic headers and loadable tiny images cannot promote an UNKNOWN input.

## 7. Optimized Huffman Solver

### 7.1 Fixed structural assumptions

For the four confirmed samples, the initial solver profile uses only source-supported/common encoder evidence:

- baseline SOF0;
- three components;
- 4:2:0 sampling as the first profile, with alternative profiles retained only if source constraints do not reject them;
- surviving Q95 quantization tables;
- the surviving DC table;
- SOS selectors `Y=00`, `Cb=11`, `Cr=11`; and
- no restart interval unless a source marker proves one.

Assumptions are candidate parameters, not unconditional facts. A published candidate must independently pass full verification.

### 7.2 Joint MCU state

The solver state includes:

- physical and logical bit cursor;
- current MCU and block phase (`Y0`, `Y1`, `Y2`, `Y3`, `Cb`, `Cr`);
- DC predictors per component;
- AC zigzag position and EOB/run constraints;
- partial canonical trees for all missing tables;
- code-to-symbol assignments and 1-to-16-bit code lengths;
- symbol-frequency histograms;
- row/dimension hypotheses; and
- accumulated constraint and prior scores.

Each of the four Y blocks preserves its own legal end boundary before the solver enters Cb/Cr. A block cannot be accepted merely because the aggregate MCU happens to resynchronize.

### 7.3 Search schedule

Search expands through verified horizons of 1, 2, 4, 8, 32, 256, 4096 MCU and then the full stream. At each horizon it prunes states that violate:

- canonical prefix-tree legality;
- valid JPEG DC categories and AC run/size symbols;
- block coefficient bounds and mandatory EOB completion;
- byte stuffing and marker boundaries;
- surviving-table assignments;
- consistent DC predictor evolution; or
- established row/dimension constraints.

The offline prior pack supplies correlated table seeds and ranking features. It never supplies image coefficients or bypasses source validation.

### 7.4 Libjpeg optimal-table fixed point

For every full-stream survivor, the solver computes symbol frequencies for all four Huffman classes and regenerates optimal tables using an IJG-compatible `jpeg_gen_optimal_table` implementation. A candidate is preferred only when regenerated tables are identical to the candidate tables and the surviving source table.

This fixed point exploits the evidence that these files were encoded with optimized, content-dependent Huffman tables. It substantially narrows candidates but does not alone prove original pixels.

### 7.5 Publication proof

A full candidate may be published only if all of the following hold:

1. the complete entropy stream ends cleanly with legal all-one pad bits;
2. no MCU, block, coefficient, or entropy byte is synthesized or discarded;
3. the decoded coefficients re-encode byte-for-byte to the retained source entropy;
4. the generated DHTs satisfy canonical and fixed-point validation;
5. a standards decoder loads the RGB image without warnings; and
6. dimensions are consistent with MCU count, edge padding, and cross-row seam evidence.

If no full candidate passes, the tool may retain a partial artifact only when its source entropy coverage is explicitly reported. Such an artifact is not marked as full repair and cannot receive `content_yield=1.0`.

## 8. Candidate Scoring and Gate Corrections

JPEG candidate scoring uses:

- full source entropy coverage;
- decoded coefficient/MCU coverage;
- clean-end and byte-exact round-trip proof;
- standards-decoder loadability;
- absence of synthetic/discarded data;
- table fixed-point strength; and
- dimension confidence.

Loadability is a necessary but insufficient condition. `content_yield` must be derived from source entropy/coefficient coverage, not from the fraction of a deliberately shortened output that decodes.

EML and PDF ranking similarly uses source-supported payload coverage before cosmetic structural scores.

## 9. Testing Strategy

Implementation follows test-driven development.

### 9.1 Unit tests

- EML: broken base64/QP regions, multi-gap recovery, UTF-8 boundary trimming, RFC 2047 headers, CRLF, multipart closure, attachment round-trip.
- PDF: repeated-header filtering, page-number filtering, ambiguous-heading retention, reversible exclusion ledger, LCS recall/F1.
- JPEG detection: coherent topology versus random marker collisions, embedded thumbnail versus host classification, entropy-stuffing evidence.
- Huffman solver: four independent Y-block boundaries, 16-bit codes, canonical-tree pruning, optimal-table fixed point, clean-end padding, byte-exact re-encode.
- validation: tiny-prefix outputs report their actual source coverage rather than `1.0`.

### 9.2 Regression and integration tests

- Preserve existing successful training and preliminary repairs.
- Run targeted gates for `09`, `26`, `69`, and `70` after each solver milestone.
- Re-run all ninety preliminary inputs without a time budget.
- Assert 20/20/20/30 type counts and submission closure.
- Parse every EML, PDF, JPEG, TXT, audit JSON, and `results.xlsx` reference.
- Verify no submitted text contains replacement characters, NULs, undecoded transfer blocks, or unjustified empty output.
- Verify every selected JPEG reports honest entropy and coefficient coverage.

## 10. Release and Success Criteria

RecoverTool 6.0 is ready only when:

1. all existing relevant tests and new 6.0 tests pass;
2. the complete preliminary pipeline finishes and produces a closed submission package;
3. type classification remains exactly 20 PDF, 20 JPEG, 20 EML, and 30 UNKNOWN;
4. no previously recoverable EML/PDF/JPEG loses verified content;
5. EML display artifacts are standards-compliant and text-complete to the source-supported ceiling;
6. PDF submission text follows the conservative body-first policy;
7. the four hard JPEGs either improve in honest full-source coverage or are explicitly reported as unresolved rather than represented by misleading tiny outputs;
8. README documents commands, inputs, outputs, prior policy, audit metrics, and known theoretical limits; and
9. a versioned 6.0 local submission directory is generated without overwriting the current highest-score candidate until verification passes.

The score-improvement target is monotonic: no 6.0 candidate replaces a 5.x artifact unless it is strictly better under source coverage, display validity, and the relevant competition-aligned content metrics.
