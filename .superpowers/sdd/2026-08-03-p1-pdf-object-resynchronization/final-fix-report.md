# P1 Final Cross-Task Fix Report

## Scope

Addressed the four Important findings from the final P1 review without changing P0 artifact publication, validator gates, or runtime inputs.

## Root causes and fixes

1. Fallback stream trust conflated lexical opacity with structural confirmation. A fallback-selected `endstream` was treated as confirmed whenever `/Length` was absent or indirect, so a damaged stream could consume a later valid stream object's delimiters and suppress resynchronization. Structural confirmation now requires an exact nonnegative direct `/Length`; fallback stream bytes remain lexically opaque. A bounded tail-candidate path admits only an independently parsed object whose `endobj` exactly matches the delimiter consumed by the fallback stream.
2. Resync gaps did not exclude confirmed `COMMENT` tokens, and `/` was accepted as a generic left anchor delimiter. Confirmed comment ranges now join the opaque exclusion ledger, and name-prefixed numeric anchors are rejected in both ordinary and fallback-tail discovery.
3. Dependency closure traversed only parsed dictionary values. Non-dictionary scalar and array bodies now traverse `PdfObject.references`; stream dictionary `/Length` references remain excluded by the existing policy.
4. Nested Form warning traversal silently stopped on invalid, ambiguous, or unsupported-filter Form streams. Form keys are now indexed deterministically; ambiguous/invalid Forms emit `ambiguous_form_stream`, unsupported filters emit `unsupported_form_filter`, and recursion stops only after the warning is recorded.

## TDD evidence

The focused regressions were added before production changes and failed for the intended behavior gaps:

- Parser: 4 failures for missing/unresolved indirect `/Length`, confirmed-comment anchors, and `/`-prefixed anchors.
- Repair: 1 failure because object 6, referenced only from non-dictionary object 5, was omitted from canonical output.
- Extraction: 2 failures because invalid and unsupported-filter Forms returned no warnings.

After the minimal fixes:

- Parser plus adjacent opaque-stream regressions: `9 passed`.
- Non-dictionary dependency closure regression: `1 passed`.
- Form warning plus nested-image regressions: `4 passed`.

## Bounds and isolation

- Resync still scans at most 16 MiB, considers at most 512 candidate headers, accepts at most 256 orphan objects, and parses at most 1 MiB per candidate.
- Fallback-tail discovery is restricted to already bounded stream/source ranges and the final candidate-sized window whose object could end at the consumed `endobj`.
- Confirmed stream payloads, strings, hex strings, and comments remain opaque to ordinary anchor discovery.
- Runtime code continues to use only supplied bytes and parser-derived graph state. It adds no pypdf dependency, reference-data access, filename/hash rule, or network access.
- P0 artifact result shapes and publication paths are unchanged.

## Verification

- `conda run -n py310 python -m pytest tests/formats/pdf -q --timeout=60`: `138 passed in 35.21s`.
- P1/P0 integration gate covering PDF parser, repair, extraction, core model, runtime isolation, and pipeline CLI: `194 passed in 137.28s`.
- `conda run -n py310 python -m compileall -q src/recover_tool/formats/pdf`: exit 0.
- Scoped `git diff --check`: exit 0; only the repository's configured LF-to-CRLF notices were printed.
