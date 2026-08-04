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

## Residual Important Review Addendum

### Root causes and fixes

1. `PdfObject.dictionary` records the first parsed dictionary anywhere in an object body, so it cannot identify the top-level body type. An array body such as `[6 0 R << /K 7 0 R >>]` was therefore mistaken for a dictionary and dependency closure omitted reference `6 0 R`. `PdfObject.body_kind` now records the first non-comment top-level parser token for normal, resynchronized, and object-stream members. Closure traverses parsed dictionary values only for a genuine top-level `DICT_START`, retains stream `/Length` exclusion there, and otherwise traverses every lexical `PdfObject.reference`. Canonical serialization uses the same parser-derived distinction and preserves non-dictionary body bytes from the source instead of promoting a nested dictionary.
2. Form warning traversal checked stream boundaries and filter names but did not require supported filters to decode or the decoded Form content to tokenize. It consequently recursed through corrupt Forms and could publish a nested JPEG. Supported but undecodable Forms now emit `undecodable_form_stream`; invalid decoded Form content emits `invalid_form_stream`. Both warnings are recorded deterministically before recursion stops, and only image references reached through verified Form streams remain artifact candidates.

### TDD evidence

- Focused RED: `3 failed` for the nested array/dictionary dependency, corrupt supported-Flate Form, and invalid decoded Form. The Form failures demonstrated nested JPEG promotion as well as missing warnings.
- Focused GREEN: `3 passed in 0.62s`.
- Full PDF regression suite: `140 passed in 28.49s`.
- P1/P0 integration gate (`tests/formats/pdf`, core model, runtime isolation, and pipeline CLI): `196 passed in 112.48s`.

### Bounds and isolation

- Existing limits remain unchanged: 16 MiB resynchronization scan, 512 resync candidates, 256 accepted orphans, 1 MiB per resynchronized object, 4096 dependency objects, and 4096 warning-traversal XObjects.
- Top-level body classification is produced by the bounded tokenizer/parser state already used to construct each object. Form decisions use only supplied source bytes and parser-derived decoded stream state.
- No filename, hash, fixture, training-data, reference-data, network, or external PDF-library input was added. Artifact bytes still originate only from verified source stream ranges.

## Final Residual Review Addendum

### Root causes and fixes

1. Bounded Flate decoding checked expansion size and zlib errors but not `decompressobj.eof` or `unused_data`. A payload truncated only in its checksum could therefore yield the complete decoded Form prefix, and bytes after a complete zlib member were silently ignored. Flate decoding now requires one complete zlib member that consumes the entire parser-confirmed stream range. Incomplete streams and streams with trailing or concatenated encoded data remain undecodable; a rejected Form emits `undecodable_form_stream` and its nested resources are not traversed.
2. `_tokenize_content()` emitted array delimiters without validating their structure. It now tracks array depth, rejects unmatched closers, unclosed arrays, and nesting beyond the existing 64-level content bound. Other paired content delimiters retain their existing strict handling: literal strings are scanned to a balanced close, hex strings require `>`, dictionaries are not accepted in content streams, and stray `)`, `>`, `{`, or `}` are rejected. A rejected decoded Form emits `invalid_form_stream` and cannot promote nested images.

### TDD evidence

- Focused RED: `3 failed, 15 passed` because a checksum-truncated Flate Form, a Flate Form with trailing encoded data, and a decoded Form containing only `[` all promoted their nested JPEGs.
- Focused GREEN: `18 passed in 0.66s` for `tests/formats/pdf/test_extract.py`.
- Full PDF regression suite: `143 passed in 28.08s`.

### Bounds and isolation

- The 16 MiB decoded-output limit and 64-level content nesting limit remain unchanged.
- Decoding and delimiter validation use only the exact source stream bytes and parser-derived stream bounds. No repair output, external parser, filename, hash, fixture, reference data, or network input participates in the decision.
- Strict stream semantics are explicit: a declared Flate stream range must contain exactly one complete zlib member. Extra encoded bytes are not reinterpreted as another source or as recoverable Form content.
