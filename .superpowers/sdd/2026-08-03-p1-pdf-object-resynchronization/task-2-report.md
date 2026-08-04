# Task 2 Report: Bounded PDF Object Resynchronization

## TDD and debugging evidence

- Added `test_window_tokenizer_rebases_offsets_without_scanning_outside_window` before production code.
- The prescribed command could not import the src-layout package in this shell. With `PYTHONPATH=src`, collection failed for the expected reason: `_tokenize_pdf_window` did not exist.
- On the damaged `/Length 999` fixture, the first-pass stream payload starts at byte 113. Candidate `4 0 obj` is observed at byte 126 and independently parses as a closed, valid stream object ending at byte 205.
- The first-pass lexical exclusion set is empty after checking the contradictory direct length. The combined exclusion set nevertheless contains normal-object range `(80, 205)`, because the first pass constructs object 2 using object 4's `endstream/endobj`. Candidate 4 is therefore skipped solely as overlapping that purported normal object.
- In both legacy opaque-stream fixtures, resync starts at byte 30, there are no confirmed lexical ranges, and candidate `99 0 obj` at byte 60 independently validates. The normal tokenizer classifies byte 30 through the tail as one opaque `STREAM_DATA` token because its fallback candidate-count or scan-range bound is exhausted. That payload is opaque but not a confirmed valid stream because it has no accepted `endstream` token.

## Root-cause hypothesis 1

Normal physical-object exclusion is too broad: an object whose direct stream length contradicts its observed stream payload is damaged, not a confirmed normal physical object. Excluding only independently confirmed normal physical ranges should allow candidate 4 without weakening anchor/value/stream/endobj validation.

Confirmed by the focused regression: the intended orphan recovery test passed after this single change.

## Root-cause hypothesis 2

The remaining `99 0 obj` anchors are lexically closed but contextually ambiguous: each occurs immediately after a line containing the top-level `xref` control keyword. An indirect object cannot begin in that xref-section position. Rejecting only anchors immediately preceded by that control line preserves the tokenizer's opaque-payload safety tests without excluding ordinary damaged-tail anchors.

Confirmed by the focused regressions: all three original stream/resync cases passed.

## Full-suite false-positive evidence

- A negative direct-length fallback fixture exposes `9 0 obj\nendstream\nendobj` inside stream data. Candidate 9 was accepted with body `endstream`; the closed-value validator treated every structural keyword as a legal scalar. Hypothesis: permitting only PDF scalar keywords `true`, `false`, and `null` rejects this false object at the value-grammar boundary.
- A comment-separated indirect `/Length 9 0 R` fixture produces a valid fallback stream covering candidate 99. The confirmation helper retained comments while parsing the dictionary, reduced `/Length` to direct integer 9, and incorrectly classified the actual 52-byte stream as damaged. Hypothesis: parsing the confirmation dictionary from non-comment tokens retains the indirect reference and keeps the confirmed stream opaque.

Both hypotheses were confirmed individually by their focused regressions, followed by a green full parser suite.

## Implementation

- Added `_tokenize_pdf_window()` in `tokenize.py`; it slices before tokenization and rebases every returned token to source offsets.
- Added the exact fixed caps: 16 MiB scan, 512 candidate anchors, 256 accepted orphan objects, and 1 MiB per candidate object.
- Derive the earliest damaged tail from an unconfirmed stream payload, otherwise from an impossible-object or token-bound issue.
- Discover anchors only in gaps between merged confirmed string, hex string, valid stream, and confirmed normal-object ranges. Anchor numbers, generations, delimiters, and control-line context are checked before candidate admission.
- Independently require a closed PDF value/dictionary, a lexical `endobj`, and, for streams, either an exact direct `/Length` boundary or exactly one bounded `endstream` immediately paired with `endobj`.
- Reject known object keys and physical range overlap; accepted objects carry `orphan=True` and bounded source-offset diagnostics.
- Merge orphan objects after object-stream expansion and before the existing xref/reference/dangling/duplicate/stream bookkeeping pass. No dependency closure, serialization, repair planning, or extraction was added.
- Runtime implementation uses only supplied bytes and parser-derived values. It does not import evaluation code or use references, filenames, hashes, network access, or external state.

## Verification

- RED: with `PYTHONPATH=src`, parser test collection failed because `_tokenize_pdf_window` was absent. The prescribed command without `PYTHONPATH` could not import the repository's src-layout package in this shell.
- Focused recovery/opaque-stream regressions: `3 passed, 44 deselected`.
- Parser suite: `47 passed`.
- PDF format plus model compatibility: `110 passed`.
- `python -m compileall -q src/recover_tool/formats/pdf`: exit 0.
- Scoped `git diff --check`: exit 0 (only Git's configured LF-to-CRLF warnings).

## Fresh review and fix round

The independent review found three Important trigger/exclusion gaps and no Critical issues:

1. An interrupted object could consume a later object's first `endobj`, enter the normal ledger, and hide the later object. A new RED regression reproduced the loss. The normal pass now diagnoses a nested `N G obj` anchor before assigning `endobj`, excludes the interrupted declaration, and lets bounded resync recover the later object.
2. A malformed `stream` without a legal EOL creates no `STREAM_DATA` token. A new RED regression showed that the unmatched-stream issue alone did not trigger recovery. Damage derivation now includes a `stream` marker with no following `STREAM_DATA`, with the unmatched issue as a fallback.
3. Unterminated/capped strings and malformed hex tokens were treated as confirmed opaque ranges. RED literal and invalid-hex regressions reproduced hidden candidate 4. Literal strings now require lexical closure below the scan cap; hex strings require closure and only hex/whitespace content. A declaration containing an unconfirmed lexical token is diagnosed and kept out of the confirmed physical ledger.

Fix-round evidence:

- New focused regressions: `4 passed, 47 deselected`.
- Updated parser suite: `51 passed`.
- Updated PDF format plus model compatibility: `114 passed`.

The follow-up review found three adjacent Important edge cases:

1. A later stream trigger suppressed an earlier impossible-object offset. A composed RED regression confirmed candidate 4 was skipped. Damage offsets now always combine parser issues and stream-derived positions before selecting the minimum. Anchors already diagnosed as the impossible declaration itself are rejected rather than reclassified as orphans.
2. `_closed_value_end()` accepted malformed `<nothex>` as an orphan scalar. A RED regression now guards this; orphan value parsing uses the same confirmed literal/hex validators as opaque-range classification.
3. A valid literal closing exactly on byte 1,048,576 was indistinguishable from scan exhaustion under a strict length comparison. The RED cap-edge regression is now green because literal confirmation walks escapes and nesting and requires the depth-zero close to be the token's final byte.

Second fix-round evidence:

- New focused regressions: `3 passed, 51 deselected`.
- Updated parser suite: `54 passed`.
- Updated PDF format plus model compatibility: `117 passed`.

The final review pass found one remaining cap-distance issue: the generic `unmatched_stream` diagnostic still started at byte 0 and overrode a precise marker near the tail. A 17 MiB-prefix RED regression exhausted the 16 MiB budget before candidate 4. The diagnostic now uses the first structurally unmatched stream marker offset; the regression is green.

Final pre-approval evidence:

- Tail-marker cap regression: `1 passed`.
- Updated parser suite: `55 passed`.
- Updated PDF format plus model compatibility: `118 passed`.

Independent final review: approved with no Critical or Important findings.

## Candidate-budget fix round 1

Review found that eager discovery charged raw anchors inside a newly accepted orphan stream against the 512-candidate cap before the stream range could become opaque. A RED regression used a directly length-bounded orphan stream containing 512 `99 0 obj` payload patterns, invalid continuation that kept the tail opaque to normal parsing, and a later valid orphan object. The old flow recovered the stream, emitted a false `orphan_candidate_bound`, and missed the later orphan.

Discovery now returns a bounded batch plus the first overflow offset. Resynchronization processes each batch before continuing discovery, adds accepted object ranges to the next source-gap exclusion set, and charges only anchors outside those dynamic ranges to one global 512-candidate budget. A provisional raw overflow inside an accepted stream resumes at that offset with the stream excluded, so the next scan jumps to the stream end. True candidate and 256-object limit diagnostics remain bounded; objects beyond the acceptance cap are not parsed.

Fix evidence:

- Payload-anchor regression: `1 passed`.
- Candidate-limit and arbitrary-byte property selection: `4 passed`.
- Updated parser suite: `56 passed`.
- Updated PDF format plus model compatibility: `119 passed`.

Follow-up review found that discovery continued after the 256-object acceptance cap and could add a later candidate-limit issue. The candidate-bound regression now uses 513 lexically valid but unparsable anchors, isolating that budget. A new RED regression with 513 valid objects requires exactly 256 accepted orphans, `orphan_object_bound`, and no `orphan_candidate_bound`. Resynchronization now stops both the candidate loop and outer discovery loop at the first object beyond the acceptance cap.

Limit-precedence focused evidence: `3 passed, 54 deselected`.

Final fix-round verification: parser `57 passed`; PDF format plus model compatibility `120 passed`; compileall and scoped diff checks exited 0. Independent re-review approved with no Critical or Important findings.
