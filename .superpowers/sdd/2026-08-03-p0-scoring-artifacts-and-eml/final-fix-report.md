# P0 Final Review Fix Report

## Scope

Implemented all five Important findings from the final review without runtime
reference/evaluation imports or filename/sample-specific recovery rules.

1. Selected repair artifacts are extracted after candidate selection, merged
   with source artifacts, and mapped back to original source ranges. This
   publishes text unlocked by EML repair and the valid repaired JPEG itself
   while retaining source provenance.
2. Standalone JPEG official image/composite content rates use recovered
   container pixel matching. The container pixel rate remains separately
   reported as a diagnostic.
3. MIME transfer decoding rejects unknown encodings and explicitly accepts
   `7bit`, `8bit`, and `binary` as identity encodings.
4. Multipart rewrap excludes the following MIME header run from text payloads
   and requires the reconstructed transfer-leaf tuple to match the expected
   source-decoded tuple exactly. No unexpected decoded transfer leaf is
   accepted.
5. Parent timeout/crash finalization clears artifact audit records after
   deleting worker staging, preventing references to files that no longer
   exist.

## Root Causes

- Artifact staging happened only from the damaged source, before selected
  candidate content became available.
- JPEG gate code calculated a container pixel rate but passed only artifact
  image paths into official scoring.
- Strict transfer helpers treated every non-Base64/non-QP encoding as raw.
- Rewrap cursors ended at payload bytes and therefore included the next MIME
  header block in a generated text leaf; payload verification used subsequence
  containment, permitting extra transfer leaves.
- Parent failure audit generation reused the last progress manifest after
  recursive staging cleanup.

## TDD Evidence

The focused regressions first failed for each current behavior: unknown CTE
text was exposed, MIME headers appeared in text leaves, unexpected transfer
leaves were accepted, selected repaired EML/JPEG artifacts were absent,
standalone JPEG official image rate was zero despite a perfect container
diagnostic, and parent failure audits retained deleted staged records.

After implementation, the complete relevant suite was run with the installed
Python 3.11 interpreter:

```powershell
$env:PYTHONPATH='src;.'
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/core tests/formats/eml tests/evaluation/test_corpus_mutations_metrics.py tests/evaluation/test_runtime_isolation.py tests/integration/test_pipeline_cli.py tests/integration/test_training_dataset.py -q
```

Result: `175 passed in 120.06s`.

The selective commit index was also exported with `git checkout-index` and
tested independently from unrelated shared-worktree changes. The EML suite
passed `54` tests, and the five selected-artifact, stale-audit, and JPEG-gate
integration cases passed separately.

`git diff --check` also completed successfully. The runtime isolation suite
remained green, so recovery code does not import development-only evaluation
modules or read reference materials.

## Final Re-review: Text Union

A final re-review found that selected text replaced the complete source text
artifact. `RecoveredText` now binds each decoded chunk to its original source
ranges. Selected chunks are remapped independently, identical overlapping
chunks are deduplicated, differing overlapping chunks prefer the validated
selected decoding, and disjoint source/selected chunks are concatenated in
deterministic original-source order. The published text artifact retains the
union of those source ranges in its audit record.

The new regression covers distinct source and repair-unlocked selected text,
overlapping duplicate suppression, deterministic ordering, and staged audit
provenance. The complete relevant suite was rerun after the change:

```text
176 passed in 112.31s
```

## Final Re-review: Text Union Byte Bound

The chunk union could exceed the publisher's 4 MiB UTF-8 limit, causing the
publisher to omit the entire text artifact. The union now applies the byte
budget after deterministic range ordering: complete earlier chunks remain
unchanged, only the final retained chunk is shortened at a valid UTF-8
boundary, and later chunks are omitted. Retained chunk source ranges remain in
the artifact audit, and `text_union_truncated` is recorded both on the shortened
chunk and in artifact warnings.

The boundary regression combines a source chunk two bytes below the limit with
a distinct selected chunk beginning with a two-byte character. It verifies a
published artifact of exactly 4 MiB, valid terminal UTF-8, both retained source
ranges, and the explicit warning. Focused artifact/model/extractor verification
completed with `36 passed in 3.00s`.
