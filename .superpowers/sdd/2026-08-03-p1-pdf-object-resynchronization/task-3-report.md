# Task 3 Report: Verified Orphan Page Closure and Canonical Serialization

## TDD evidence

- Added real damaged-PDF fixtures whose Catalog, Pages root, and Page survive before an invalid stream while Contents, an indirect Resources dictionary, Font, Form XObject, and the Form's transitive Font survive as Task 2 orphan objects.
- The prescribed RED run completed with `4 failed, 56 passed`.
- Expected failures proved that the previous implementation:
  - omitted the final nonblank/provenance metrics;
  - collapsed all generations of an object number too early and hid a required orphan generation;
  - silently sliced negative and past-source stream ranges.
- The orphan dependency ambiguity test already passed against the prior implementation and remains as a characterization of the required conservative rejection behavior.
- After implementation, the focused orphan/range tests passed (`6 passed`) and the explicit matching-xref/duplicate-generation policy tests passed (`2 passed`).

## Implementation

- `_physical_objects()` now applies one policy per `(number, generation)`:
  - admit only classic-xref-compatible, standalone, source-bounded, serializable objects;
  - prefer the occurrence matched by an in-use xref entry;
  - otherwise choose the latest source offset.
- Page dependency closure now rejects missing, duplicate-generation, non-standalone, invalid-stream, out-of-source, and same-number/different-generation dependencies.
- Final page selection collapses only objects actually required by candidate pages. A matching in-use xref generation wins; otherwise the highest generation and latest source offset win. Pages requiring a conflicting generation are discarded.
- Canonical serialization retains one generation per object number, preserves selected stream payload bytes verbatim, recomputes exact `/Length`, emits exact xref offsets and `/Root`, and rejects invalid source ranges before slicing.
- Canonical Catalog provenance records carry selected orphan-object and affected-page counts. `validate_pdf()` exposes them as `orphan_object_count` and `resynchronized_page_count`, and also exposes `rendered_nonblank_pages` without changing any pikepdf, pypdf, PDFium, nonblank, or dangling-reference acceptance gate.
- Canonical plans that select orphan objects include the required independently-verified-boundaries assumption.

## Verification

- Prescribed repair suite before implementation: `4 failed, 56 passed` (expected RED).
- Focused Task 3 cases: `6 passed`.
- Matching-xref and duplicate-generation policies: `2 passed`.
- Fresh prescribed repair suite: `62 passed in 14.52s`.
- All PDF format tests: `119 passed in 26.41s`.
- Runtime isolation tests: `6 passed in 0.84s`.
- `python -m compileall -q src/recover_tool/formats/pdf`: exit 0.
- Scoped `git diff --check`: exit 0; only the repository's configured LF-to-CRLF warnings were emitted.

## Scope and runtime constraints

- No extraction or pipeline integration was added.
- Runtime decisions use only supplied bytes, parser-derived `PdfGraph` values, and local validator results.
- The changed runtime modules do not import evaluation code or access references, filenames, hashes, the network, or external reconstruction state.
- Pre-existing unrelated workspace changes were left untouched.

## Fix round 1: Catalog/Pages generation collision

Review found that a Catalog and Pages root could share an object number with different generations. Their references retained both generations, but the final canonical map was keyed only by object number; emitting the Catalog last overwrote the Pages root and left `/Pages` dangling.

- Added a RED public regression with Catalog `1 0`, Pages `1 1`, a renderable page, and surviving content. The old planner emitted a candidate rejected by pikepdf, pypdf, and PDFium.
- Because both root bodies and all inbound references are synthesized, the planner now safely assigns the Pages root the next fresh generation-0 object number when the selected roots share a number. If that next number exceeds the bounded classic-xref range, reconstruction is declined.
- The regression verifies a loadable output, zero dangling references, one generation per serialized object number, a non-self-referential Catalog `/Pages`, and an existing Pages target.
- Focused regression: `1 passed`.
- Updated repair suite: `63 passed in 15.95s`.
- Updated full PDF suite: `120 passed in 29.10s`.
