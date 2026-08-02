# Task 9 Report: EML Byte Parser and Multi-Evidence Detector

## Files Changed

- `src/recover_tool/formats/eml/__init__.py`
- `src/recover_tool/formats/eml/model.py`
- `src/recover_tool/formats/eml/parse.py`
- `src/recover_tool/formats/eml/detect.py`
- `tests/builders/eml.py`
- `tests/formats/eml/__init__.py`
- `tests/formats/eml/test_parse_detect.py`

## Core Design Choices

- The parser scans source bytes directly and records offsets against the unmodified input. It does not use `email` or third-party parsing libraries.
- Header fields retain their original field and value spans, including folded-line terminators. Header names are limited to RFC field-name ASCII syntax.
- Multipart markers are recognized from complete delimiter lines, including undeclared repeated markers. Transfer validation checks Base64 alphabet, padding, and physical line lengths, plus quoted-printable escapes.
- Display decoding is diagnostic only: declared charset, UTF-8, then GB18030 are attempted without modifying source bytes. Complete failure is stored in the MIME part and emitted as an issue.
- Detection uses only byte-derived, additive EML evidence and specified conflict penalties; scores are clamped to `[0.0, 1.0]`.

## TDD Evidence and Tests

Red command:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests\formats\eml\test_parse_detect.py -v
```

Red output: collection failed with `ModuleNotFoundError: No module named 'recover_tool.formats.eml'`, confirming the new tests exercised the missing implementation.

Green focused command:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests\formats\eml\test_parse_detect.py -v --timeout=30
```

Green focused output: `5 passed in 0.74s`.

Full-suite command:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest -q
```

Full-suite output: `204 passed in 12.11s`.

## Commit

- `b1c70738403f78939874f4413d8e161d339f096b` - `feat: add resilient EML and MIME detection`

## Self-Review

- Confirmed source parsing and scoring do not import `recover_tool.evaluation`, stdlib `email`, or third-party parsing libraries.
- Confirmed no filename, path, or dataset-derived detector features are used.
- Confirmed arbitrary byte inputs up to 4096 bytes terminate and preserve the exact source on the returned structure.
- Confirmed the test package marker prevents duplicate `test_parse_detect` collection with existing JPEG tests.

## Unresolved Concerns

- Nested multipart child sections are represented as direct child parts; this task does not recursively construct a full arbitrary-depth MIME tree. Boundary evidence and malformed-boundary diagnostics remain conservative.

## Review Fix Round 1

### Files Changed

- `src/recover_tool/formats/eml/parse.py`
- `src/recover_tool/formats/eml/detect.py`
- `tests/formats/eml/test_parse_detect.py`

Implementation commit: `c31dd83e006007fe0b5e9b3fe16025410f3f10d8` - `fix: harden EML MIME evidence parsing`.

### Changes

- Multiple-part evidence now requires at least two child parts with headers and MIME-specific structure; empty delimiter sections do not earn the `0.10` weight.
- Invalid header-name accounting is restricted to the top-level header block, so MIME body lines are not compared with root headers. Isolated `From:` literals with no separator receive the specified `-0.25` conflict.
- MIME construction now recursively materializes declared and complete undeclared boundary sets, bounded at depth 32. Close-before-open and open-after-close marker sequences emit `eml.impossible_boundary_nesting` and the detector conflict.
- Base64 validation preserves all non-line-ending bytes, rejecting spaces. Declared charset failures are retained as `eml.display_decode` diagnostics even when UTF-8 or GB18030 fallback succeeds.

### TDD and Verification

Regression test command before fixes:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests\formats\eml\test_parse_detect.py -v --timeout=30
```

Red output: `5 failed, 6 passed`. The failures covered coherent-part scoring, body/header false conflict, isolated `From:`, nested MIME children, and charset fallback diagnostics. A subsequent undeclared-boundary child-materialization assertion failed with `1 failed, 10 passed` before its parser fix.

Focused green command:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests\formats\eml\test_parse_detect.py -v --timeout=30
```

Focused output: `11 passed in 0.79s`.

Full suite command:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest -q
```

Full suite output: `210 passed in 12.13s`.

### Self-Review

- Recursive parsing remains byte-only and bounded, preserving source offsets.
- Boundary recovery requires both an open and close delimiter before constructing an undeclared MIME hierarchy.
- No unrelated modules, datasets, filename/path features, `recover_tool.evaluation`, stdlib `email`, or third-party parser/detector were introduced.

### Remaining Concern

- Boundary token syntax ending in `--` is necessarily ambiguous with a close delimiter and is treated conservatively as a close delimiter.
