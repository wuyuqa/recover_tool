# Task 3 Implementation Report

## Scope

Added an evaluation-only corpus loader, deterministic corruption mutation helper, and official-like text/image metrics. The runtime package does not import the evaluation package; an AST-based regression test enforces that boundary.

## Design Decisions

- `CorpusPair` uses the existing `FileType` enum while remaining confined to `recover_tool.evaluation`.
- Corpus IDs and difficulties come only from `damaged/NN_score`. A main reference is one immediate file in `reference/NN` with an exact `.jpg`, `.pdf`, or `.eml` suffix. Nested directories such as `materials/` are intentionally ignored so attachments do not appear as duplicate references.
- Mutation ranges use original source coordinates. Every deletion, replacement, and zero range is bounds-checked, sorted within its own operation kind, and checked for overlap across all kinds before bytes are changed. Replacements preserve span length and use a local seeded PRNG; zero ranges preserve span length with zero bytes.
- `normalized_lcs` keeps only two dynamic-programming rows sized to the shorter input plus one, and normalizes by the reference length.
- `pixel_match` converts both images to RGB, returns zero for size mismatches, and compares raw RGB channel bytes without resizing.

## Tests and Commands

Red phase:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/evaluation -v
```

Result: expected collection failure, `ModuleNotFoundError: No module named 'recover_tool.evaluation'`.

Focused verification:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/evaluation -v
```

Result: `11 passed in 0.63s`.

Full verification after removing a Pillow deprecation warning:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest -v
git diff --check
```

Result: `22 passed in 0.68s`; `git diff --check` produced no output.

## Concerns

None. The corpus parser intentionally rejects malformed damaged names, missing reference directories, duplicate immediate main files, and unexpected immediate reference extensions.

## Fix Round 1

### Coverage Added

- Mutation ranges with non-integer members, boolean members, malformed tuple shapes, and non-tuple ranges now deliberately raise `ValueError` before mutation begins.
- A combined deletion, replacement, and zero-range test verifies that all operations use original source coordinates.
- The AST isolation guard is covered for direct absolute imports, `from recover_tool import evaluation`, top-level relative imports, and parent-relative imports from a runtime subpackage.

### Commands and Outputs

Red phase:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/evaluation -v
```

Result: `10 failed, 10 passed`; failures demonstrated malformed ranges leaking `TypeError`/unpacking errors, bool acceptance, missing combined-coordinate coverage, and missed import routes.

Focused verification:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest tests/evaluation -v
```

Result: `20 passed in 0.75s`.

Full verification:

```powershell
& 'C:\Users\86159\AppData\Local\Programs\Python\Python311\python.exe' -m pytest -v
git diff --check
```

Result: `31 passed in 0.82s`; `git diff --check` produced no output.
