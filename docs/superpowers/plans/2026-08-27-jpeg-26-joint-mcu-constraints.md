# JPEG 26 Joint MCU Constraints Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Advance only source-proven 4:2:0 MCU states for headerless JPEG 26 without allowing unbounded chroma inference.

**Architecture:** Extend the existing chroma boundary inference API with an optional source-proven initial state and a required end bit. A joint search caller can then enumerate bounded candidate Y starts, verify Cb/Cr exactly to each one, and only retain a state when the next four Y blocks preserve the same AC0 mapping.

**Tech Stack:** Python 3.11, pytest, existing JPEG entropy parser.

## Global Constraints

- All entropy bytes must come from the damaged source.
- No comparison image, reference payload, synthetic MCU, or guessed pixels.
- Reuse existing canonical DHT validation and bounded state selection.

---

### Task 1: Bound seeded chroma inference

**Files:**
- Modify: `src/recover_tool/formats/jpeg/huffman_inference.py`
- Test: `tests/formats/jpeg/test_huffman_inference.py`

- [ ] **Step 1: Write the failing test**

```python
def test_chroma_boundary_inference_accepts_a_source_proven_seed_and_exact_end() -> None:
    seed = ChromaBoundaryPrefix(0, (("0", 0),), (("1", frozenset((0x00,))),), 2)
    candidates = infer_chroma_boundary_prefixes(
        bytes((0b01010000,)), start_bit=0, block_count=2,
        expected_end=4, initial_states=(seed,), max_states=16,
    )
    assert any(candidate.next_bit == 4 for candidate in candidates)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_huffman_inference.py -k seeded -q`

- [ ] **Step 3: Implement the minimal API extension**

Add `initial_states: tuple[ChromaBoundaryPrefix, ...] | None = None` to `infer_chroma_boundary_prefixes`; validate its cursor equals `start_bit`; initialize its state frontier from the seed rather than an empty mapping.

- [ ] **Step 4: Run tests to verify it passes**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_huffman_inference.py -q`

### Task 2: Verify candidate 53/56 across a second chroma interval

**Files:**
- Create: `.artifacts/jpeg-long-search/26/joint_mcu_screen.py`

- [ ] **Step 1: Run bounded source sweep**

For each Y start in the source interval `[202, 454]`, parse Cb/Cr from bit 198 to that exact end using each seed; then parse four Y blocks from that same end using the fixed candidate AC0 mapping. Emit only jointly proven states to JSONL.

- [ ] **Step 2: Inspect results**

Run the script with a finite per-candidate state cap and record all survivors, including bit cursors and mappings.

### Task 3: Publish only an actual improvement

**Files:**
- Modify: `src/recover_tool/formats/jpeg/long_search.py` only if the joint search establishes reusable behavior.

- [ ] **Step 1: Generate a candidate only after multiple proven MCUs**

Require strict parser validation and source coverage higher than the submitted `26.jpg` before copying any candidate.

- [ ] **Step 2: Run focused tests**

Run: `py -3.11 -m pytest tests/formats/jpeg/test_huffman_inference.py tests/formats/jpeg/test_long_search.py -q`
