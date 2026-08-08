from recover_tool.formats.jpeg.coefficients import build_huffman_table, parse_huffman_tables
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.huffman_inference import (
    DcAnchoredPrefix,
    can_extend_to_canonical_dc_table,
    infer_canonical_dc_tables,
    infer_dc_anchored_prefixes,
    select_dc_prefix_beam,
)
from recover_tool.formats.jpeg.repair import (
    _headerless_block_canvas,
    _headerless_partial_grayscale_plans,
    _headerless_state_indices,
    diagnose_jpeg,
)
from tests.builders.jpeg import baseline_jpeg


def test_dc_anchored_inference_recovers_a_reused_prefix_code_from_known_ac_eobs() -> None:
    """Known AC boundaries constrain the unknown DC prefix table across blocks."""
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")
    # Block 1: DC category 1 (code 01), amplitude 1, AC EOB (0).
    # Block 2: DC category 0 (code 00), AC EOB (0), then JPEG fill bits.
    entropy = bytes((0b01100001,))

    candidates = infer_dc_anchored_prefixes(entropy, ac_eob, block_count=2, max_states=64)

    assert any(
        candidate.completed_blocks == 2
        and candidate.next_bit == 7
        and dict(candidate.code_to_category) == {"00": 0, "01": 1}
        for candidate in candidates
    )


def test_dc_anchored_inference_never_accepts_a_full_huffman_code_tree() -> None:
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")

    candidates = infer_dc_anchored_prefixes(bytes((0x02,)), ac_eob, block_count=2, max_states=64)

    assert all(sum(1 << (16 - len(code)) for code, _ in candidate.code_to_category) < 1 << 16 for candidate in candidates)


def test_canonical_dc_constraint_rejects_a_prefix_free_but_noncanonical_code_set() -> None:
    assert can_extend_to_canonical_dc_table((("011", 3), ("110", 7)))
    assert not can_extend_to_canonical_dc_table((("00", 0), ("11", 1)))


def test_canonical_dc_constraint_can_require_a_specific_symbol_count() -> None:
    observed = (("011", 3), ("110", 7))

    assert can_extend_to_canonical_dc_table(observed, symbol_count=10)
    assert not can_extend_to_canonical_dc_table(observed, symbol_count=2)


def test_dc_anchored_inference_accepts_an_optional_table_symbol_count() -> None:
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")

    candidates = infer_dc_anchored_prefixes(
        bytes((0b01100001,)),
        ac_eob,
        block_count=2,
        max_states=64,
        dc_symbol_count=2,
    )

    assert candidates
    assert all(can_extend_to_canonical_dc_table(item.code_to_category, symbol_count=2) for item in candidates)


def test_canonical_dc_table_completion_preserves_observed_code_symbols() -> None:
    observed = (("01", 1),)

    tables = infer_canonical_dc_tables(observed, symbol_count=2, max_tables=4)

    assert tables
    assert any(
        table.counts[:2] == (0, 2)
        and table.symbols == (0, 1)
        for table in tables
    )


def test_canonical_dc_table_completion_assigns_unseen_categories_once() -> None:
    tables = infer_canonical_dc_tables((("01", 3),), symbol_count=3, max_tables=8)

    assert any(table.symbols == (0, 3, 1) for table in tables)


def test_headerless_partial_grayscale_plan_is_loadable() -> None:
    clean = baseline_jpeg(size=(16, 16))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    ac_table = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if table.table_class == 1 and table.table_id == 0
    )
    payload = bytes((0x10,)) + bytes(ac_table.counts) + bytes(ac_table.symbols)
    dht = b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload
    frame_offset = structure.frames[0].offset
    damaged = clean[:frame_offset] + dht + clean[scan.entropy_start : scan.entropy_end] + b"\xff\xd9"

    plans = _headerless_partial_grayscale_plans(damaged, parse_jpeg(damaged), limit=1)

    assert plans


def test_headerless_publication_uses_leading_ranked_beam_states() -> None:
    states = tuple(object() for _ in range(5))

    assert _headerless_state_indices(states, 3) == (0, 1, 2)
    assert _headerless_state_indices(states, 0) == ()


def test_headerless_block_canvas_prefers_a_compact_complete_grid() -> None:
    assert _headerless_block_canvas(16) == (4, 4)
    assert _headerless_block_canvas(20) == (5, 4)


def test_headerless_entropy_is_diagnosed_as_missing_topology() -> None:
    clean = baseline_jpeg(size=(16, 16))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    ac_table = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if table.table_class == 1 and table.table_id == 0
    )
    payload = bytes((0x10,)) + bytes(ac_table.counts) + bytes(ac_table.symbols)
    dht = b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload
    damaged = clean[: structure.frames[0].offset] + dht + clean[scan.entropy_start : scan.entropy_end] + b"\xff\xd9"

    issues = diagnose_jpeg(damaged, parse_jpeg(damaged))

    issue = next(item for item in issues if item.category == "jpeg.headerless_missing_topology")
    assert issue.precision.value == "bounded"
    assert "SOF0" in issue.evidence[0].detail


def test_dc_anchored_inference_records_inter_block_dc_variation() -> None:
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")
    # DC +1, then DC -1, with an EOB after each block.
    candidates = infer_dc_anchored_prefixes(bytes((0b01100100,)), ac_eob, block_count=2, max_states=64)

    matching = next(candidate for candidate in candidates if dict(candidate.code_to_category) == {"01": 1})

    assert matching.last_dc == 0
    assert matching.variation_cost == 1


def test_dc_prefix_beam_retains_distinct_dc_variation_levels() -> None:
    candidates = tuple(
        DcAnchoredPrefix(((f"{index:04b}", index),), index, 1, 0, 0)
        for index in range(4)
    ) + (
        DcAnchoredPrefix((("0101", 5),), 5, 1, 0, 1),
        DcAnchoredPrefix((("0110", 6),), 6, 1, 0, 2),
    )

    selected = select_dc_prefix_beam(candidates, max_states=3)

    assert [candidate.variation_cost for candidate in selected] == [0, 1, 2]


def test_dc_prefix_beam_spans_logarithmic_variation_bands() -> None:
    candidates = tuple(
        DcAnchoredPrefix(((f"{index:05b}", index % 12),), index, 1, 0, index)
        for index in (0, 1, 2, 3, 4, 8, 16)
    )

    selected = select_dc_prefix_beam(candidates, max_states=6)

    assert [candidate.variation_cost for candidate in selected] == [0, 1, 2, 4, 8, 16]


def test_dc_prefix_beam_retains_a_new_dc_symbol_count() -> None:
    candidates = (
        DcAnchoredPrefix((("001", 0),), 1, 1, 0, 0),
        DcAnchoredPrefix((("010", 1),), 2, 1, 0, 0),
        DcAnchoredPrefix((("011", 2),), 3, 1, 0, 0),
        DcAnchoredPrefix((("001", 0), ("010", 1)), 4, 1, 0, 0),
    )

    selected = select_dc_prefix_beam(candidates, max_states=2)

    assert {len(candidate.code_to_category) for candidate in selected} == {1, 2}


def test_dc_anchored_inference_can_exclude_one_bit_dc_prefixes() -> None:
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")

    candidates = infer_dc_anchored_prefixes(
        bytes((0b01100001,)),
        ac_eob,
        block_count=2,
        max_states=64,
        minimum_code_length=2,
    )

    assert candidates
    assert all(all(len(code) >= 2 for code, _ in candidate.code_to_category) for candidate in candidates)


def test_dc_anchored_inference_records_known_ac_sparsity_evidence() -> None:
    # AC: EOB=0, then (run=0,size=1)=10.  The AC value occupies spectral 1.
    ac_table = build_huffman_table(b"\x10\x01\x01" + b"\x00" * 14 + b"\x00\x01")
    # DC category 1 (01), amplitude +1, AC (0,1) (10), amplitude +1, EOB (0).
    candidates = infer_dc_anchored_prefixes(bytes((0b01110101,)), ac_table, block_count=1, max_states=64)

    matching = next(candidate for candidate in candidates if dict(candidate.code_to_category) == {"01": 1})

    assert matching.ac_nonzero_count == 1
    assert matching.ac_weighted_energy == 1


def test_dc_prefix_beam_prefers_typical_ac_evidence_over_spurious_eob_sparsity() -> None:
    candidates = (
        DcAnchoredPrefix((("001", 0),), 1, 1, 0, 0, 0, 0),
        DcAnchoredPrefix((("010", 1),), 2, 1, 0, 0, 1, 10),
        DcAnchoredPrefix((("011", 2),), 3, 1, 0, 0, 10, 100),
    )

    selected = select_dc_prefix_beam(candidates, max_states=1)

    assert selected[0].ac_weighted_energy == 10
