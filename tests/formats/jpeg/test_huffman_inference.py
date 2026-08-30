from dataclasses import replace

from recover_tool.formats.jpeg.coefficients import build_huffman_table, parse_huffman_tables
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.huffman_inference import (
    AcAnchoredPrefix,
    AcBoundaryPrefix,
    ChromaBoundaryPrefix,
    BaselineMcuPrefix,
    DcAnchoredPrefix,
    YDcTableCandidate,
    can_extend_to_canonical_dc_table,
    can_extend_to_canonical_ac_table,
    infer_canonical_dc_tables,
    infer_canonical_ac_tables,
    infer_ac_count_vector_candidates,
    infer_ac_boundary_prefixes,
    infer_chroma_boundary_prefixes,
    screen_chroma_boundaries,
    intersect_chroma_boundary_sequences,
    extend_chroma_boundary_prefixes,
    infer_ac_anchored_prefixes,
    infer_known_dc_ac_prefixes,
    infer_baseline_mcu_prefixes,
    infer_dc_anchored_prefixes,
    infer_y_mcu_prefixes,
    infer_y_dc_table_candidates,
    prepare_entropy_bits,
    select_dc_prefix_beam,
    _select_dc_smooth_beam,
    _select_ac_state_beam,
    screen_ac_table_candidates,
    screen_dc_table_candidates,
    screen_joint_mcu_candidates,
    score_interleaved_y_mcu_groups,
    scan_baseline_entropy_mcus,
    verify_baseline_entropy,
    _mcu_state_rank,
)
from tests.builders.jpeg import baseline_jpeg


def test_prepared_entropy_reuses_one_stuffed_bitstream() -> None:
    prepared = prepare_entropy_bits(b"\x12\xff\x00\x34")

    assert prepared is not None
    assert prepared.bits == "000100101111111100110100"
    assert prepared.source_bytes == 4


def test_full_entropy_verification_accepts_only_complete_original_tables() -> None:
    clean = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    scan = structure.scans[0]
    tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
    }
    prepared = prepare_entropy_bits(clean[scan.entropy_start : scan.entropy_end])
    assert prepared is not None

    accepted = verify_baseline_entropy(prepared, frame, scan, tables)
    wrong_dc0 = build_huffman_table(
        b"\x00" + bytes(tables[(0, 0)].counts) + bytes(reversed(tables[(0, 0)].symbols))
    )
    rejected = verify_baseline_entropy(prepared, frame, scan, {**tables, (0, 0): wrong_dc0})

    assert accepted.complete
    assert accepted.decoded_mcus == accepted.expected_mcus == 2
    assert accepted.clean_end
    assert not rejected.complete


def test_baseline_entropy_mcu_scan_is_independent_of_canvas_dimensions() -> None:
    clean = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
    }
    prepared = prepare_entropy_bits(clean[scan.entropy_start : scan.entropy_end])
    assert prepared is not None

    original = scan_baseline_entropy_mcus(prepared, structure.frames[0], scan, tables)
    resized = scan_baseline_entropy_mcus(
        prepared,
        replace(structure.frames[0], width=4096, height=3072),
        scan,
        tables,
    )

    assert original == resized
    assert original.decoded_mcus == 2
    assert original.clean_end


def test_y_group_scoring_rejects_a_zero_bit_chroma_interval() -> None:
    dc_zero = build_huffman_table(b"\x00\x01" + b"\x00" * 15 + b"\x00")
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")
    # Four Y blocks consume eight bits.  A second group immediately follows,
    # which is not a valid 4:2:0 MCU because Cb and Cr have no entropy bits.
    entropy = bytes((0, 0))

    permissive = score_interleaved_y_mcu_groups(
        entropy,
        dc_zero,
        ac_eob,
        max_groups=2,
        max_chroma_bits=4,
        minimum_chroma_bits=0,
    )
    constrained = score_interleaved_y_mcu_groups(
        entropy,
        dc_zero,
        ac_eob,
        max_groups=2,
        max_chroma_bits=4,
        minimum_chroma_bits=4,
    )

    assert permissive.group_count == 2
    assert constrained.group_count == 1


def test_baseline_entropy_mcu_scan_stops_at_an_explicit_candidate_screening_cap() -> None:
    """A broad DHT search must not fully decode every otherwise plausible table."""
    clean = baseline_jpeg(size=(64, 16), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
    }
    prepared = prepare_entropy_bits(clean[scan.entropy_start : scan.entropy_end])
    assert prepared is not None

    screened = scan_baseline_entropy_mcus(
        prepared,
        structure.frames[0],
        scan,
        tables,
        maximum_mcus=2,
    )

    assert screened.decoded_mcus == 2
    assert not screened.clean_end
    assert screened.consumed_bits > 0
from recover_tool.formats.jpeg.repair import (
    _headerless_block_canvas,
    _headerless_canvas_preview,
    _headerless_prefix_order,
    _headerless_partial_grayscale_plans,
    _headerless_preview_dimensions,
    _headerless_resized_preview_plans,
    _headerless_state_indices,
    diagnose_jpeg,
)
from tests.builders.jpeg import baseline_jpeg


def test_ac_boundary_prefixes_record_a_complete_block_without_symbol_assignment() -> None:
    # `0` is an unknown AC codeword.  It can only be EOB here because the
    # source block must terminate immediately; the boundary solver records
    # that constraint without constructing a full DHT.
    candidates = infer_ac_boundary_prefixes(b"\x00", start_bit=0, block_count=1, max_states=8)

    assert candidates
    assert candidates[0].next_bit == 1
    assert candidates[0].completed_blocks == 1
    assert candidates[0].codeword_domains == (("0", frozenset((0x00,))),)


def test_ac_boundary_prefixes_respect_a_source_proven_end_limit() -> None:
    candidates = infer_ac_boundary_prefixes(
        bytes((0b01010000,)), start_bit=0, block_count=1, max_states=32, maximum_end=1
    )

    assert candidates
    assert all(candidate.next_bit <= 1 for candidate in candidates)


def test_ac_boundary_prefixes_accept_a_source_derived_symbol_pool() -> None:
    candidates = infer_ac_boundary_prefixes(
        b"\x00", start_bit=0, block_count=1, max_states=8, allowed_symbols=(0x00,)
    )

    assert candidates[0].codeword_domains == (("0", frozenset((0x00,))),)


def test_ac_boundary_prefixes_preserve_a_seeded_symbol_domain() -> None:
    candidates = infer_ac_boundary_prefixes(
        bytes((0b01111111,)),
        start_bit=0,
        block_count=1,
        max_states=8,
        initial_codeword_domains=(("0", frozenset((0x00,))),),
    )

    assert candidates == (AcBoundaryPrefix((("0", frozenset((0x00,))),), 1, 1),)


def test_ac_boundary_prefixes_reject_code_shapes_outside_canonical_tree() -> None:
    # With two symbols a canonical JPEG tree cannot contain `0` and `11`
    # while reserving the mandatory all-ones padding path.
    candidates = infer_ac_boundary_prefixes(
        bytes((0b01100000,)), start_bit=0, block_count=1, max_states=32, ac_symbol_count=2
    )

    assert all(tuple(code for code, _ in item.codeword_domains) != ("0", "11") for item in candidates)


def test_ac_boundary_prefixes_can_consume_a_long_jpeg_codeword() -> None:
    # Baseline JPEG permits 16-bit Huffman codes; optimized chroma DHTs in
    # the hard corpus use code lengths above the old 8-bit inference cap.
    candidates = infer_ac_boundary_prefixes(
        b"\xff\x00\x80",
        start_bit=0,
        block_count=1,
        max_states=32,
        allowed_symbols=(0x00,),
        required_end=16,
    )

    assert any(candidate.next_bit == 16 for candidate in candidates)


def test_chroma_boundary_prefixes_keep_two_source_proven_blocks() -> None:
    # Two blocks: DC code `0` with category 0, then AC code `1` as EOB.
    candidates = infer_chroma_boundary_prefixes(
        bytes((0b01010000,)), start_bit=0, block_count=2, max_states=32
    )

    assert any(candidate.next_bit == 4 and candidate.completed_blocks == 2 for candidate in candidates)
    assert screen_chroma_boundaries(b"", candidates, expected_end=4)


def test_chroma_boundary_prefixes_prune_past_proven_next_y_start() -> None:
    candidates = infer_chroma_boundary_prefixes(
        bytes((0b01010000,)), start_bit=0, block_count=2, max_states=32, expected_end=4
    )

    assert candidates
    assert all(candidate.next_bit <= 4 for candidate in candidates)


def test_chroma_boundary_prefixes_continue_a_source_proven_seed_to_exact_end() -> None:
    seed = ChromaBoundaryPrefix(0, (("0", 0),), (("1", frozenset((0x00,))),), 2)

    candidates = infer_chroma_boundary_prefixes(
        bytes((0b01010000,)),
        start_bit=0,
        block_count=2,
        expected_end=4,
        initial_states=(seed,),
        max_states=16,
    )

    assert any(candidate.next_bit == 4 and candidate.completed_blocks == 4 for candidate in candidates)


def test_chroma_sequence_intersection_keeps_only_shared_dc_and_ac_constraints() -> None:
    first = ChromaBoundaryPrefix(
        10, (("0", 0),), (("10", frozenset((0x00, 0x01))),), 2
    )
    second = ChromaBoundaryPrefix(
        20, (("0", 0),), (("10", frozenset((0x00,))),), 2
    )
    conflicting = ChromaBoundaryPrefix(
        20, (("0", 1),), (("10", frozenset((0x00,))),), 2
    )

    combined = intersect_chroma_boundary_sequences(((first,), (second, conflicting)))

    assert combined == (ChromaBoundaryPrefix(20, (("0", 0),), (("10", frozenset((0x00,))),), 4),)


def test_chroma_extension_reuses_prior_dc_and_ac_constraints() -> None:
    # One source bit per block: DC `0`/category 0, AC `1`/EOB.  The second
    # interval must continue the mappings established by the first.
    first = ChromaBoundaryPrefix(0, (), (), 0)
    candidates = extend_chroma_boundary_prefixes(
        bytes((0b01010000,)), (first,), block_count=2, max_states=16
    )

    assert any(candidate.next_bit == 4 and candidate.completed_blocks == 2 for candidate in candidates)

def test_ac_count_vector_candidates_keep_canonical_shape_before_symbol_assignment() -> None:
    # The first MCU only exposes a sparse subset of AC codewords.  Count-vector
    # inference must retain the legal canonical shape without enumerating the
    # remaining symbol permutation.
    observed = (("0", 0x00), ("10", 0x01), ("110", 0x11))
    vectors = infer_ac_count_vector_candidates(observed, symbol_count=4, max_vectors=32)
    assert vectors
    assert all(sum(vector) == 4 for vector in vectors)
    assert any(vector[:3] == (1, 1, 1) for vector in vectors)
def test_dc_prefix_beam_keeps_a_high_variation_legal_mode_in_a_large_frontier() -> None:
    """A textured first MCU must not be discarded solely for DC variation."""
    low_variation = tuple(
        DcAnchoredPrefix(
            ((f"{index:07b}", index % 12),),
            index,
            1,
            0,
            1,
            ac_nonzero_count=10,
            ac_weighted_energy=100,
        )
        for index in range(64)
    )
    textured = DcAnchoredPrefix(
        (("11111110", 7),),
        128,
        1,
        0,
        16,
        ac_nonzero_count=10,
        ac_weighted_energy=100,
    )

    selected = select_dc_prefix_beam((*low_variation, textured), max_states=2)

    assert textured in selected


def test_y_dc_table_candidates_decode_a_continuous_known_ac_prefix() -> None:
    """A completed Y DC table must carry its cursor across consecutive blocks."""
    dc = build_huffman_table(b"\x00\x01" + b"\x00" * 15 + b"\x00")
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")

    candidates = infer_y_dc_table_candidates(
        bytes((0x00,)),
        ac_eob,
        max_states=16,
        dc_symbol_count=1,
        minimum_code_length=1,
        max_tables=8,
        max_blocks=2,
    )

    assert any(
        candidate.decoded_blocks == 2
        and candidate.next_bit == 4
        and candidate.last_dc == 0
        and dict(
            (f"{code.code:0{code.bit_length}b}", code.symbol)
            for code in candidate.table.codes
        ) == {"0": 0}
        for candidate in candidates
    )


def test_dc_prefix_beam_preserves_code_length_shape_hidden_inside_one_cost_bucket() -> None:
    """A distinct canonical shape must survive span sampling within one mode."""
    codes = ("0000", "0001", "0010", "0011", "1100", "1101", "1110", "1111")
    candidates = tuple(
        DcAnchoredPrefix(
            ((code, index % 12),),
            index,
            1,
            0,
            1,
            ac_nonzero_count=10,
            ac_weighted_energy=100,
        )
        for index, code in enumerate(codes)
    )
    target = DcAnchoredPrefix(
        (("0111", 7),),
        99,
        1,
        0,
        1,
        ac_nonzero_count=10,
        ac_weighted_energy=100,
    )

    selected = select_dc_prefix_beam((*candidates[:5], target, *candidates[5:]), max_states=3)

    assert target in selected


def test_smooth_dc_beam_prioritizes_predictor_continuity() -> None:
    candidates = (
        DcAnchoredPrefix((("00", 0),), 40, 1, 0, 3),
        DcAnchoredPrefix((("01", 1),), 20, 1, 0, 1),
        DcAnchoredPrefix((("10", 2),), 30, 1, 0, 2),
    )

    selected = _select_dc_smooth_beam(candidates, max_states=2)

    assert [candidate.variation_cost for candidate in selected] == [1, 2]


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


def test_canonical_dc_completion_enumerates_unobserved_symbol_orders() -> None:
    mapping = (("00", 0), ("10", 1))
    tables = infer_canonical_dc_tables(mapping, symbol_count=3, max_tables=10)

    assert any(
        {
            f"{code.code:0{code.bit_length}b}": code.symbol
            for code in table.codes
        }
        == {"00": 0, "01": 9, "10": 1}
        for table in tables
    )


def test_canonical_dc_completion_spreads_budget_across_count_vectors() -> None:
    """A deep observed code must not be hidden by one shallow table shape."""
    mapping = (("010", 2), ("011", 3), ("110", 7), ("11110", 1))

    tables = infer_canonical_dc_tables(mapping, symbol_count=10, max_tables=32)

    assert any(
        table.counts == (0, 1, 5, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        for table in tables
    )


def test_ac_table_completion_accepts_a_partial_canonical_mapping() -> None:
    mapping = (("00", 0x00), ("01", 0x01), ("10", 0x11))

    assert can_extend_to_canonical_ac_table(mapping, symbol_count=4)
    tables = infer_canonical_ac_tables(mapping, symbol_count=4, max_tables=4)

    assert tables
    assert all(table.table_class == 1 for table in tables)
    assert all(0x00 in table.symbols and 0x01 in table.symbols for table in tables)


def test_ac_table_completion_rejects_duplicate_symbols_or_prefixes() -> None:
    assert not can_extend_to_canonical_ac_table((("00", 0x00), ("01", 0x00)), symbol_count=2)
    assert not can_extend_to_canonical_ac_table((("0", 0x00), ("00", 0x01)), symbol_count=2)
    assert not can_extend_to_canonical_ac_table((("00", 0x0B),), symbol_count=1)


def test_ac_anchored_inference_recovers_an_unknown_eob_prefix() -> None:
    # An unknown AC table with a one-bit EOB code followed by JPEG fill bits.
    candidates = infer_ac_anchored_prefixes(bytes((0b01111111,)), block_count=1, max_states=32)

    matching = next(candidate for candidate in candidates if dict(candidate.code_to_symbol) == {"0": 0x00})
    assert isinstance(matching, AcAnchoredPrefix)
    assert matching.completed_blocks == 1
    assert matching.next_bit == 1


def test_ac_anchored_inference_reuses_the_same_prefix_across_blocks() -> None:
    candidates = infer_ac_anchored_prefixes(bytes((0b00111111,)), block_count=2, max_states=32)

    assert any(
        dict(candidate.code_to_symbol) == {"0": 0x00}
        and candidate.completed_blocks == 2
        and candidate.next_bit == 2
        for candidate in candidates
    )


def test_known_dc_ac_inference_preserves_one_ac_mapping_across_four_y_blocks() -> None:
    dc_zero = build_huffman_table(b"\x00\x01" + b"\x00" * 15 + b"\x00")

    candidates = infer_known_dc_ac_prefixes(
        bytes((0b00000000,)),
        dc_zero,
        block_count=4,
        max_states=16,
        ac_symbol_count=1,
    )

    assert any(
        candidate.completed_blocks == 4
        and candidate.next_bit == 8
        and dict(candidate.code_to_symbol) == {"0": 0x00}
        for candidate in candidates
    )


def test_known_dc_ac_inference_extends_a_source_proven_ac_mapping() -> None:
    dc_zero = build_huffman_table(b"\x00\x01" + b"\x00" * 15 + b"\x00")

    candidates = infer_known_dc_ac_prefixes(
        bytes((0b00000000,)),
        dc_zero,
        block_count=2,
        max_states=16,
        ac_symbol_count=1,
        initial_code_to_symbol=(("0", 0x00),),
    )

    assert any(
        candidate.completed_blocks == 2
        and candidate.code_to_symbol == (("0", 0x00),)
        for candidate in candidates
    )

def test_ac_anchored_inference_accepts_a_seed_codebook() -> None:
    candidates = infer_ac_anchored_prefixes(
        bytes((0b00111111,)),
        block_count=1,
        max_states=8,
        start_bit=0,
        initial_code_to_symbol=(("0", 0x00),),
    )

    assert any(candidate.code_to_symbol == (("0", 0x00),) and candidate.next_bit == 1 for candidate in candidates)


def test_ac_anchored_inference_can_restrict_symbols_to_source_evidence() -> None:
    candidates = infer_ac_anchored_prefixes(
        bytes((0b10110001,)),
        block_count=1,
        max_states=32,
        ac_symbol_count=4,
        allowed_symbols=(0x00, 0x11, 0x21, 0xF0),
    )

    assert any(dict(candidate.code_to_symbol).get("101") == 0x11 for candidate in candidates)
    assert all(symbol in {0x00, 0x11, 0x21, 0xF0} for candidate in candidates for _, symbol in candidate.code_to_symbol)


def test_ac_anchored_inference_can_require_two_bit_codes() -> None:
    candidates = infer_ac_anchored_prefixes(
        bytes((0b00100000,)),
        block_count=1,
        max_states=16,
        ac_symbol_count=2,
        minimum_code_length=2,
        allowed_symbols=(0x00, 0x11),
    )

    assert candidates
    assert all(all(len(code) >= 2 for code, _ in candidate.code_to_symbol) for candidate in candidates)


def test_ac_anchored_inference_preserves_source_symbol_priority() -> None:
    candidates = infer_ac_anchored_prefixes(
        bytes((0b10011111,)),
        block_count=1,
        max_states=32,
        ac_symbol_count=3,
        initial_code_to_symbol=(("0", 0x00),),
        allowed_symbols=(0x00, 0xF0, 0x11),
    )

    assert candidates
    assert dict(candidates[0].code_to_symbol).get("10") == 0xF0


def test_ac_table_screening_rejects_a_locally_plausible_wrong_symbol() -> None:
    true_table = build_huffman_table(b"\x10\x01\x01" + b"\x00" * 14 + b"\x00\xf0")
    wrong_table = build_huffman_table(b"\x10\x01\x01" + b"\x00" * 14 + b"\x00\x11")

    assert screen_ac_table_candidates(bytes((0b10000000,)), (true_table, wrong_table), ((0, 3),)) == (true_table,)


def test_dc_table_screening_uses_known_ac_boundaries() -> None:
    dc = build_huffman_table(b"\x00\x01" + b"\x00" * 15 + b"\x00")
    wrong = build_huffman_table(b"\x00\x01" + b"\x00" * 15 + b"\x01")
    ac = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")

    assert screen_dc_table_candidates(
        bytes((0x00,)),
        (dc, wrong),
        ac,
        ((0, 2),),
    ) == (dc,)


def test_mcu_state_rank_prefers_more_source_proven_ac_boundaries() -> None:
    sparse = BaselineMcuPrefix(8, (), (), (("0", 0x00),), 0, 0, 0, 1)
    proven = BaselineMcuPrefix(8, (), (), (("0", 0x00),), 0, 0, 0, 1, ac_block_boundaries=((0, 1),))

    assert _mcu_state_rank(proven) < _mcu_state_rank(sparse)


def test_ac_anchored_inference_keeps_a_nonzero_path_alongside_early_eob() -> None:
    # Canonical AC codes: 00=EOB, 01=ZRL, 100=01, 101=0x11.
    candidates = infer_ac_anchored_prefixes(
        bytes((0b10110001,)),
        block_count=1,
        max_states=128,
        ac_symbol_count=4,
    )

    assert any(
        dict(candidate.code_to_symbol).get("101") == 0x11
        and candidate.nonzero_count == 1
        for candidate in candidates
    )


def test_ac_anchored_inference_preserves_nonzero_path_with_small_beam() -> None:
    candidates = infer_ac_anchored_prefixes(
        bytes((0b10110001,)),
        block_count=1,
        max_states=4,
        ac_symbol_count=4,
    )

    assert any(
        candidate.nonzero_count > 0
        for candidate in candidates
    )


def test_ac_prefix_beam_samples_late_paths_with_the_same_sparsity() -> None:
    candidates = tuple(
        AcAnchoredPrefix(((f"{index:07b}", 0x11),), index, 0, 1, 1, 10)
        for index in range(64)
    ) + (AcAnchoredPrefix((("1111110", 0x11), ("1111111", 0x00)), 128, 1, 1, 1, 10),)

    selected = _select_ac_state_beam(candidates, max_states=2)

    assert candidates[-1] in selected


def test_baseline_mcu_inference_tracks_four_y_and_two_chroma_blocks() -> None:
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")
    candidates = infer_baseline_mcu_prefixes(
        bytes((0x00, 0x0F)),
        ac_eob,
        mcu_count=1,
        max_states=16,
        dc_symbol_count=1,
        chroma_dc_symbol_count=1,
        chroma_ac_symbol_count=1,
    )


def test_joint_mcu_screen_requires_all_component_boundaries() -> None:
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")
    state = BaselineMcuPrefix(
        12,
        (("0", 0),),
        (("0", 0),),
        (("0", 0),),
        0,
        0,
        0,
        1,
        y_block_boundaries=((0, 2), (2, 4), (4, 6), (6, 8)),
        ac_block_boundaries=((9, 10), (11, 12)),
        chroma_dc_block_boundaries=((8, 10), (10, 12)),
    )

    candidates = screen_joint_mcu_candidates(
        bytes((0x00, 0x00)),
        ac_eob,
        (state,),
        y_dc_symbol_count=1,
        chroma_dc_symbol_counts=(1,),
        chroma_ac_symbol_counts=(1,),
    )

    assert candidates
    assert candidates[0].y_block_boundaries == state.y_block_boundaries

    assert any(
        isinstance(candidate, BaselineMcuPrefix)
        and candidate.completed_mcus == 1
        and candidate.next_bit == 12
        and candidate.y_dc_code_to_category == (("0", 0),)
        and candidate.chroma_dc_code_to_category == (("0", 0),)
        for candidate in candidates
    )


def test_baseline_mcu_inference_can_extend_seeded_mcu_state() -> None:
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")
    first = infer_baseline_mcu_prefixes(
        bytes(16),
        ac_eob,
        mcu_count=1,
        max_states=4,
        dc_symbol_count=1,
        chroma_dc_symbol_count=1,
        chroma_ac_symbol_count=1,
        chroma_ac_allowed_symbols=(0x00,),
    )

    extended = infer_baseline_mcu_prefixes(
        bytes(16),
        ac_eob,
        mcu_count=2,
        max_states=4,
        dc_symbol_count=1,
        chroma_dc_symbol_count=1,
        chroma_ac_symbol_count=1,
        chroma_ac_allowed_symbols=(0x00,),
        initial_states=first[:1],
    )

    assert any(candidate.completed_mcus == 2 for candidate in extended)


def test_baseline_mcu_inference_accepts_a_verified_four_y_block_seed() -> None:
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")
    y_seed = DcAnchoredPrefix((("0", 0),), 8, 4, 0, 0)

    candidates = infer_baseline_mcu_prefixes(
        bytes(8),
        ac_eob,
        mcu_count=1,
        max_states=4,
        dc_symbol_count=1,
        chroma_dc_symbol_count=1,
        chroma_ac_symbol_count=1,
        chroma_ac_allowed_symbols=(0x00,),
        initial_y_states=(y_seed,),
    )

    assert any(candidate.completed_mcus == 1 and candidate.next_bit == 12 for candidate in candidates)


def test_baseline_mcu_inference_uses_a_fixed_chroma_dc_table() -> None:
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")
    chroma_dc = build_huffman_table(b"\x00\x01" + b"\x00" * 15 + b"\x00")

    candidates = infer_baseline_mcu_prefixes(
        bytes(8),
        ac_eob,
        mcu_count=1,
        max_states=4,
        dc_symbol_count=1,
        chroma_dc_symbol_count=1,
        chroma_ac_symbol_count=1,
        chroma_ac_allowed_symbols=(0x00,),
        chroma_dc_table=chroma_dc,
    )

    assert any(
        candidate.completed_mcus == 1
        and candidate.chroma_dc_code_to_category == (("0", 0),)
        for candidate in candidates
    )


def test_y_mcu_inference_completes_a_dc_table_before_decoding_four_blocks() -> None:
    dc_table = build_huffman_table(b"\x00\x00\x00\x02" + b"\x00" * 13 + b"\x00\x01")
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")
    candidates = infer_y_mcu_prefixes(
        bytes((0x00, 0x00)),
        ac_eob,
        block_count=4,
        dc_symbol_count=2,
        max_states=8,
    )

    assert any(candidate.completed_blocks == 4 and candidate.next_bit == 12 for candidate in candidates)


def test_dc_prefix_inference_can_extend_seeded_first_block_states() -> None:
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")
    first = infer_dc_anchored_prefixes(
        bytes((0x00, 0x00)),
        ac_eob,
        block_count=1,
        max_states=8,
        dc_symbol_count=2,
    )

    seeded = infer_dc_anchored_prefixes(
        bytes((0x00, 0x00)),
        ac_eob,
        block_count=2,
        max_states=8,
        dc_symbol_count=2,
        initial_states=(first[0],),
    )

    assert seeded
    assert all(candidate.completed_blocks == 2 for candidate in seeded)


def test_baseline_mcu_inference_reuses_a_completed_luminance_dc_table() -> None:
    ac_eob = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")

    candidates = infer_baseline_mcu_prefixes(
        bytes((0x00, 0x00, 0x00)),
        ac_eob,
        mcu_count=1,
        max_states=8,
        dc_symbol_count=2,
        chroma_dc_symbol_count=2,
        chroma_ac_symbol_count=1,
        chroma_ac_allowed_symbols=(0x00,),
    )

    assert any(
        len(candidate.y_dc_code_to_category) == 2
        and dict(candidate.y_dc_code_to_category).get("00") == 0
        and candidate.completed_mcus == 1
        for candidate in candidates
    )


def test_baseline_mcu_inference_keeps_ac1_symbols_unassigned_until_later_mcus() -> None:
    """A later chroma MCU must be able to identify an unseen AC1 symbol."""
    y_ac = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")
    # Canonical AC1 codes are 0=EOB, 10=0xF0, 11=0x01.  The first MCU only
    # exposes EOB; the second MCU is the first source evidence for 0xF0.
    bits = "".join(
        [
            "0" * 12,  # first 4:2:0 MCU: Y/Y/Y/Y, Cb, Cr (all EOB)
            "0" * 8,   # second MCU luminance blocks
            "0" + "10" + "0",  # second MCU Cb: DC0, ZRL, EOB
            "0" + "0",  # second MCU Cr: DC0, EOB
        ]
    )
    entropy = int(bits + "1" * ((8 - len(bits) % 8) % 8), 2).to_bytes((len(bits) + 7) // 8, "big")

    candidates = infer_baseline_mcu_prefixes(
        entropy,
        y_ac,
        mcu_count=2,
        max_states=16,
        dc_symbol_count=1,
        chroma_dc_symbol_count=1,
        chroma_ac_symbol_count=3,
        chroma_ac_allowed_symbols=(0x00, 0x01, 0xF0),
    )

    assert any(
        candidate.completed_mcus == 2
        and dict(candidate.ac_code_to_symbol).get("10") == 0xF0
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


def test_headerless_resized_preview_plan_has_the_requested_canvas() -> None:
    clean = baseline_jpeg(size=(16, 16))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    ac_table = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if table.table_class == 1 and table.table_id == 0
    )
    payload = bytes(ac_table.counts) + bytes(ac_table.symbols)
    dht = b"\xff\xc4" + (len(payload) + 3).to_bytes(2, "big") + b"\x10" + payload
    damaged = clean[: structure.frames[0].offset] + dht + clean[scan.entropy_start : scan.entropy_end] + b"\xff\xd9"

    plans = _headerless_resized_preview_plans(damaged, parse_jpeg(damaged), limit=1, dimensions=((32, 24),))

    assert plans


def test_headerless_preview_dimensions_cover_density_estimate_neighborhood() -> None:
    dimensions = _headerless_preview_dimensions(141_071)

    heights = {height for width, height in dimensions if width == 500}
    assert len(heights) >= 9
    assert any(abs(height - 743) <= 4 for height in heights)


def test_headerless_canvas_preview_preserves_prefix_aspect_ratio() -> None:
    from PIL import Image

    source = Image.new("RGB", (8, 4), (255, 255, 255))
    preview = _headerless_canvas_preview(source, (20, 20))

    assert preview.size == (20, 20)
    assert preview.getpixel((0, 0)) == (255, 255, 255)
    assert preview.getpixel((0, 19)) == (0, 0, 0)

    proportional = _headerless_canvas_preview(source, (16, 8))
    assert proportional.getpixel((0, 7)) == (255, 255, 255)


def test_headerless_prefix_order_uses_geometry_aware_source_evidence() -> None:
    observations = ((0.37, 3261), (0.32, 3261), (0.36, 3261))

    assert _headerless_prefix_order(observations, distortion=1.1) == (2, 0, 1)
    assert _headerless_prefix_order(observations, distortion=2.0) == (0, 2, 1)


def test_headerless_prefix_order_limits_extreme_geometry_padding() -> None:
    observations = ((0.99, 11958), (0.99, 12494), (0.99, 12146))

    assert _headerless_prefix_order(observations, distortion=3.0) == (0, 2, 1)


def test_dc_prefix_beam_retains_distinct_huffman_code_length_shapes() -> None:
    candidates = (
        DcAnchoredPrefix((("001", 0),), 10, 1, 0, 0),
        DcAnchoredPrefix((("011", 1),), 10, 1, 0, 0),
        DcAnchoredPrefix((("01000", 2),), 10, 1, 0, 0),
    )

    selected = select_dc_prefix_beam(candidates, max_states=2)

    assert any(len(code) == 5 for code, _ in selected[0].code_to_category) or any(
        len(code) == 5 for code, _ in selected[1].code_to_category
    )


def test_dc_prefix_beam_retains_distinct_short_code_category_shapes() -> None:
    candidates = (
        DcAnchoredPrefix((("010", 0), ("110", 1)), 10, 2, 0, 2),
        DcAnchoredPrefix((("010", 0), ("110", 7)), 10, 2, 0, 2),
        DcAnchoredPrefix((("010", 0), ("110", 11)), 10, 2, 0, 2),
    )

    selected = select_dc_prefix_beam(candidates, max_states=3)

    assert {dict(item.code_to_category)["110"] for item in selected} == {1, 7, 11}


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


def test_headerless_diagnostic_reports_missing_ac_without_discarding_surviving_dc() -> None:
    clean = baseline_jpeg(size=(16, 16))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    dc_table = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if (table.table_class, table.table_id) == (0, 0)
    )
    payload = bytes((0x00,)) + bytes(dc_table.counts) + bytes(dc_table.symbols)
    dht = b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload
    damaged = clean[: structure.frames[0].offset] + dht + clean[scan.entropy_start : scan.entropy_end] + b"\xff\xd9"

    issue = next(
        item
        for item in diagnose_jpeg(damaged, parse_jpeg(damaged))
        if item.category == "jpeg.headerless_missing_topology"
    )

    assert "surviving DC" in issue.evidence[0].detail
    assert "AC Huffman" in issue.evidence[0].detail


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
