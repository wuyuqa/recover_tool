from __future__ import annotations

from dataclasses import replace
from io import BytesIO

import pytest

import recover_tool.formats.jpeg.coefficients as jpeg_coefficients
import recover_tool.formats.jpeg.repair as jpeg_repair
from recover_tool.core.model import PatchOpKind, PatchPlan
from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.jpeg.coefficients import (
    CoefficientGrid,
    ComponentCoefficients,
    build_huffman_table,
    decode_scan_coefficients,
    encode_scan_coefficients,
    parse_huffman_tables,
    recover_entropy_intervals,
    _restart_boundary_alignment,
)
from recover_tool.formats.jpeg.model import (
    JpegEntropyRegion,
    JpegDimensionEvidence,
    JpegFrame,
    JpegFrameComponent,
    JpegHeaderTopology,
    JpegScan,
    JpegScanComponent,
)
from recover_tool.formats.jpeg.parse import find_entropy_regions, parse_jpeg
from recover_tool.formats.jpeg.optimized_huffman import solve_optimized_huffman
from recover_tool.formats.jpeg.repair import (
    _deduplicate_patch_plans,
    _parse_exif_app1,
    _headerless_baseline_recovery_plans,
    _headerless_entropy_resync_plans,
    _align_deleted_entropy_gap,
    generate_hard_jpeg_plans,
    recover_dimension_candidates,
)
from recover_tool.formats.jpeg.validate import validate_jpeg_bytes
from tests.builders.jpeg import baseline_jpeg


def _single_component_frame(*, width: int, height: int, marker: int = 0xC2) -> JpegFrame:
    return JpegFrame(
        marker=marker,
        offset=0,
        precision=8,
        width=width,
        height=height,
        components=(JpegFrameComponent(1, 1, 1, 0),),
        valid=True,
    )


def _dc_refinement_scan() -> JpegScan:
    return JpegScan(
        offset=0,
        end_offset=0,
        entropy_start=0,
        entropy_end=0,
        components=(JpegScanComponent(1, 0, 0),),
        spectral_start=0,
        spectral_end=0,
        successive_high=1,
        successive_low=0,
        frame_marker=0xC2,
        frame_component_ids=(1,),
        valid=True,
    )


def _dc_grid(values: tuple[int, ...], *, approximation: int) -> CoefficientGrid:
    coefficient_bytes = bytearray()
    for value in values:
        coefficient_bytes.extend(value.to_bytes(2, "big", signed=True))
        coefficient_bytes.extend(b"\x00" * 126)
    component = ComponentCoefficients(
        component_id=1,
        horizontal_sampling=1,
        vertical_sampling=1,
        padded_block_columns=len(values),
        padded_block_rows=1,
        actual_block_columns=len(values),
        actual_block_rows=1,
        coefficients=bytes(coefficient_bytes),
        approximation_low=bytes([approximation]) + b"\xff" * 63,
        synthetic_masks=(0,) * len(values),
    )
    return CoefficientGrid(
        width=len(values) * 8,
        height=8,
        precision=8,
        max_horizontal_sampling=1,
        max_vertical_sampling=1,
        mcu_columns=len(values),
        mcu_rows=1,
        components=(component,),
    )


def _pattern_jpeg(*, progressive: bool, size: tuple[int, int] = (31, 19), **save_options: int) -> bytes:
    from PIL import Image

    image = Image.new("RGB", size)
    image.putdata(
        [
            ((x * 29 + y * 7) % 256, (x * 11 + y * 31) % 256, (x * 17 + y * 13) % 256)
            for y in range(size[1])
            for x in range(size[0])
        ]
    )
    output = BytesIO()
    image.save(output, format="JPEG", quality=87, progressive=progressive, **save_options)
    return output.getvalue()


def _delete_segments(source: bytes, *, markers: tuple[int, ...]) -> bytes:
    damaged = source
    for segment in reversed(parse_jpeg(source).segments):
        if segment.marker in markers:
            damaged = damaged[: segment.offset] + damaged[segment.end_offset :]
    return damaged


def _delete_four_segment_length_fields(source: bytes) -> bytes:
    structure = parse_jpeg(source)
    relevant = [
        segment
        for segment in structure.segments
        if segment.marker in {0xDB, 0xC4, 0xDA}
    ]
    for segment in reversed((relevant[0], relevant[1], relevant[-2], relevant[-1])):
        source = source[: segment.offset + 2] + source[segment.offset + 4 :]
    return source


def _headerless_optimized_fixture() -> tuple[bytes, bytes, object]:
    clean = _pattern_jpeg(progressive=False, size=(32, 16), optimize=True)
    structure = parse_jpeg(clean)
    scan = next(item for item in structure.scans if item.valid)
    tables = tuple(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
    )
    proof = next(
        item
        for item in solve_optimized_huffman(
            clean[scan.entropy_start : scan.entropy_end],
            tables,
            horizons=(2,),
            beam_size=8,
        )
        if item.roundtrip_exact and item.fixed_point
    )
    retained = next(table for table in tables if (table.table_class, table.table_id) == (0, 1))
    retained_dht = jpeg_repair._serialize_segment(
        0xC4,
        bytes((0x01, *retained.counts, *retained.symbols)),
    )
    assert retained_dht is not None
    prefix = b"".join(
        clean[segment.offset : segment.end_offset]
        for segment in structure.segments
        if segment.marker in {0xD8, 0xE0, 0xE1, 0xE2, 0xDB}
    )
    damaged = prefix + retained_dht + clean[scan.entropy_start : scan.entropy_end] + b"\xff\xd9"
    return clean, damaged, proof


def test_proven_optimized_tables_publish_full_entropy_without_prefix_fallback() -> None:
    _, damaged, proof = _headerless_optimized_fixture()

    plans = generate_hard_jpeg_plans(
        damaged,
        parse_jpeg(damaged),
        max_candidates=8,
        optimized_proofs=(proof,),
    )

    plan = next(item for item in plans if item.name == "jpeg.optimized_huffman_full_recovery")
    repaired = apply_patch_plan(damaged, plan)
    result = validate_jpeg_bytes(repaired, recovery_plan=plan, damaged_source=damaged)
    assert result.loadable
    assert result.metrics["full_stream_verified"] == 1.0
    assert result.content_yield == 1.0
    assert any(
        assumption == f"source_entropy_bytes={len(damaged) - max(segment.end_offset for segment in parse_jpeg(damaged).huffman_segments) - 2}"
        for assumption in plan.assumptions
    )


def test_matching_prior_tables_are_promoted_only_after_optimized_full_proof() -> None:
    from recover_tool.formats.jpeg.priors import _prior_from_bytes

    clean, damaged, _ = _headerless_optimized_fixture()
    prior = _prior_from_bytes(clean)
    assert prior is not None

    plans = generate_hard_jpeg_plans(
        damaged,
        parse_jpeg(damaged),
        max_candidates=8,
        jpeg_priors=(prior,),
    )

    plan = next(item for item in plans if item.name == "jpeg.optimized_huffman_full_recovery")
    assert "full_stream_verified=1" in plan.assumptions
    assert "optimal_table_fixed_point=1" in plan.assumptions


def test_exact_exif_dimensions_beat_ratio_search():
    candidates = recover_dimension_candidates(
        exact_metadata=(1920, 1080),
        thumbnail_ratio=(16, 9),
        mcu_count=8160,
        sampling=(2, 2),
        limit=3,
    )

    assert candidates == ((1920, 1080),)


def test_deleted_entropy_gap_aligns_to_the_next_complete_mcu():
    """A byte deletion must be skipped at a clean 4:2:0 MCU boundary."""
    dc = build_huffman_table(b"\x00\x01\x01" + b"\x00" * 14 + b"\x00\x01")
    ac = build_huffman_table(b"\x10\x01" + b"\x00" * 15 + b"\x00")
    dc_lookup = {code.symbol: f"{code.code:0{code.bit_length}b}" for code in dc.codes}
    bits = ""
    block_categories = (0, 1, 0, 1, 0, 1) * 6
    values = iter((1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0))
    for category in block_categories:
        bits += dc_lookup[category]
        if category:
            bits += str(next(values))
        bits += "0"
    clean = bytes(
        int(bits[offset : offset + 8].ljust(8, "1"), 2)
        for offset in range(0, len(bits), 8)
    )

    deletion_offset = 3
    damaged = clean[:deletion_offset] + clean[deletion_offset + 2 :]
    candidates = _align_deleted_entropy_gap(
        damaged,
        failure_bit=deletion_offset * 8,
        tables={(0, 0): dc, (1, 0): ac, (0, 1): dc, (1, 1): ac},
        max_resume_bits=128,
    )

    assert candidates
    assert any(
        candidate.resume_bit == 38
        and candidate.skipped_bits == 14
        and candidate.resumed_mcus == 3
        and candidate.clean_end
        for candidate in candidates
    )


def test_hard_planning_fast_paths_a_complete_jpeg_missing_only_soi() -> None:
    damaged = baseline_jpeg(size=(32, 16), color=(31, 97, 151))[2:]

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=8)

    assert len(plans) == 1
    assert plans[0].name == "jpeg.exact_marker_repair"
    repaired = apply_patch_plan(damaged, plans[0])
    assert repaired == b"\xff\xd8" + damaged
    assert validate_jpeg_bytes(repaired).loadable is True


def test_verified_deleted_length_field_repair_precedes_expensive_prior_search(monkeypatch) -> None:
    damaged = _delete_four_segment_length_fields(baseline_jpeg(size=(64, 48)))

    def unexpected_prior_search(*args, **kwargs):
        raise AssertionError("structural recovery must be tried before prior enumeration")

    monkeypatch.setattr(jpeg_repair, "_prior_headerless_plans", unexpected_prior_search)
    monkeypatch.setattr(jpeg_repair, "_prior_headerless_prefix_plans", unexpected_prior_search)

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=8)

    assert plans[0].name == "jpeg.inferred_missing_segment_bytes_repair"
    assert validate_jpeg_bytes(apply_patch_plan(damaged, plans[0]), recovery_plan=plans[0]).loadable


def test_ratio_does_not_claim_unique_dimensions():
    candidates = recover_dimension_candidates(None, (4, 3), 1200, (2, 2), limit=3)

    assert 1 < len(candidates) <= 3
    assert len(set(candidates)) == len(candidates)


def test_dimension_candidate_limit_is_globally_capped_at_three():
    candidates = recover_dimension_candidates(None, None, 1200, (2, 2), limit=99)

    assert len(candidates) == 3


def test_dimension_candidates_are_ranked_by_exact_ratio_before_size_ties():
    candidates = recover_dimension_candidates(None, (4, 3), 1, (1, 1), limit=3)

    assert candidates[:2] == ((4, 3), (8, 6))


def test_oversubscribed_huffman_tree_is_rejected():
    payload = b"\x00" + b"\x03" + b"\x00" * 15 + b"\x00\x01\x02"

    try:
        build_huffman_table(payload)
    except ValueError as failure:
        assert str(failure) == "oversubscribed Huffman tree"
    else:
        raise AssertionError("oversubscribed Huffman tree was accepted")


def test_progressive_dc_refinement_round_trip_stuffs_ff_bytes():
    frame = _single_component_frame(width=64, height=8)
    scan = _dc_refinement_scan()
    final_grid = _dc_grid((1,) * 8, approximation=0)

    encoded = encode_scan_coefficients(final_grid, frame, scan, {}, None)
    decoded = decode_scan_coefficients(
        encoded,
        frame,
        scan,
        {},
        None,
        prior_grid=_dc_grid((0,) * 8, approximation=1),
    )

    assert encoded == b"\xff\x00"
    assert decoded.components[0].coefficients == final_grid.components[0].coefficients


def test_progressive_boundary_repair_keeps_exact_rgb_pixels(tmp_path):
    clean = baseline_jpeg(size=(31, 19), color=(22, 85, 143), progressive=True)
    damaged = clean[2:-2]

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
    repaired = apply_patch_plan(damaged, plans[0])
    clean_path = tmp_path / "clean.jpg"
    repaired_path = tmp_path / "repaired.jpg"
    clean_path.write_bytes(clean)
    repaired_path.write_bytes(repaired)

    from PIL import Image

    with Image.open(clean_path) as clean_image, Image.open(repaired_path) as repaired_image:
        assert repaired_image.convert("RGB").tobytes() == clean_image.convert("RGB").tobytes()


def test_loadable_basic_marker_repair_skips_coefficient_recovery(monkeypatch):
    clean = baseline_jpeg(size=(31, 19), color=(22, 85, 143), progressive=True)
    damaged = clean[2:-2]

    import recover_tool.formats.jpeg.coefficients as coefficients
    import recover_tool.formats.jpeg.validate as jpeg_validate

    def unexpected_decode(*args, **kwargs):
        raise AssertionError("loadable basic marker repair should not enter coefficient recovery")

    monkeypatch.setattr(coefficients, "decode_scan_coefficients", unexpected_decode)
    monkeypatch.setattr(
        jpeg_validate,
        "validate_jpeg_bytes",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("hard planning must not invoke Pillow-backed validation")
        ),
    )

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    assert [plan.name for plan in plans] == ["jpeg.exact_marker_repair"]


def test_unique_complete_jpeg_island_is_extracted_from_surrounding_garbage() -> None:
    clean = _pattern_jpeg(progressive=False)
    damaged = b"garbage-prefix" + clean + b"garbage-suffix"

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    plan = next(plan for plan in plans if plan.name == "jpeg.extract_unique_complete_island")
    repaired = apply_patch_plan(damaged, plan)
    assert repaired == clean
    assert validate_jpeg_bytes(repaired).loadable


def test_multiple_complete_jpeg_islands_are_not_extracted() -> None:
    clean = _pattern_jpeg(progressive=False)
    damaged = b"prefix" + clean + b"middle" + clean + b"suffix"

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    assert all(plan.name != "jpeg.extract_unique_complete_island" for plan in plans)


def test_truncated_jpeg_island_is_not_extracted() -> None:
    clean = _pattern_jpeg(progressive=False)
    damaged = b"prefix" + clean[:-2] + b"suffix"

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    assert all(plan.name != "jpeg.extract_unique_complete_island" for plan in plans)


def test_leading_soi_source_does_not_extract_an_embedded_jpeg_island() -> None:
    clean = _pattern_jpeg(progressive=False)
    damaged = b"\xff\xd8not-a-complete-outer-jpeg" + clean + b"suffix"

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    assert all(plan.name != "jpeg.extract_unique_complete_island" for plan in plans)


def test_preceding_malformed_soi_does_not_allow_an_embedded_jpeg_island() -> None:
    clean = _pattern_jpeg(progressive=False)
    damaged = b"garbage-prefix\xff\xd8malformed-outer" + clean + b"suffix"

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    assert all(plan.name != "jpeg.extract_unique_complete_island" for plan in plans)


def test_pdf_signature_after_a_garbage_prefix_does_not_allow_jpeg_extraction() -> None:
    clean = _pattern_jpeg(progressive=False)
    damaged = b"garbage-prefix%PDF-1.7\nstream\n" + clean + b"\nendstream"

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    assert all(plan.name != "jpeg.extract_unique_complete_island" for plan in plans)


def test_complete_jpeg_with_a_trailing_garbage_suffix_is_extracted() -> None:
    clean = _pattern_jpeg(progressive=False)
    damaged = clean + b"garbage-suffix"

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    plan = next(plan for plan in plans if plan.name == "jpeg.extract_unique_complete_island")
    assert apply_patch_plan(damaged, plan) == clean


def test_pdf_object_graph_without_a_header_does_not_allow_jpeg_extraction() -> None:
    clean = _pattern_jpeg(progressive=False)
    damaged = (
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R "
        b"/Resources << /XObject << /Im0 5 0 R >> >> >> endobj\n"
        b"4 0 obj << /Length 7 >> stream\n/Im0 Do\nendstream endobj\n"
        b"5 0 obj << /Type /XObject /Subtype /Image /Filter /DCTDecode /Length "
        + str(len(clean)).encode("ascii")
        + b" >> stream\n"
        + clean
        + b"\nendstream endobj\n"
    )

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    assert all(plan.name != "jpeg.extract_unique_complete_island" for plan in plans)


def test_complete_jpeg_before_a_truncated_island_is_not_extracted() -> None:
    clean = _pattern_jpeg(progressive=False)
    damaged = b"prefix" + clean + b"middle\xff\xd8truncated-island"

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    assert all(plan.name != "jpeg.extract_unique_complete_island" for plan in plans)


def test_complete_jpeg_before_a_malformed_eoi_terminated_island_is_not_extracted() -> None:
    clean = _pattern_jpeg(progressive=False)
    damaged = b"prefix" + clean + b"middle\xff\xd8truncated-island\xff\xd9"

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    assert all(plan.name != "jpeg.extract_unique_complete_island" for plan in plans)


def test_headerless_plan_deduplication_uses_executable_patch_bytes() -> None:
    operation = jpeg_repair.PatchOp(
        PatchOpKind.REPLACE,
        10,
        4,
        b"same-output",
        "test",
    )
    first = PatchPlan("first", (operation,), ("source-path-a",), 1.0, 0.5)
    duplicate = PatchPlan("duplicate", (operation,), ("source-path-b",), 2.0, 0.4)

    assert _deduplicate_patch_plans((first, duplicate)) == (first,)


def test_headerless_single_ac_dht_source_gets_a_baseline_candidate() -> None:
    damaged = next(
        path
        for path in __import__("pathlib").Path(".").rglob("*")
        if path.is_file()
        and path.parent.name == "damaged"
        and path.name == "46_20"
        and path.stat().st_size == 55669
    ).read_bytes()

    plans = _headerless_baseline_recovery_plans(
        damaged,
        parse_jpeg(damaged),
        limit=1,
    )

    assert plans
    assert plans[0].name == "jpeg.headerless_baseline_recovery"


def test_headerless_recovery_accepts_a_surviving_ac1_table() -> None:
    clean = _pattern_jpeg(progressive=False, size=(31, 19))
    structure = parse_jpeg(clean)
    frame_offset = structure.frames[0].offset
    entropy = structure.scans[0]
    ac0 = jpeg_repair._surviving_huffman_tables(structure)[(1, 0)]
    ac1_segment = jpeg_repair._serialize_segment(
        0xC4,
        b"\x11" + bytes(ac0.counts) + bytes(ac0.symbols),
    )
    assert ac1_segment is not None
    # The removed SOS may have selected table 1 for the Y component.  The
    # retained table has identical codewords to the original AC0 table, so
    # the entropy remains source-consistent under that deleted selection.
    damaged = clean[:frame_offset] + ac1_segment + clean[entropy.entropy_start : entropy.entropy_end] + b"\xff\xd9"

    plans = jpeg_repair._headerless_partial_grayscale_plans(
        damaged,
        parse_jpeg(damaged),
        limit=1,
    )

    assert plans
    repaired = apply_patch_plan(damaged, plans[0])
    assert validate_jpeg_bytes(repaired).loadable


def test_headerless_real_sample_uses_generic_ac_prior_when_ac0_is_missing() -> None:
    damaged = next(
        path
        for path in __import__("pathlib").Path(".").rglob("*")
        if path.is_file()
        and path.parent.name == "damaged"
        and path.name == "09_20"
    ).read_bytes()

    plans = jpeg_repair._headerless_partial_grayscale_plans(
        damaged,
        parse_jpeg(damaged),
        limit=1,
    )

    assert plans
    assert any("generic" in assumption for assumption in plans[0].assumptions)
    repaired = apply_patch_plan(damaged, plans[0])
    metrics = validate_jpeg_bytes(repaired).metrics
    assert validate_jpeg_bytes(repaired).loadable
    assert metrics["preserved_mcus"] > 0


def test_headerless_annex_k_420_recovery_publishes_a_source_decoded_rgb_strip() -> None:
    clean = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    dc0 = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if table.table_class == 0 and table.table_id == 0
    )
    payload = b"\x00" + bytes(dc0.counts) + bytes(dc0.symbols)
    dht = b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload
    damaged = clean[: structure.frames[0].offset] + dht + clean[scan.entropy_start : scan.entropy_end] + b"\xff\xd9"

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=4)

    plan = next(plan for plan in plans if plan.name == "jpeg.headerless_annex_k_420_recovery")
    repaired = apply_patch_plan(damaged, plan)
    assert validate_jpeg_bytes(repaired, recovery_plan=plan).loadable


def test_headerless_annex_k_rejects_conflicting_surviving_huffman_table(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A source DHT must rule out an incompatible Annex-K fallback."""
    clean = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    dc0 = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if table.table_class == 0 and table.table_id == 0
    )
    # Swapping two source-retained categories preserves DHT grammar but makes
    # the table incompatible with the Annex-K DC0 definition.
    symbols = list(dc0.symbols)
    symbols[0], symbols[1] = symbols[1], symbols[0]
    payload = b"\x00" + bytes(dc0.counts) + bytes(symbols)
    dht = b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload
    damaged = clean[: structure.frames[0].offset] + dht + clean[scan.entropy_start : scan.entropy_end] + b"\xff\xd9"

    def unexpected_decode(*args, **kwargs):
        raise AssertionError("Annex-K decoding must not run against a conflicting source DHT")

    monkeypatch.setattr(jpeg_coefficients, "decode_scan_coefficients", unexpected_decode)

    assert jpeg_repair._headerless_annex_k_420_plans(damaged, parse_jpeg(damaged)) == ()


def test_headerless_420_recovery_uses_surviving_y_dc0_with_annex_k_ac0() -> None:
    """A source-retained DC0 must constrain an otherwise headerless RGB scan."""
    clean = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    dc0 = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if table.table_class == 0 and table.table_id == 0
    )
    payload = b"\x00" + bytes(dc0.counts) + bytes(dc0.symbols)
    dht = b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload
    damaged = clean[: structure.frames[0].offset] + dht + clean[scan.entropy_start : scan.entropy_end] + b"\xff\xd9"

    plans = jpeg_repair._headerless_420_recovery_plans(damaged, parse_jpeg(damaged), limit=1)

    assert plans
    repaired = apply_patch_plan(damaged, plans[0])
    repaired_structure = parse_jpeg(repaired)
    assert repaired_structure.frames[0].component_ids == (1, 2, 3)
    assert validate_jpeg_bytes(repaired, recovery_plan=plans[0]).loadable


def test_headerless_420_recovery_uses_surviving_chroma_dc1_with_annex_k_tables() -> None:
    """A retained DC1 is equally valid source evidence for a lost RGB header."""
    clean = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    dc1 = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if table.table_class == 0 and table.table_id == 1
    )
    payload = b"\x01" + bytes(dc1.counts) + bytes(dc1.symbols)
    dht = b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload
    damaged = clean[: structure.frames[0].offset] + dht + clean[scan.entropy_start : scan.entropy_end] + b"\xff\xd9"

    plans = jpeg_repair._headerless_420_recovery_plans(
        damaged,
        parse_jpeg(damaged),
        limit=1,
        _dc0_role="chroma",
    )

    assert plans
    repaired = apply_patch_plan(damaged, plans[0])
    validation = validate_jpeg_bytes(
        repaired,
        recovery_plan=plans[0],
        damaged_source=damaged,
    )
    assert validation.loadable
    assert validation.metrics["decoded_mcus"] == 2
    assert validation.metrics["preserved_mcus"] == 2


def test_prior_headerless_prefix_publishes_only_complete_source_mcus() -> None:
    """A structural prior may decode a bounded source RGB prefix, never a tail."""
    from recover_tool.formats.jpeg.huffman_inference import (
        prepare_entropy_bits,
        scan_baseline_entropy_mcus,
    )
    from recover_tool.formats.jpeg.priors import _prior_from_bytes

    clean = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    scan = structure.scans[0]
    tables = jpeg_repair._active_scan_tables(structure, scan)
    assert tables is not None
    entropy = clean[scan.entropy_start : scan.entropy_end]
    # Select a byte cut immediately after one complete source MCU. The next
    # incomplete MCU proves that the recovery plan must terminate at the
    # recorded bit boundary rather than retain a speculative entropy suffix.
    cut = next(
        index
        for index in range(1, len(entropy))
        if (
            observed := scan_baseline_entropy_mcus(
                prepare_entropy_bits(entropy[:index]), frame, scan, tables
            )
        ).decoded_mcus == 1
        and not observed.clean_end
    )
    dc0 = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if table.table_class == 0 and table.table_id == 0
    )
    dht_payload = b"\x00" + bytes(dc0.counts) + bytes(dc0.symbols)
    dht = b"\xff\xc4" + (len(dht_payload) + 2).to_bytes(2, "big") + dht_payload
    damaged = clean[:frame.offset] + dht + entropy[:cut] + b"\xff\xd9"
    prior = _prior_from_bytes(clean)
    assert prior is not None

    plans = jpeg_repair._prior_headerless_prefix_plans(
        damaged,
        parse_jpeg(damaged),
        (prior,),
        limit=1,
    )

    assert len(plans) == 1
    assert "source_entropy_prefix_mcus=1" in plans[0].assumptions
    repaired = apply_patch_plan(damaged, plans[0])
    validation = validate_jpeg_bytes(
        repaired,
        recovery_plan=plans[0],
        damaged_source=damaged,
    )
    assert validation.loadable
    assert validation.metrics["source_entropy_bytes"] == len(entropy[:cut])
    assert 0.0 < validation.metrics["entropy_preservation"] < 1.0
    assert validation.content_yield < 1.0
    generated = generate_hard_jpeg_plans(
        damaged,
        parse_jpeg(damaged),
        max_candidates=1,
        jpeg_priors=(prior,),
    )
    assert generated[0].name == "jpeg.prior_header_prefix_recovery"


def test_prior_headerless_prefix_rejects_missing_ac_with_ambiguous_topologies() -> None:
    """DC-only evidence cannot choose between otherwise valid RGB headers.

    Without a surviving AC table, several quality-matched headers can parse
    the same short source prefix.  A syntactically loadable strip is not proof
    that any one of their coefficient meanings is the original one.
    """
    from recover_tool.formats.jpeg.huffman_inference import prepare_entropy_bits, scan_baseline_entropy_mcus
    from recover_tool.formats.jpeg.priors import _prior_from_bytes

    clean = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    scan = structure.scans[0]
    tables = jpeg_repair._active_scan_tables(structure, scan)
    assert tables is not None
    entropy = clean[scan.entropy_start : scan.entropy_end]
    cut = next(
        index
        for index in range(1, len(entropy))
        if (
            observed := scan_baseline_entropy_mcus(
                prepare_entropy_bits(entropy[:index]), frame, scan, tables
            )
        ).decoded_mcus == 1
        and not observed.clean_end
    )
    dc0 = tables[(0, 0)]
    dht_payload = b"\x00" + bytes(dc0.counts) + bytes(dc0.symbols)
    dht = b"\xff\xc4" + (len(dht_payload) + 2).to_bytes(2, "big") + dht_payload
    damaged = clean[:frame.offset] + dht + entropy[:cut] + b"\xff\xd9"
    first = _prior_from_bytes(clean)
    second = _prior_from_bytes(baseline_jpeg(size=(48, 16), color=(77, 13, 211)))
    assert first is not None and second is not None

    assert jpeg_repair._prior_headerless_prefix_plans(
        damaged,
        parse_jpeg(damaged),
        (first, second),
        limit=1,
    ) == ()


def test_prior_headerless_prefix_validates_a_later_coherent_table_candidate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A short screen must not hide the valid table after noisy candidates.

    Reintroducing the old 128-item full-validation cap makes this fail: the
    first 128 candidates have a deliberately inflated screen score but cannot
    decode the source entropy, while the 129th candidate is the only valid
    source decoder.
    """
    from recover_tool.formats.jpeg.huffman_inference import EntropyMcuScan
    import recover_tool.formats.jpeg.huffman_inference as huffman_inference
    from recover_tool.formats.jpeg.priors import JpegTableCandidate, _prior_from_bytes

    clean = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    scan = structure.scans[0]
    entropy = clean[scan.entropy_start : scan.entropy_end]
    tables = tuple(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
    )
    table_map = {(table.table_class, table.table_id): table for table in tables}
    cut = next(
        index
        for index in range(1, len(entropy))
        if (
            observed := huffman_inference.scan_baseline_entropy_mcus(
                huffman_inference.prepare_entropy_bits(entropy[:index]), frame, scan, table_map
            )
        ).decoded_mcus == 1
    )
    dc0 = table_map[(0, 0)]
    dht_payload = b"\x00" + bytes(dc0.counts) + bytes(dc0.symbols)
    dht = b"\xff\xc4" + (len(dht_payload) + 2).to_bytes(2, "big") + dht_payload
    damaged = clean[: frame.offset] + dht + entropy[:cut] + b"\xff\xd9"
    prior = _prior_from_bytes(clean)
    assert prior is not None

    # Swapping two AC symbols leaves a legal DHT but makes the real source
    # entropy undecodable.  It represents high-scoring false positives from a
    # structural prior library without fabricating any entropy bytes.
    ac0_index = next(index for index, table in enumerate(tables) if (table.table_class, table.table_id) == (1, 0))
    ac0 = tables[ac0_index]
    symbols = list(ac0.symbols)
    symbols[0], symbols[1] = symbols[1], symbols[0]
    wrong_tables = list(tables)
    wrong_tables[ac0_index] = build_huffman_table(bytes([0x10]) + bytes(ac0.counts) + bytes(symbols))
    wrong_candidates = tuple(
        JpegTableCandidate(replace(prior, record_id=f"noisy-{index}"), frame, scan, tuple(wrong_tables))
        for index in range(128)
    )
    correct = JpegTableCandidate(prior, frame, scan, tables)
    monkeypatch.setattr(
        jpeg_repair,
        "composite_headerless_jpeg_table_candidates",
        lambda *args, **kwargs: (*wrong_candidates, correct),
    )
    real_scan = huffman_inference.scan_baseline_entropy_mcus

    def screen_noisy_candidates(prepared, trial_frame, trial_scan, trial_tables, *, maximum_mcus=None):
        if trial_tables[(1, 0)] == wrong_tables[ac0_index]:
            # The first-stage value is intentionally a false lead.  The
            # implementation must still carry all coherent candidates into
            # source-entropy validation rather than treating this as proof.
            return EntropyMcuScan(64, False, 999)
        return real_scan(prepared, trial_frame, trial_scan, trial_tables, maximum_mcus=maximum_mcus)

    monkeypatch.setattr(huffman_inference, "scan_baseline_entropy_mcus", screen_noisy_candidates)

    plans = jpeg_repair._prior_headerless_prefix_plans(
        damaged,
        parse_jpeg(damaged),
        (prior,),
        limit=1,
    )

    assert len(plans) == 1
    assert "source_entropy_prefix_mcus=1" in plans[0].assumptions
    assert validate_jpeg_bytes(apply_patch_plan(damaged, plans[0]), recovery_plan=plans[0]).loadable


def test_prior_headerless_prefix_keeps_full_prior_mcu_rows_when_available() -> None:
    """A structural prior width must preserve raster order instead of flattening rows."""
    from io import BytesIO

    from PIL import Image

    from recover_tool.formats.jpeg.priors import _prior_from_bytes

    clean = baseline_jpeg(size=(32, 32), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    scan = structure.scans[0]
    entropy = clean[scan.entropy_start : scan.entropy_end]
    dc0 = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if (table.table_class, table.table_id) == (0, 0)
    )
    dht_payload = b"\x00" + bytes(dc0.counts) + bytes(dc0.symbols)
    dht = b"\xff\xc4" + (len(dht_payload) + 2).to_bytes(2, "big") + dht_payload
    # The appended zero is a bounded entropy failure after two complete source
    # rows.  The original geometry is supplied only by the structural prior.
    damaged = clean[: frame.offset] + dht + entropy + b"\x00\xff\xd9"
    prior = _prior_from_bytes(clean)
    assert prior is not None

    plans = jpeg_repair._prior_headerless_prefix_plans(
        damaged,
        parse_jpeg(damaged),
        (prior,),
        limit=2,
    )

    geometry = next(plan for plan in plans if plan.name == "jpeg.prior_header_geometry_prefix_recovery")
    with Image.open(BytesIO(apply_patch_plan(damaged, geometry))) as image:
        image.load()
        assert image.size == (32, 32)
    assert "source_entropy_prefix_mcus=4" in geometry.assumptions
    assert "prior_geometry_rows=2" in geometry.assumptions
    validation = validate_jpeg_bytes(apply_patch_plan(damaged, geometry), recovery_plan=geometry)
    assert validation.metrics["coordinate_preserving_prior_geometry"] == 1.0


def test_prior_headerless_full_validation_uses_bounded_candidate_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rejected full recovery must not exhaust an unbounded structural pool."""
    clean = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    scan = structure.scans[0]
    dc0 = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if table.table_class == 0 and table.table_id == 0
    )
    payload = b"\x00" + bytes(dc0.counts) + bytes(dc0.symbols)
    dht = b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload
    damaged = clean[:frame.offset] + dht + clean[scan.entropy_start : scan.entropy_end] + b"\xff\xd9"
    observed: dict[str, int] = {}

    def record_pool(*args, **kwargs):
        observed["max_candidates"] = kwargs["max_candidates"]
        return ()

    monkeypatch.setattr(jpeg_repair, "composite_headerless_jpeg_table_candidates", record_pool)

    assert jpeg_repair._prior_headerless_plans(damaged, parse_jpeg(damaged), (), limit=1) == ()
    assert observed["max_candidates"] <= 512


def test_explicit_prior_recovers_matching_headerless_entropy() -> None:
    from recover_tool.formats.jpeg.priors import _prior_from_bytes

    clean = baseline_jpeg(size=(16, 16))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    frame_offset = structure.frames[0].offset
    # Retain DQT and the original AC0 DHT, while removing topology and the
    # remaining DHT definitions exactly like the hard headerless family.
    ac_segment = next(segment for segment in structure.huffman_segments if b"\x10" in segment.payload)
    damaged = clean[:frame_offset] + clean[ac_segment.offset:ac_segment.end_offset] + clean[scan.entropy_start:scan.entropy_end] + b"\xff\xd9"
    prior = _prior_from_bytes(clean)

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=1, jpeg_priors=(prior,))

    assert plans
    assert plans[0].name == "jpeg.prior_header_recovery"


def test_explicit_prior_recovers_headerless_entropy_with_surviving_dc0() -> None:
    """A source-visible DC table is enough to select an exact prior header."""
    from recover_tool.formats.jpeg.priors import _prior_from_bytes

    clean = baseline_jpeg(size=(16, 16))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    frame_offset = structure.frames[0].offset
    dc0 = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if (table.table_class, table.table_id) == (0, 0)
    )
    payload = bytes([0]) + bytes(dc0.counts) + bytes(dc0.symbols)
    dc_segment = b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload
    damaged = clean[:frame_offset] + dc_segment + clean[scan.entropy_start:scan.entropy_end] + b"\xff\xd9"
    prior = _prior_from_bytes(clean)

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=1, jpeg_priors=(prior,))

    assert plans
    assert plans[0].name == "jpeg.prior_header_recovery"


def test_explicit_prior_rejects_a_header_when_entropy_only_decodes_a_prefix() -> None:
    """A loadable decoder prefix must not be presented as a full prior recovery."""
    from recover_tool.formats.jpeg.priors import _prior_from_bytes

    clean = baseline_jpeg(size=(32, 16))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    frame_offset = structure.frames[0].offset
    dc0 = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if (table.table_class, table.table_id) == (0, 0)
    )
    payload = bytes([0]) + bytes(dc0.counts) + bytes(dc0.symbols)
    dc_segment = b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload
    entropy = clean[scan.entropy_start:scan.entropy_end]
    damaged = clean[:frame_offset] + dc_segment + entropy[:-1] + b"\xff\xd9"
    prior = _prior_from_bytes(clean)

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=4, jpeg_priors=(prior,))

    assert not any(plan.name == "jpeg.prior_header_recovery" for plan in plans)


def test_explicit_prior_rejects_headerless_entropy_with_different_dc0() -> None:
    """A non-matching surviving table must not activate a structural prior."""
    from recover_tool.formats.jpeg.priors import _prior_from_bytes

    clean = baseline_jpeg(size=(16, 16))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    frame_offset = structure.frames[0].offset
    dc0 = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if (table.table_class, table.table_id) == (0, 0)
    )
    symbols = tuple(reversed(dc0.symbols))
    payload = bytes([0]) + bytes(dc0.counts) + bytes(symbols)
    dc_segment = b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload
    damaged = clean[:frame_offset] + dc_segment + clean[scan.entropy_start:scan.entropy_end] + b"\xff\xd9"
    prior = _prior_from_bytes(clean)

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=1, jpeg_priors=(prior,))

    assert not any(plan.name == "jpeg.prior_header_recovery" for plan in plans)


def test_headerless_recovery_combines_independent_prior_huffman_tables() -> None:
    from dataclasses import replace

    from recover_tool.formats.jpeg.priors import _header_with_huffman_tables, _prior_from_bytes

    clean = baseline_jpeg(size=(32, 32), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    original = tuple(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
    )
    base = _prior_from_bytes(clean)
    assert base is not None and len(original) == 4
    mutated = tuple(
        build_huffman_table(
            bytes([(table.table_class << 4) | table.table_id])
            + bytes(table.counts)
            + bytes((*table.symbols[1:], table.symbols[0]))
        )
        for table in original
    )
    priors = []
    for retained_index in range(4):
        tables = tuple(
            original[index] if index == retained_index else mutated[index]
            for index in range(4)
        )
        header = _header_with_huffman_tables(base, tables)
        assert header is not None and header != base.header
        priors.append(replace(base, header=header, record_id=f"piece-{retained_index}"))

    dc0 = original[0]
    dc0_payload = bytes([0]) + bytes(dc0.counts) + bytes(dc0.symbols)
    dc0_segment = b"\xff\xc4" + (len(dc0_payload) + 2).to_bytes(2, "big") + dc0_payload
    damaged = (
        clean[: structure.frames[0].offset]
        + dc0_segment
        + clean[scan.entropy_start : scan.entropy_end]
        + b"\xff\xd9"
    )

    plans = generate_hard_jpeg_plans(
        damaged,
        parse_jpeg(damaged),
        max_candidates=4,
        jpeg_priors=tuple(priors),
    )

    recovered = next(plan for plan in plans if plan.name == "jpeg.prior_header_recovery")
    assert "full_entropy_verified=1" in recovered.assumptions
    repaired = apply_patch_plan(damaged, recovered)
    from PIL import Image
    from io import BytesIO

    with Image.open(BytesIO(clean)) as expected, Image.open(BytesIO(repaired)) as actual:
        assert actual.convert("RGB").tobytes() == expected.convert("RGB").tobytes()



def test_explicit_progressive_content_prior_restores_delete_only_source(tmp_path) -> None:
    from io import BytesIO

    from PIL import Image

    from recover_tool.formats.jpeg.priors import build_jpeg_prior_index

    payload = BytesIO()
    Image.new("RGB", (32, 24), (17, 83, 149)).save(payload, format="JPEG", progressive=True)
    complete = payload.getvalue()
    structure = parse_jpeg(complete)
    sof = next(segment for segment in structure.segments if segment.marker == 0xC2)
    damaged = complete[: sof.offset] + complete[sof.end_offset :]
    library = tmp_path / "library"
    library.mkdir()
    (library / "same-source.jpg").write_bytes(complete)

    plans = generate_hard_jpeg_plans(
        damaged,
        parse_jpeg(damaged),
        max_candidates=1,
        jpeg_priors=build_jpeg_prior_index((library,)),
        allow_same_content_completion=True,
    )

    assert plans
    assert plans[0].name == "jpeg.prior_progressive_content_completion"


def test_progressive_content_prior_is_disabled_by_default(tmp_path) -> None:
    from io import BytesIO

    from PIL import Image

    from recover_tool.formats.jpeg.priors import build_jpeg_prior_index

    payload = BytesIO()
    Image.new("RGB", (32, 24), (17, 83, 149)).save(payload, format="JPEG", progressive=True)
    complete = payload.getvalue()
    structure = parse_jpeg(complete)
    sof = next(segment for segment in structure.segments if segment.marker == 0xC2)
    damaged = complete[: sof.offset] + complete[sof.end_offset :]
    library = tmp_path / "library"
    library.mkdir()
    (library / "same-source.jpg").write_bytes(complete)

    plans = generate_hard_jpeg_plans(
        damaged,
        parse_jpeg(damaged),
        max_candidates=4,
        jpeg_priors=build_jpeg_prior_index((library,)),
    )

    assert all(plan.name != "jpeg.prior_progressive_content_completion" for plan in plans)


def test_headerless_entropy_resync_search_publishes_only_source_verified_candidates() -> None:
    damaged = next(
        path
        for path in __import__("pathlib").Path(".").rglob("*")
        if path.is_file()
        and path.parent.name == "damaged"
        and path.name == "46_20"
        and path.stat().st_size == 55669
    ).read_bytes()

    plans = _headerless_entropy_resync_plans(
        damaged,
        parse_jpeg(damaged),
        limit=1,
    )

    assert plans
    assert plans[0].name == "jpeg.headerless_entropy_resync"
    assert any("synthetic" not in assumption.lower() for assumption in plans[0].assumptions)


def test_headerless_hard_planning_publishes_verified_420_candidates(monkeypatch) -> None:
    """A proven RGB MCU candidate must reach the executable plan list."""
    damaged = next(
        path
        for path in __import__("pathlib").Path(".").rglob("*")
        if path.is_file()
        and path.parent.name == "damaged"
        and path.name == "46_20"
        and path.stat().st_size == 55669
    ).read_bytes()
    sentinel = PatchPlan(
        "jpeg.headerless_420_recovery",
        (),
        ("verified_mcus=3", "synthetic_mcus=0"),
        1.0,
        1.0,
    )
    monkeypatch.setattr(jpeg_repair, "_headerless_420_recovery_plans", lambda *args, **kwargs: (sentinel,))

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=4)

    assert any(plan.name == sentinel.name for plan in plans)


def test_hard_planning_skips_pillow_dependent_missing_segment_search(monkeypatch):
    clean = baseline_jpeg(size=(31, 19), color=(22, 85, 143))

    monkeypatch.setattr(
        jpeg_repair,
        "_missing_segment_insertion_plans",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("hard planning must defer Pillow-dependent missing-segment search")
        ),
    )

    generate_hard_jpeg_plans(clean, parse_jpeg(clean))


def _ifd_entry(tag: int, field_type: int, value: int, *, endian: str) -> bytes:
    byte_order = "little" if endian == "II" else "big"
    encoded = value.to_bytes(2 if field_type == 3 else 4, byte_order)
    return (
        tag.to_bytes(2, byte_order)
        + field_type.to_bytes(2, byte_order)
        + (1).to_bytes(4, byte_order)
        + encoded.ljust(4, b"\x00")
    )


def _ifd0_exif_payload(*, endian: str, width: int, height: int, orientation: int) -> bytes:
    byte_order = "little" if endian == "II" else "big"
    entries = b"".join(
        (
            _ifd_entry(0x0100, 3, width, endian=endian),
            _ifd_entry(0x0101, 3, height, endian=endian),
            _ifd_entry(0x0112, 3, orientation, endian=endian),
        )
    )
    tiff = (
        endian.encode("ascii")
        + (42).to_bytes(2, byte_order)
        + (8).to_bytes(4, byte_order)
        + (3).to_bytes(2, byte_order)
        + entries
        + b"\x00\x00\x00\x00"
    )
    return b"Exif\x00\x00" + tiff


def test_exif_dimensions_are_parsed_without_pillow_and_orientation_is_applied():
    little = _parse_exif_app1(_ifd0_exif_payload(endian="II", width=640, height=480, orientation=1))
    big = _parse_exif_app1(_ifd0_exif_payload(endian="MM", width=640, height=480, orientation=6))

    assert little is not None and little.exact_pairs == ((640, 480),)
    assert big is not None and big.exact_pairs == ((480, 640),)


def test_baseline_coefficient_round_trip_preserves_exact_rgb_pixels(tmp_path):
    clean = baseline_jpeg(size=(31, 19), color=(30, 90, 151))
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    scan = structure.scans[0]
    tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        if segment.offset < scan.offset
        for table in parse_huffman_tables(segment.payload)
    }

    grid = decode_scan_coefficients(
        clean[scan.entropy_start : scan.entropy_end],
        frame,
        scan,
        tables,
        structure.restart_interval,
    )
    encoded = encode_scan_coefficients(grid, frame, scan, tables, structure.restart_interval)
    round_tripped = clean[: scan.entropy_start] + encoded + clean[scan.entropy_end :]
    clean_path = tmp_path / "baseline-clean.jpg"
    round_trip_path = tmp_path / "baseline-round-trip.jpg"
    clean_path.write_bytes(clean)
    round_trip_path.write_bytes(round_tripped)

    from PIL import Image

    with Image.open(clean_path) as clean_image, Image.open(round_trip_path) as round_trip_image:
        assert grid.scan_outcomes[-1].complete is True
        assert grid.scan_outcomes[-1].decoded_mcus == grid.scan_outcomes[-1].expected_mcus
        assert grid.scan_outcomes[-1].first_error_offset is None
        assert grid.scan_outcomes[-1].failure is None
        assert round_trip_image.convert("RGB").tobytes() == clean_image.convert("RGB").tobytes()


def test_progressive_scans_share_state_and_round_trip_exact_rgb_pixels(tmp_path):
    clean = _pattern_jpeg(progressive=True)
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    grid = None
    tables_by_scan = []
    for scan in structure.scans:
        tables = {
            (table.table_class, table.table_id): table
            for segment in structure.huffman_segments
            if segment.offset < scan.offset
            for table in parse_huffman_tables(segment.payload)
        }
        tables_by_scan.append(tables)
        grid = decode_scan_coefficients(
            clean[scan.entropy_start : scan.entropy_end],
            frame,
            scan,
            tables,
            structure.restart_interval,
            prior_grid=grid,
        )

    assert grid is not None
    round_tripped = clean
    for scan, tables in reversed(tuple(zip(structure.scans, tables_by_scan))):
        encoded = encode_scan_coefficients(grid, frame, scan, tables, structure.restart_interval)
        round_tripped = round_tripped[: scan.entropy_start] + encoded + round_tripped[scan.entropy_end :]
    clean_path = tmp_path / "progressive-clean.jpg"
    round_trip_path = tmp_path / "progressive-round-trip.jpg"
    clean_path.write_bytes(clean)
    round_trip_path.write_bytes(round_tripped)

    from PIL import Image

    with Image.open(clean_path) as clean_image, Image.open(round_trip_path) as round_trip_image:
        assert all(outcome.failure is None for outcome in grid.scan_outcomes)
        assert round_trip_image.convert("RGB").tobytes() == clean_image.convert("RGB").tobytes()


def test_dri_one_decode_never_copies_the_full_coefficient_grid(monkeypatch) -> None:
    clean = _pattern_jpeg(progressive=False, size=(64, 64), restart_marker_blocks=1)
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    scan = structure.scans[0]
    tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        if segment.offset < scan.offset
        for table in parse_huffman_tables(segment.payload)
    }
    real_thaw = jpeg_coefficients._thaw_grid

    class NoFullCopyList(list[int]):
        def copy(self):
            raise AssertionError("full coefficient-grid copy is forbidden")

    def bounded_thaw(frame, prior_grid):
        grid, mutable = real_thaw(frame, prior_grid)
        for component in mutable:
            component.values = NoFullCopyList(component.values)
        return grid, mutable

    monkeypatch.setattr(jpeg_coefficients, "_thaw_grid", bounded_thaw)

    grid = decode_scan_coefficients(
        clean[scan.entropy_start : scan.entropy_end],
        frame,
        scan,
        tables,
        structure.restart_interval,
    )

    assert grid.scan_outcomes[-1].complete is True
    assert grid.scan_outcomes[-1].synthetic_mcus == 0


def test_restart_alignment_large_marker_stream_is_linear() -> None:
    import time

    marker_count = 4000
    markers = tuple(0xD0 + (index & 7) for index in range(marker_count))
    started = time.monotonic()

    alignment = _restart_boundary_alignment(markers, marker_count + 1)

    assert time.monotonic() - started < 2.0
    assert alignment == tuple(range(marker_count))


def test_oversized_geometry_is_rejected_before_grid_materialization(monkeypatch) -> None:
    frame = _single_component_frame(width=65535, height=65535, marker=0xC0)
    scan = JpegScan(
        offset=0,
        end_offset=0,
        entropy_start=0,
        entropy_end=1,
        components=(JpegScanComponent(1, 0, 0),),
        spectral_start=0,
        spectral_end=63,
        successive_high=0,
        successive_low=0,
        frame_marker=0xC0,
        frame_component_ids=(1,),
        valid=True,
    )
    monkeypatch.setattr(
        jpeg_coefficients,
        "_thaw_grid",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("hostile geometry reached grid allocation")
        ),
    )

    with pytest.raises(ValueError, match="coefficient decode work budget exceeded"):
        decode_scan_coefficients(b"\x00", frame, scan, {}, None)


def test_restart_intervals_round_trip_and_recover_after_a_damaged_interval(tmp_path):
    clean = _pattern_jpeg(
        progressive=False,
        size=(64, 32),
        restart_marker_blocks=2,
    )
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    scan = structure.scans[0]
    tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        if segment.offset < scan.offset
        for table in parse_huffman_tables(segment.payload)
    }
    entropy = clean[scan.entropy_start : scan.entropy_end]
    first_restart = entropy.index(b"\xff\xd0")
    damaged_entropy = entropy[:2] + entropy[first_restart:]

    clean_grid = decode_scan_coefficients(entropy, frame, scan, tables, structure.restart_interval)
    damaged_grid = decode_scan_coefficients(
        damaged_entropy,
        frame,
        scan,
        tables,
        structure.restart_interval,
    )
    with pytest.raises(ValueError, match="unavailable MCU"):
        encode_scan_coefficients(
            damaged_grid,
            frame,
            scan,
            tables,
            structure.restart_interval,
        )
    assert clean_grid.scan_outcomes[-1].failure is None
    assert damaged_grid.scan_outcomes[-1].synthetic_mcus == 0
    assert damaged_grid.scan_outcomes[-1].preserved_mcus >= 2


def test_progressive_restart_sequences_wrap_without_losing_clean_intervals(tmp_path):
    clean = _pattern_jpeg(
        progressive=True,
        size=(64, 64),
        restart_marker_blocks=2,
    )
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    grid = None
    tables_by_scan = []
    for scan in structure.scans:
        tables = {
            (table.table_class, table.table_id): table
            for segment in structure.huffman_segments
            if segment.offset < scan.offset
            for table in parse_huffman_tables(segment.payload)
        }
        tables_by_scan.append(tables)
        grid = decode_scan_coefficients(
            clean[scan.entropy_start : scan.entropy_end],
            frame,
            scan,
            tables,
            structure.restart_interval,
            prior_grid=grid,
        )

    assert grid is not None
    round_tripped = clean
    for scan, tables in reversed(tuple(zip(structure.scans, tables_by_scan))):
        encoded = encode_scan_coefficients(grid, frame, scan, tables, structure.restart_interval)
        round_tripped = round_tripped[: scan.entropy_start] + encoded + round_tripped[scan.entropy_end :]
    clean_path = tmp_path / "restart-progressive-clean.jpg"
    round_trip_path = tmp_path / "restart-progressive-round-trip.jpg"
    clean_path.write_bytes(clean)
    round_trip_path.write_bytes(round_tripped)

    from PIL import Image

    with Image.open(clean_path) as clean_image, Image.open(round_trip_path) as round_trip_image:
        assert all(outcome.failure is None for outcome in grid.scan_outcomes)
        assert round_trip_image.convert("RGB").tobytes() == clean_image.convert("RGB").tobytes()


def test_restart_marker_fill_bytes_are_not_consumed_as_entropy():
    clean = _pattern_jpeg(
        progressive=False,
        size=(64, 32),
        restart_marker_blocks=2,
    )
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    scan = structure.scans[0]
    tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        if segment.offset < scan.offset
        for table in parse_huffman_tables(segment.payload)
    }
    entropy = clean[scan.entropy_start : scan.entropy_end]
    filled = entropy.replace(b"\xff\xd0", b"\xff\xff\xd0", 1)

    grid = decode_scan_coefficients(filled, frame, scan, tables, structure.restart_interval)

    assert grid.scan_outcomes[-1].failure is None
    assert grid.scan_outcomes[-1].preserved_mcus == grid.scan_outcomes[-1].expected_mcus


def test_missing_restart_boundary_discards_spanning_chunk_but_resumes_later_intervals():
    clean = _pattern_jpeg(
        progressive=False,
        size=(64, 32),
        restart_marker_blocks=2,
    )
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    scan = structure.scans[0]
    tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        if segment.offset < scan.offset
        for table in parse_huffman_tables(segment.payload)
    }
    entropy = clean[scan.entropy_start : scan.entropy_end]
    missing_first_boundary = entropy.replace(b"\xff\xd0", b"", 1)

    grid = decode_scan_coefficients(
        missing_first_boundary,
        frame,
        scan,
        tables,
        structure.restart_interval,
    )
    outcome = grid.scan_outcomes[-1]

    assert outcome.synthetic_mcus == 0
    assert outcome.preserved_mcus == 4
    assert outcome.intervals[-1].disposition == "preserved"


def test_without_restart_markers_only_complete_mcu_prefix_is_preserved():
    clean = _pattern_jpeg(progressive=False, size=(64, 32))
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    scan = structure.scans[0]
    tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        if segment.offset < scan.offset
        for table in parse_huffman_tables(segment.payload)
    }
    entropy = clean[scan.entropy_start : scan.entropy_end]

    grid = decode_scan_coefficients(entropy[: len(entropy) // 2], frame, scan, tables, None)
    outcome = grid.scan_outcomes[-1]

    assert 0 < outcome.preserved_mcus < outcome.expected_mcus
    assert outcome.decoded_mcus == outcome.preserved_mcus
    assert outcome.synthetic_mcus == 0
    assert outcome.clean_end is False
    assert outcome.complete is False
    assert outcome.first_error_offset is not None


def test_huffman_recovery_preserves_entropy_without_recompression(monkeypatch):
    clean = _pattern_jpeg(progressive=False, size=(64, 32))
    structure = parse_jpeg(clean)
    damaged = clean
    for segment in reversed(structure.huffman_segments):
        damaged = damaged[: segment.offset] + damaged[segment.end_offset :]
    damaged_structure = parse_jpeg(damaged)
    damaged_scan = damaged_structure.scans[0]
    source_entropy = damaged[damaged_scan.entropy_start : damaged_scan.entropy_end]

    import PIL.Image
    import recover_tool.formats.jpeg.coefficients as coefficients

    monkeypatch.setattr(PIL.Image, "open", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("Pillow must not run")))
    monkeypatch.setattr(
        coefficients,
        "encode_scan_coefficients",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("entropy must not be recompressed")),
    )
    plans = generate_hard_jpeg_plans(damaged, damaged_structure)

    hard = next(plan for plan in plans if plan.name == "jpeg.coefficient_recovery")
    repaired = apply_patch_plan(damaged, hard)
    repaired_scan = parse_jpeg(repaired).scans[0]

    assert all(operation.kind is not PatchOpKind.REPLACE for operation in hard.operations)
    assert repaired[repaired_scan.entropy_start : repaired_scan.entropy_end] == source_entropy
    assert hard.source_preservation > 0.0


def test_hard_plan_restores_invalid_sof_dimensions_from_exact_exif(tmp_path):
    clean = _pattern_jpeg(progressive=False, size=(64, 32))
    exif = _ifd0_exif_payload(endian="II", width=64, height=32, orientation=1)
    app1 = b"\xff\xe1" + (len(exif) + 2).to_bytes(2, "big") + exif
    with_exif = clean[:2] + app1 + clean[2:]
    frame = parse_jpeg(with_exif).frames[0]
    damaged = with_exif[: frame.offset + 5] + b"\x00\x00\x00\x00" + with_exif[frame.offset + 9 :]

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
    hard = next(plan for plan in plans if plan.name == "jpeg.coefficient_recovery")
    repaired = apply_patch_plan(damaged, hard)
    repaired_path = tmp_path / "exif-dimensions.jpg"
    repaired_path.write_bytes(repaired)

    from PIL import Image

    with Image.open(repaired_path) as image:
        image.load()
        assert image.size == (64, 32)
    assert any("Exif dimensions" in assumption for assumption in hard.assumptions)


def test_hard_plan_clones_a_surviving_equivalent_huffman_table(tmp_path):
    clean = _pattern_jpeg(progressive=False, size=(64, 32))
    structure = parse_jpeg(clean)
    original_dht = structure.huffman_segments[0]
    duplicate_payload = b"".join(
        bytes([(table.table_class << 4) | 2]) + bytes(table.counts) + bytes(table.symbols)
        for table in parse_huffman_tables(original_dht.payload)
        if table.table_id == 0
    )
    duplicate_segment = b"\xff\xc4" + (len(duplicate_payload) + 2).to_bytes(2, "big") + duplicate_payload
    damaged = clean[: original_dht.offset] + duplicate_segment + clean[original_dht.end_offset :]

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
    hard = next(plan for plan in plans if plan.name == "jpeg.coefficient_recovery")
    repaired = apply_patch_plan(damaged, hard)
    repaired_path = tmp_path / "cloned-dht.jpg"
    clean_path = tmp_path / "clean.jpg"
    repaired_path.write_bytes(repaired)
    clean_path.write_bytes(clean)

    from PIL import Image

    with Image.open(clean_path) as clean_image, Image.open(repaired_path) as repaired_image:
        assert repaired_image.convert("RGB").tobytes() == clean_image.convert("RGB").tobytes()
    assert any(operation.offset == parse_jpeg(damaged).scans[0].offset for operation in hard.operations)


def test_in_memory_validation_uses_the_same_strict_decode_contract():
    valid = validate_jpeg_bytes(_pattern_jpeg(progressive=True))
    invalid = validate_jpeg_bytes(b"\xff\xd8")

    assert valid.loadable is True
    assert valid.metrics["decoded_pixels"] > 0
    assert invalid.loadable is False
    assert invalid.metrics["warning_count"] == len(invalid.warnings)


def test_partial_entropy_decode_cannot_displace_bounded_structural_candidates(monkeypatch):
    clean = _pattern_jpeg(progressive=False, size=(64, 32))
    scan = parse_jpeg(clean).scans[0]
    damaged = clean[: scan.entropy_start + 8] + clean[scan.entropy_end :]
    structural = tuple(
        PatchPlan(f"structural-{index}", (), (), 0.0, 1.0)
        for index in range(3)
    )
    monkeypatch.setattr(jpeg_repair, "generate_jpeg_plans", lambda *args, **kwargs: structural)

    plans = jpeg_repair.generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=3)

    assert plans == structural
    assert all(plan.name != "jpeg.coefficient_recovery" for plan in plans)


def test_dht_recovery_searches_beyond_a_structurally_valid_but_failing_candidate(tmp_path):
    clean = _pattern_jpeg(progressive=False, size=(64, 32))
    structure = parse_jpeg(clean)
    dht_segment = structure.huffman_segments[0]
    source_tables = parse_huffman_tables(dht_segment.payload)
    dc_zero = next(table for table in source_tables if table.table_class == 0 and table.table_id == 0)
    failing_candidate = b"\x02\x01" + b"\x00" * 15 + b"\x00"
    equivalent_candidate = bytes([0x03]) + bytes(dc_zero.counts) + bytes(dc_zero.symbols)
    remaining = b"".join(
        bytes([(table.table_class << 4) | table.table_id])
        + bytes(table.counts)
        + bytes(table.symbols)
        for table in source_tables
        if not (table.table_class == 0 and table.table_id == 0)
    )
    replacement_payload = failing_candidate + equivalent_candidate + remaining
    replacement = b"\xff\xc4" + (len(replacement_payload) + 2).to_bytes(2, "big") + replacement_payload
    damaged = clean[: dht_segment.offset] + replacement + clean[dht_segment.end_offset :]

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
    hard = next(plan for plan in plans if plan.name == "jpeg.coefficient_recovery")
    repaired = apply_patch_plan(damaged, hard)
    repaired_path = tmp_path / "dht-search.jpg"
    clean_path = tmp_path / "clean.jpg"
    repaired_path.write_bytes(repaired)
    clean_path.write_bytes(clean)

    from PIL import Image

    with Image.open(clean_path) as clean_image, Image.open(repaired_path) as repaired_image:
        assert repaired_image.convert("RGB").tobytes() == clean_image.convert("RGB").tobytes()


def test_annex_k_tables_are_the_last_validated_fallback_when_dht_is_fully_missing(tmp_path):
    clean = baseline_jpeg(size=(32, 24), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    damaged = clean
    for segment in reversed(structure.huffman_segments):
        damaged = damaged[: segment.offset] + damaged[segment.end_offset :]

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
    hard = next(plan for plan in plans if plan.name == "jpeg.coefficient_recovery")
    repaired = apply_patch_plan(damaged, hard)
    repaired_path = tmp_path / "annex-k.jpg"
    clean_path = tmp_path / "clean.jpg"
    repaired_path.write_bytes(repaired)
    clean_path.write_bytes(clean)

    from PIL import Image

    with Image.open(clean_path) as clean_image, Image.open(repaired_path) as repaired_image:
        assert repaired_image.convert("RGB").tobytes() == clean_image.convert("RGB").tobytes()
    assert any("Annex K" in assumption for assumption in hard.assumptions)


def test_annex_k_is_rejected_when_it_only_decodes_an_entropy_prefix() -> None:
    clean = baseline_jpeg(size=(64, 32), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    damaged = clean
    for segment in reversed(structure.huffman_segments):
        damaged = damaged[: segment.offset] + damaged[segment.end_offset :]
    scan = parse_jpeg(damaged).scans[0]
    midpoint = scan.entropy_start + (scan.entropy_end - scan.entropy_start) // 2
    damaged = damaged[:midpoint] + damaged[scan.entropy_end :]

    damaged_structure = parse_jpeg(damaged)
    configurations = jpeg_repair.select_huffman_configurations(
        damaged_structure,
        damaged_structure.scans[0],
        damaged_structure.frames[0],
    )
    plans = generate_hard_jpeg_plans(damaged, damaged_structure)

    assert configurations == ()
    assert all(plan.name != "jpeg.coefficient_recovery" for plan in plans)


def test_clean_annex_k_candidate_beats_partial_same_key_survivor(tmp_path):
    clean = baseline_jpeg(size=(32, 24), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    source_tables = tuple(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
    )
    failing_same_key = b"\x00\x01" + b"\x00" * 15 + b"\x00"
    surviving_payload = b"".join(
        bytes([(table.table_class << 4) | table.table_id])
        + bytes(table.counts)
        + bytes(table.symbols)
        for table in source_tables
        if (table.table_class, table.table_id) != (0, 0)
    )
    surviving_segment = (
        b"\xff\xc4"
        + (len(surviving_payload) + 2).to_bytes(2, "big")
        + surviving_payload
    )
    damaged = clean
    for segment in reversed(structure.huffman_segments):
        damaged = damaged[: segment.offset] + damaged[segment.end_offset :]
    damaged_structure = parse_jpeg(damaged)
    damaged_scan = damaged_structure.scans[0]
    damaged = (
        damaged[: damaged_scan.offset]
        + surviving_segment
        + damaged[damaged_scan.offset : -2]
        + b"\xff\xc4\x00\x14"
        + failing_same_key
        + damaged[-2:]
    )

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
    hard = next(plan for plan in plans if plan.name == "jpeg.coefficient_recovery")
    repaired = apply_patch_plan(damaged, hard)
    repaired_path = tmp_path / "annex-over-partial.jpg"
    clean_path = tmp_path / "clean.jpg"
    repaired_path.write_bytes(repaired)
    clean_path.write_bytes(clean)

    from PIL import Image

    with Image.open(clean_path) as clean_image, Image.open(repaired_path) as repaired_image:
        assert repaired_image.convert("RGB").tobytes() == clean_image.convert("RGB").tobytes()
    assert any("Annex K" in assumption for assumption in hard.assumptions)


def test_future_same_key_dht_cannot_outrank_deterministic_annex_k_fallback():
    clean = baseline_jpeg(size=(32, 24), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    source_tables = tuple(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
    )
    dc_zero = next(
        table
        for table in source_tables
        if (table.table_class, table.table_id) == (0, 0)
    )
    replacement_payload = b"".join(
        bytes([(table.table_class << 4) | table.table_id])
        + bytes(table.counts)
        + bytes(table.symbols)
        for table in source_tables
        if (table.table_class, table.table_id) != (0, 0)
    )
    replacement = b"\xff\xc4" + (len(replacement_payload) + 2).to_bytes(2, "big") + replacement_payload
    damaged = clean
    for segment in reversed(structure.huffman_segments):
        damaged = damaged[: segment.offset] + damaged[segment.end_offset :]
    damaged_scan = parse_jpeg(damaged).scans[0]
    damaged = damaged[: damaged_scan.offset] + replacement + damaged[damaged_scan.offset : -2]
    same_key = bytes([0x00]) + bytes(dc_zero.counts) + bytes(dc_zero.symbols)
    damaged += b"\xff\xc4" + (len(same_key) + 2).to_bytes(2, "big") + same_key + b"\xff\xd9"

    first = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
    second = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
    first_hard = next(plan for plan in first if plan.name == "jpeg.coefficient_recovery")
    second_hard = next(plan for plan in second if plan.name == "jpeg.coefficient_recovery")

    assert first_hard == second_hard
    assert any("Annex K" in assumption for assumption in first_hard.assumptions)
    assert all("same-key" not in assumption for assumption in first_hard.assumptions)


def test_dht_invention_emits_no_candidate_when_every_combination_fails():
    clean = baseline_jpeg(size=(32, 24), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    damaged = clean
    for segment in reversed(structure.huffman_segments):
        damaged = damaged[: segment.offset] + damaged[segment.end_offset :]
    scan = parse_jpeg(damaged).scans[0]
    damaged = damaged[: scan.entropy_start + 1] + damaged[scan.entropy_end :]

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    assert all(plan.name != "jpeg.coefficient_recovery" for plan in plans)


def _exif_payload_with_thumbnail(
    *,
    width: int,
    height: int,
    thumbnail: bytes,
) -> bytes:
    byte_order = "little"
    ifd0_entries = b"".join(
        (
            _ifd_entry(0x0100, 3, width, endian="II"),
            _ifd_entry(0x0101, 3, height, endian="II"),
            _ifd_entry(0x0112, 3, 1, endian="II"),
        )
    )
    ifd1_offset = 8 + 2 + len(ifd0_entries) + 4
    thumbnail_offset = ifd1_offset + 2 + 2 * 12 + 4
    ifd1_entries = b"".join(
        (
            _ifd_entry(0x0201, 4, thumbnail_offset, endian="II"),
            _ifd_entry(0x0202, 4, len(thumbnail), endian="II"),
        )
    )
    tiff = (
        b"II"
        + (42).to_bytes(2, byte_order)
        + (8).to_bytes(4, byte_order)
        + (3).to_bytes(2, byte_order)
        + ifd0_entries
        + ifd1_offset.to_bytes(4, byte_order)
        + (2).to_bytes(2, byte_order)
        + ifd1_entries
        + b"\x00\x00\x00\x00"
        + thumbnail
    )
    return b"Exif\x00\x00" + tiff


def _with_exif_dimensions(
    source: bytes,
    *,
    width: int,
    height: int,
    thumbnail: bytes | None = None,
) -> bytes:
    payload = (
        _exif_payload_with_thumbnail(width=width, height=height, thumbnail=thumbnail)
        if thumbnail is not None
        else _ifd0_exif_payload(endian="II", width=width, height=height, orientation=1)
    )
    app1 = b"\xff\xe1" + (len(payload) + 2).to_bytes(2, "big") + payload
    return source[:2] + app1 + source[2:]


def test_missing_sof_dht_sos_has_a_bounded_reparsed_topology() -> None:
    thumbnail = baseline_jpeg(size=(16, 8))
    clean = _with_exif_dimensions(
        baseline_jpeg(size=(64, 32)), width=64, height=32, thumbnail=thumbnail
    )
    damaged = _delete_segments(clean, markers=(0xC0, 0xDA))

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    assert 1 <= len(plans) <= 3
    repaired = apply_patch_plan(damaged, plans[0])
    reparsed = parse_jpeg(repaired)
    assert any(frame.valid for frame in reparsed.frames)
    assert any(scan.valid for scan in reparsed.scans)


def test_exact_exif_dimensions_outrank_bounded_mcu_candidates() -> None:
    clean = _with_exif_dimensions(
        baseline_jpeg(size=(32, 16)),
        width=32,
        height=16,
        thumbnail=baseline_jpeg(size=(16, 9)),
    )
    source = _delete_segments(clean, markers=(0xC0,))
    structure = parse_jpeg(source)
    scan = structure.scans[0]
    entropy = JpegEntropyRegion(scan.entropy_start, scan.entropy_end, (), 0xD9)
    metadata = _parse_exif_app1(next(segment.payload for segment in structure.segments if segment.marker == 0xE1))

    evidence = jpeg_repair.recover_dimension_evidence(source, structure, entropy, limit=99)

    assert metadata is not None and metadata.thumbnail_ratio == (16, 9)
    assert len(evidence) <= 3
    assert evidence[0].source == "exif_exact"
    assert (evidence[0].width, evidence[0].height) == (32, 16)


def test_surviving_sof_dimensions_outrank_conflicting_exif() -> None:
    source = _with_exif_dimensions(
        baseline_jpeg(size=(64, 32)),
        width=128,
        height=32,
    )
    structure = parse_jpeg(source)
    scan = structure.scans[0]
    entropy = JpegEntropyRegion(scan.entropy_start, scan.entropy_end, (), 0xD9)

    evidence = jpeg_repair.recover_dimension_evidence(source, structure, entropy, limit=99)

    assert evidence[0].source == "sof_exact"
    assert (evidence[0].width, evidence[0].height) == (64, 32)


def test_topology_planning_stays_bounded_and_deterministic_for_large_limit() -> None:
    thumbnail = baseline_jpeg(size=(16, 8))
    clean = _with_exif_dimensions(
        baseline_jpeg(size=(64, 32)), width=64, height=32, thumbnail=thumbnail
    )
    damaged = _delete_segments(clean, markers=(0xC0, 0xDA))

    first = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=99)
    second = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=99)

    assert 1 <= len(first) <= 3
    assert first == second


def test_topology_rejects_exif_dimensions_incompatible_with_entropy_mcus() -> None:
    thumbnail = baseline_jpeg(size=(16, 8))
    clean = _with_exif_dimensions(
        baseline_jpeg(size=(64, 32)), width=128, height=32, thumbnail=thumbnail
    )
    damaged = _delete_segments(clean, markers=(0xC0, 0xDA))

    topologies = jpeg_repair.recover_header_topologies(damaged, parse_jpeg(damaged), limit=99)

    assert topologies == ()


def test_topology_rejects_fully_missing_dht() -> None:
    thumbnail = baseline_jpeg(size=(16, 8))
    clean = _with_exif_dimensions(
        baseline_jpeg(size=(64, 32)), width=64, height=32, thumbnail=thumbnail
    )
    damaged = _delete_segments(clean, markers=(0xC0, 0xC4, 0xDA))

    assert jpeg_repair.recover_header_topologies(damaged, parse_jpeg(damaged), limit=99) == ()


def test_topology_rejects_dht_definitions_after_raw_entropy() -> None:
    thumbnail = baseline_jpeg(size=(16, 8))
    clean = _with_exif_dimensions(
        baseline_jpeg(size=(64, 32)), width=64, height=32, thumbnail=thumbnail
    )
    clean_structure = parse_jpeg(clean)
    dht_bytes = b"".join(
        clean[segment.offset : segment.end_offset]
        for segment in clean_structure.huffman_segments
    )
    headerless = _delete_segments(clean, markers=(0xC0, 0xC4, 0xDA))
    damaged = headerless[:-2] + dht_bytes + headerless[-2:]
    structure = parse_jpeg(damaged)
    entropy = find_entropy_regions(damaged)[0]

    assert structure.huffman_segments
    assert all(segment.offset >= entropy.end for segment in structure.huffman_segments)
    assert jpeg_repair.recover_header_topologies(damaged, structure, limit=99) == ()


def test_dimension_evidence_rejects_frame_layout_after_raw_entropy() -> None:
    clean = _with_exif_dimensions(
        baseline_jpeg(size=(64, 32)),
        width=64,
        height=32,
    )
    clean_structure = parse_jpeg(clean)
    frame_segment = next(segment for segment in clean_structure.segments if segment.marker == 0xC0)
    frame_bytes = clean[frame_segment.offset : frame_segment.end_offset]
    headerless = _delete_segments(clean, markers=(0xC0, 0xDA))
    damaged = headerless[:-2] + frame_bytes + headerless[-2:]
    structure = parse_jpeg(damaged)
    entropy = find_entropy_regions(damaged)[0]

    assert structure.frames and structure.frames[0].offset >= entropy.end
    assert jpeg_repair.recover_dimension_evidence(damaged, structure, entropy, limit=99) == ()


def test_topology_rejects_component_selector_mismatch() -> None:
    frame = JpegFrame(
        0xC0,
        0,
        8,
        16,
        16,
        (JpegFrameComponent(1, 1, 1, 0),),
        True,
    )
    scan = JpegScan(
        0,
        0,
        0,
        16,
        (JpegScanComponent(2, 0, 0),),
        0,
        63,
        0,
        0,
        0xC0,
        (1,),
        True,
    )
    topology = JpegHeaderTopology(
        0,
        frame,
        scan,
        JpegEntropyRegion(0, 16, (), 0xD9),
        JpegDimensionEvidence(16, 16, "exif_exact", 1),
        (),
    )

    assert jpeg_repair.build_topology_operations(topology, {}) == ()


def test_same_selector_dht_survivor_precedes_compatible_selector() -> None:
    clean = baseline_jpeg(size=(32, 16))
    clean_structure = parse_jpeg(clean)
    clean_scan = clean_structure.scans[0]
    same_selector = next(
        table
        for segment in clean_structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if (table.table_class, table.table_id) == (0, clean_scan.components[0].dc_table_id)
    )
    compatible_payload = (
        bytes([(same_selector.table_class << 4) | 2])
        + bytes(same_selector.counts)
        + bytes(same_selector.symbols)
    )
    compatible_segment = b"\xff\xc4" + (len(compatible_payload) + 2).to_bytes(2, "big") + compatible_payload
    source = clean[: clean_scan.offset] + compatible_segment + clean[clean_scan.offset :]
    structure = parse_jpeg(source)
    frame = structure.frames[0]
    scan = structure.scans[0]
    compatible_selector = next(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if (table.table_class, table.table_id) == (0, 2)
    )

    configurations = jpeg_repair.select_huffman_configurations(structure, scan, frame)

    assert compatible_selector != same_selector
    assert configurations[0][(0, scan.components[0].dc_table_id)] == same_selector


def test_superseded_exact_dht_definition_is_not_a_recovery_candidate() -> None:
    clean = baseline_jpeg(size=(32, 16))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    bad_definition = b"\x00\x01" + b"\x00" * 15 + b"\x00"
    bad_segment = b"\xff\xc4\x00\x14" + bad_definition
    source = clean[: scan.offset] + bad_segment + clean[scan.offset :]
    damaged_structure = parse_jpeg(source)
    trial_frame = replace(damaged_structure.frames[0], marker=0xC1)
    trial_scan = replace(damaged_structure.scans[0], frame_marker=0xC1)

    configurations = jpeg_repair.select_huffman_configurations(
        damaged_structure,
        trial_scan,
        trial_frame,
    )

    assert configurations == ()


def test_future_exact_dht_definition_is_not_a_recovery_candidate() -> None:
    clean = baseline_jpeg(size=(32, 16))
    structure = parse_jpeg(clean)
    dht_bytes = b"".join(
        clean[segment.offset : segment.end_offset]
        for segment in structure.huffman_segments
    )
    source = clean
    for segment in reversed(structure.huffman_segments):
        source = source[: segment.offset] + source[segment.end_offset :]
    source = source[:-2] + dht_bytes + source[-2:]
    damaged_structure = parse_jpeg(source)
    trial_frame = replace(damaged_structure.frames[0], marker=0xC1)
    trial_scan = replace(damaged_structure.scans[0], frame_marker=0xC1)

    configurations = jpeg_repair.select_huffman_configurations(
        damaged_structure,
        trial_scan,
        trial_frame,
    )

    assert configurations == ()


def test_compatible_selector_requires_prior_scan_mapping_evidence() -> None:
    clean = baseline_jpeg(size=(32, 16))
    structure = parse_jpeg(clean)
    original_dht = structure.huffman_segments[0]
    remapped_payload = b"".join(
        bytes(((table.table_class << 4) | 2,))
        + bytes(table.counts)
        + bytes(table.symbols)
        for table in parse_huffman_tables(original_dht.payload)
    )
    remapped_segment = (
        b"\xff\xc4"
        + (len(remapped_payload) + 2).to_bytes(2, "big")
        + remapped_payload
    )
    source = clean[: original_dht.offset] + remapped_segment + clean[original_dht.end_offset :]
    damaged_structure = parse_jpeg(source)
    trial_frame = replace(damaged_structure.frames[0], marker=0xC1)
    trial_scan = replace(damaged_structure.scans[0], frame_marker=0xC1)

    assert jpeg_repair.select_huffman_configurations(
        damaged_structure,
        trial_scan,
        trial_frame,
    ) == ()

    prior_component = replace(trial_scan.components[0], dc_table_id=2, ac_table_id=2)
    prior_scan = replace(
        trial_scan,
        offset=trial_scan.offset - 1,
        end_offset=trial_scan.offset - 1,
        entropy_start=0,
        entropy_end=0,
        components=(prior_component,),
    )
    evidenced_structure = replace(damaged_structure, scans=(prior_scan, trial_scan))

    configurations = jpeg_repair.select_huffman_configurations(
        evidenced_structure,
        trial_scan,
        trial_frame,
    )

    assert configurations


def test_topology_planning_never_uses_pillow(monkeypatch) -> None:
    thumbnail = baseline_jpeg(size=(16, 8))
    clean = _with_exif_dimensions(
        baseline_jpeg(size=(64, 32)), width=64, height=32, thumbnail=thumbnail
    )
    damaged = _delete_segments(clean, markers=(0xC0, 0xDA))

    import PIL.Image

    monkeypatch.setattr(
        PIL.Image,
        "open",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("Pillow must not run")),
    )
    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    assert plans


def test_restart_recovery_retains_a_later_verified_interval_without_synthesis() -> None:
    clean = _pattern_jpeg(progressive=False, size=(64, 32), restart_marker_blocks=2)
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    scan = structure.scans[0]
    tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        if segment.offset < scan.offset
        for table in parse_huffman_tables(segment.payload)
    }
    entropy = clean[scan.entropy_start : scan.entropy_end]
    first_boundary = entropy.index(b"\xff\xd0")
    second_boundary = entropy.index(b"\xff\xd1")
    damaged_entropy = entropy[: first_boundary + 2] + entropy[second_boundary:]

    grid = decode_scan_coefficients(damaged_entropy, frame, scan, tables, structure.restart_interval)
    outcome = grid.scan_outcomes[-1]

    assert outcome.intervals[-1].disposition == "preserved"
    assert outcome.synthetic_mcus == 0


def test_no_restart_entropy_deletion_never_claims_a_synthetic_trailing_suffix() -> None:
    clean = _pattern_jpeg(progressive=False, size=(64, 32))
    scan = parse_jpeg(clean).scans[0]
    start = scan.entropy_start + (scan.entropy_end - scan.entropy_start) // 3
    damaged = clean[:start] + clean[start + 8 :]

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    assert all(
        not any("synthetic" in assumption.lower() for assumption in plan.assumptions)
        for plan in plans
    )
    assert all(
        plan.name != "jpeg.coefficient_recovery" or "coefficient_prefix_crop" in plan.assumptions
        for plan in plans
    )


def test_restart_recovery_resumes_after_next_verified_rst_without_synthesis() -> None:
    clean = _pattern_jpeg(progressive=False, size=(64, 32), restart_marker_blocks=2)
    structure = parse_jpeg(clean)
    frame = structure.frames[0]
    scan = structure.scans[0]
    tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        if segment.offset < scan.offset
        for table in parse_huffman_tables(segment.payload)
    }
    entropy = clean[scan.entropy_start : scan.entropy_end]
    first_boundary = entropy.index(b"\xff\xd0")
    second_boundary = entropy.index(b"\xff\xd1")
    damaged_entropy = entropy[: first_boundary + 2] + entropy[second_boundary:]

    grid = recover_entropy_intervals(
        damaged_entropy,
        frame,
        scan,
        tables,
        structure.restart_interval,
    )
    outcome = grid.scan_outcomes[-1]

    assert outcome.preserved_mcus > 0
    assert any(
        interval.disposition == "preserved" and interval.interval_index > 0
        for interval in outcome.intervals
    )
    assert outcome.synthetic_mcus == 0


def test_no_restart_deletion_does_not_publish_a_full_size_coefficient_suffix() -> None:
    clean = _pattern_jpeg(progressive=False, size=(64, 32))
    scan = parse_jpeg(clean).scans[0]
    start = scan.entropy_start + (scan.entropy_end - scan.entropy_start) // 3
    damaged = clean[:start] + clean[start + 8 :]

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    assert all("synthetic_mcus" not in plan.assumptions for plan in plans)
    assert all(
        plan.name != "jpeg.coefficient_recovery" or "coefficient_prefix_crop" in plan.assumptions
        for plan in plans
    )


def test_restart_row_crop_publishes_later_verified_intervals_without_pillow_planning(monkeypatch) -> None:
    clean = _pattern_jpeg(progressive=False, size=(64, 32), restart_marker_blocks=2)
    scan = parse_jpeg(clean).scans[0]
    entropy = clean[scan.entropy_start : scan.entropy_end]
    first_boundary = entropy.index(b"\xff\xd0")
    second_boundary = entropy.index(b"\xff\xd1")
    damaged_entropy = entropy[: first_boundary + 2] + entropy[second_boundary:]
    damaged = clean[: scan.entropy_start] + damaged_entropy + clean[scan.entropy_end :]

    import PIL.Image

    monkeypatch.setattr(
        PIL.Image,
        "open",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("Pillow must not run")),
    )
    monkeypatch.setattr(
        PIL.Image,
        "save",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("Pillow must not run")),
        raising=False,
    )
    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))

    plan = next(plan for plan in plans if plan.name == "jpeg.coefficient_recovery")
    repaired = apply_patch_plan(damaged, plan)
    monkeypatch.undo()
    result = validate_jpeg_bytes(repaired, recovery_plan=plan)

    assert result.loadable is True
    assert result.metrics["width"] == 64
    assert result.metrics["height"] == 16
    assert result.metrics["expected_mcus"] == 8
    assert result.metrics["preserved_mcus"] == 4
    assert result.metrics["verified_post_restart_mcus"] == 4
    assert result.metrics["discarded_mcus"] == 4
    assert result.metrics["entropy_preservation"] == 0.5
    assert result.metrics["synthetic_mcus"] == 0


def test_no_restart_prefix_crop_records_original_loss_and_strictly_loads(monkeypatch) -> None:
    clean = _pattern_jpeg(progressive=False, size=(64, 32))
    scan = parse_jpeg(clean).scans[0]
    start = scan.entropy_start + (scan.entropy_end - scan.entropy_start) // 3
    damaged = clean[:start] + clean[start + 8 :]

    import PIL.Image

    monkeypatch.setattr(
        PIL.Image,
        "open",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("Pillow must not run")),
    )
    monkeypatch.setattr(
        PIL.Image,
        "save",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("Pillow must not run")),
        raising=False,
    )
    plan = next(
        plan
        for plan in generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
        if plan.name == "jpeg.coefficient_recovery"
    )
    repaired = apply_patch_plan(damaged, plan)
    monkeypatch.undo()
    result = validate_jpeg_bytes(repaired, recovery_plan=plan)

    assert result.loadable is True
    assert result.metrics["height"] == 16
    assert result.metrics["expected_mcus"] == 8
    assert result.metrics["preserved_mcus"] == 4
    assert result.metrics["discarded_mcus"] == 4
    assert result.metrics["entropy_preservation"] == 0.5
    assert result.metrics["synthetic_mcus"] == 0


def test_restart_prefix_crop_counts_verified_intervals_after_rst() -> None:
    clean = _pattern_jpeg(progressive=False, size=(64, 64), restart_marker_blocks=2)
    scan = parse_jpeg(clean).scans[0]
    entropy = clean[scan.entropy_start : scan.entropy_end]
    before_interval = entropy.index(b"\xff\xd4") + 2
    after_interval = entropy.index(b"\xff\xd5")
    damaged = clean[: scan.entropy_start] + entropy[:before_interval] + entropy[after_interval:] + clean[scan.entropy_end :]

    plan = next(
        plan
        for plan in generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
        if plan.name == "jpeg.coefficient_recovery"
    )
    result = validate_jpeg_bytes(apply_patch_plan(damaged, plan), recovery_plan=plan)

    assert result.loadable is True
    assert result.metrics["expected_mcus"] == 16
    assert result.metrics["preserved_mcus"] == 8
    assert result.metrics["verified_post_restart_mcus"] == 6
    assert result.metrics["discarded_mcus"] == 8


def test_forged_jpeg_comment_cannot_override_recovery_plan_metrics() -> None:
    clean = _pattern_jpeg(progressive=False, size=(64, 32))
    forged_payload = (
        b"recover-tool-coeff:expected_mcus=999;decoded_mcus=999;preserved_mcus=999;"
        b"verified_post_restart_mcus=999;discarded_mcus=0;entropy_preservation=1;synthetic_mcus=0"
    )
    forged = clean[:2] + b"\xff\xfe" + (len(forged_payload) + 2).to_bytes(2, "big") + forged_payload + clean[2:]
    scan = parse_jpeg(forged).scans[0]
    start = scan.entropy_start + (scan.entropy_end - scan.entropy_start) // 3
    damaged = forged[:start] + forged[start + 8 :]

    plan = next(
        plan
        for plan in generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
        if plan.name == "jpeg.coefficient_recovery"
    )
    repaired = apply_patch_plan(damaged, plan)

    plain = validate_jpeg_bytes(repaired)
    recovered = validate_jpeg_bytes(repaired, recovery_plan=plan)

    assert plain.metrics["expected_mcus"] == 4
    assert recovered.metrics["expected_mcus"] == 8
    assert recovered.metrics["preserved_mcus"] == 4
    assert recovered.metrics["discarded_mcus"] == 4


def test_crop_recovery_plan_cannot_transfer_metrics_to_unrelated_jpeg() -> None:
    clean = _pattern_jpeg(progressive=False, size=(64, 32))
    scan = parse_jpeg(clean).scans[0]
    start = scan.entropy_start + (scan.entropy_end - scan.entropy_start) // 3
    damaged = clean[:start] + clean[start + 8 :]
    plan = next(
        plan
        for plan in generate_hard_jpeg_plans(damaged, parse_jpeg(damaged))
        if plan.name == "jpeg.coefficient_recovery"
    )
    unrelated = baseline_jpeg(size=(64, 16), color=(17, 91, 143))

    plain = validate_jpeg_bytes(unrelated)
    mismatched = validate_jpeg_bytes(unrelated, recovery_plan=plan)

    assert mismatched.metrics["expected_mcus"] == plain.metrics["expected_mcus"] == 4
    assert mismatched.metrics["discarded_mcus"] == plain.metrics["discarded_mcus"] == 0
    assert mismatched.metrics["entropy_preservation"] == plain.metrics["entropy_preservation"] == 1.0
