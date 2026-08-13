from __future__ import annotations

import pytest

from tests.builders.jpeg import baseline_jpeg

from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.repair import (
    _prior_progressive_missing_first_sos_plans,
    _progressive_dc_prefix_plans,
    generate_hard_jpeg_plans,
    recover_header_topologies,
)
from recover_tool.formats.jpeg.priors import JpegPrior
from recover_tool.formats.jpeg.validate import validate_jpeg_bytes


@pytest.mark.parametrize("size", ((31, 19), (64, 48), (123, 77)))
def test_deleted_progressive_sof_generates_reparsable_topology(size: tuple[int, int]) -> None:
    source = baseline_jpeg(size=size, progressive=True)
    parsed = parse_jpeg(source)
    sof = next(segment for segment in parsed.segments if segment.marker == 0xC2)
    damaged = source[: sof.offset] + source[sof.end_offset :]
    damaged_structure = parse_jpeg(damaged)

    topologies = recover_header_topologies(damaged, damaged_structure, limit=3)

    assert topologies
    plans = generate_hard_jpeg_plans(damaged, damaged_structure, max_candidates=3)
    assert plans
    repaired = apply_patch_plan(damaged, plans[0])
    reparsed = parse_jpeg(repaired)
    assert any(frame.valid and frame.marker == 0xC2 for frame in reparsed.frames)
    assert len(tuple(scan for scan in reparsed.scans if scan.valid)) >= len(
        tuple(scan for scan in damaged_structure.scans if scan.valid)
    )


def test_progressive_prefix_is_published_before_a_later_invalid_dht() -> None:
    source = baseline_jpeg(size=(64, 48), progressive=True)
    structure = parse_jpeg(source)
    later_dht = structure.huffman_segments[3]
    # Delete one byte from a later DHT length.  The first three scans remain
    # intact, but the damaged DHT length consumes the remaining marker chain.
    damaged = source[: later_dht.offset + 2] + source[later_dht.offset + 3 :]

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=3)

    prefix = next(plan for plan in plans if plan.name == "jpeg.progressive_verified_prefix")
    repaired = apply_patch_plan(damaged, prefix)
    assert repaired.endswith(b"\xff\xd9")
    assert validate_jpeg_bytes(repaired, recovery_plan=prefix).loadable


def test_progressive_dc_prefix_recovers_when_a_later_source_dht_replaces_a_missing_early_table() -> None:
    clean = baseline_jpeg(size=(64, 48), progressive=True)
    clean_structure = parse_jpeg(clean)
    missing_dht = next(segment for segment in clean_structure.huffman_segments if segment.payload[:1] == b"\x00")
    damaged = clean[: missing_dht.offset] + clean[missing_dht.end_offset :]
    first_scan = parse_jpeg(damaged).scans[0]
    # The exact DC0 definition survives later in the source, but is no longer
    # available before the first progressive DC scan.
    damaged = (
        damaged[: first_scan.entropy_end]
        + clean[missing_dht.offset : missing_dht.end_offset]
        + damaged[first_scan.entropy_end :]
    )

    plans = _progressive_dc_prefix_plans(damaged, parse_jpeg(damaged), limit=3)

    assert plans
    repaired = apply_patch_plan(damaged, plans[0])
    assert repaired.endswith(b"\xff\xd9")
    assert validate_jpeg_bytes(repaired, recovery_plan=plans[0]).loadable


def test_matching_prior_restores_missing_first_progressive_sos_without_entropy_injection() -> None:
    clean = baseline_jpeg(size=(64, 48), progressive=True)
    parsed = parse_jpeg(clean)
    first_scan = next(scan for scan in parsed.scans if scan.valid)
    damaged = clean[: first_scan.offset] + clean[first_scan.entropy_start :]
    prior = JpegPrior(
        None,
        clean[: first_scan.entropy_start],
        tuple(segment.payload for segment in parsed.quantization_segments),
        None,
        64,
        48,
        "fixture",
        "training_reference",
        "test",
        "fixture",
    )

    plans = _prior_progressive_missing_first_sos_plans(damaged, parse_jpeg(damaged), (prior,), limit=1)

    assert plans
    repaired = apply_patch_plan(damaged, plans[0])
    assert repaired.endswith(damaged[parse_jpeg(damaged).scans[0].offset :])
    assert validate_jpeg_bytes(repaired, recovery_plan=plans[0]).loadable


def test_missing_first_sos_prior_skips_when_no_preceding_dht_survives() -> None:
    """A partial progressive header must not abort the complete JPEG planner."""
    clean = baseline_jpeg(size=(64, 48), progressive=True)
    parsed = parse_jpeg(clean)
    first_scan = next(scan for scan in parsed.scans if scan.valid)
    first_dht = next(segment for segment in parsed.huffman_segments if segment.end_offset < first_scan.offset)
    damaged = clean[:first_dht.offset] + clean[first_scan.offset:]
    prior = JpegPrior(
        None,
        clean[:first_scan.entropy_start],
        tuple(segment.payload for segment in parsed.quantization_segments),
        None,
        64,
        48,
        "fixture",
        "training_reference",
        "test",
        "fixture",
    )

    plans = _prior_progressive_missing_first_sos_plans(damaged, parse_jpeg(damaged), (prior,), limit=1)

    assert plans == ()
