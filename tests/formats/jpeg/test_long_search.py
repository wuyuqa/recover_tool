from __future__ import annotations

from io import BytesIO

from PIL import Image

from recover_tool.formats.jpeg.long_search import (
    LongSearchConfig,
    PairedCandidateOutcome,
    SearchEvidence,
    candidate_dominates,
    find_baseline_entropy_resync_segments,
    requires_full_entropy_verification,
    verify_entropy_horizons,
    rank_paired_candidate_outcomes,
)
from recover_tool.formats.jpeg.coefficients import parse_huffman_tables
from recover_tool.formats.jpeg.huffman_inference import prepare_entropy_bits
from recover_tool.formats.jpeg.parse import parse_jpeg
from tests.builders.jpeg import baseline_jpeg


def _evidence(
    verified_bits: int,
    *,
    verified_mcus: int = 1,
    synthetic_mcus: int = 0,
    source_sha256: str = "a" * 64,
    clean_end: bool = False,
) -> SearchEvidence:
    return SearchEvidence(
        source_sha256=source_sha256,
        topology_id="baseline-420",
        table_sha256="b" * 64,
        verified_bits=verified_bits,
        verified_mcus=verified_mcus,
        clean_end=clean_end,
        exact_roundtrip=False,
        synthetic_mcus=synthetic_mcus,
        horizon_mcus=(1,),
    )


def test_long_search_defaults_are_unbounded_and_resumable() -> None:
    config = LongSearchConfig()

    assert config.timeout_seconds == 0.0
    assert config.max_candidates == 0
    assert config.checkpoint_every > 0
    assert config.horizon_mcus == tuple(sorted(config.horizon_mcus))


def test_candidate_must_strictly_increase_verified_source_coverage() -> None:
    baseline = _evidence(1000, verified_mcus=10)
    equal = _evidence(1000, verified_mcus=10, clean_end=True)
    better = _evidence(1200, verified_mcus=11)

    assert not candidate_dominates(equal, baseline)
    assert candidate_dominates(better, baseline)


def test_synthetic_or_wrong_source_candidate_never_dominates() -> None:
    baseline = _evidence(1000)

    assert not candidate_dominates(_evidence(5000, synthetic_mcus=1), baseline)
    assert not candidate_dominates(
        _evidence(5000, source_sha256="c" * 64), baseline
    )


def test_paired_ranking_rejects_one_source_false_positive() -> None:
    one_source_only = PairedCandidateOutcome(
        candidate_id="one-source",
        evidence_by_source=(("a", _evidence(8000, verified_mcus=100)),),
    )
    shared = PairedCandidateOutcome(
        candidate_id="shared",
        evidence_by_source=(
            ("a", _evidence(4000, verified_mcus=50)),
            ("b", _evidence(4800, verified_mcus=60)),
        ),
    )
    complete = PairedCandidateOutcome(
        candidate_id="complete",
        evidence_by_source=(
            ("a", _evidence(3000, verified_mcus=40, clean_end=True)),
            ("b", _evidence(3200, verified_mcus=42, clean_end=True)),
        ),
    )

    ranked = rank_paired_candidate_outcomes(
        (one_source_only, shared, complete), required_sources=("a", "b")
    )

    assert tuple(item.candidate_id for item in ranked) == ("complete", "shared")


def test_verify_entropy_horizons_records_distant_mcu_evidence() -> None:
    source = baseline_jpeg(size=(64, 32), color=(17, 83, 149))
    structure = parse_jpeg(source)
    frame = structure.frames[0]
    scan = structure.scans[0]
    tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
    }
    prepared = prepare_entropy_bits(source[scan.entropy_start : scan.entropy_end])
    assert prepared is not None

    outcomes = verify_entropy_horizons(
        prepared, frame, scan, tables, horizons=(1, 2, 4, 8)
    )

    assert tuple(outcome.decoded_mcus for outcome in outcomes) == (1, 2, 4, 8)
    assert outcomes[-1].consumed_bits > outcomes[0].consumed_bits


def test_full_entropy_verification_requires_highest_horizon_survival() -> None:
    source = baseline_jpeg(size=(32, 16), color=(17, 83, 149))
    structure = parse_jpeg(source)
    frame = structure.frames[0]
    scan = structure.scans[0]
    tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
    }
    prepared = prepare_entropy_bits(source[scan.entropy_start : scan.entropy_end])
    assert prepared is not None

    outcomes = verify_entropy_horizons(
        prepared, frame, scan, tables, horizons=(1, 2, 4, 8)
    )

    assert not requires_full_entropy_verification(outcomes, horizons=(1, 2, 4, 8))
    assert requires_full_entropy_verification(outcomes[:2], horizons=(1, 2))


def test_entropy_resync_finds_a_later_source_segment_after_deleted_bytes() -> None:
    image = Image.new("RGB", (96, 32))
    image.putdata(
        [
            ((x * 31 + y * 17) % 256, (x * 13 + y * 47) % 256, (x * 73 + y * 19) % 256)
            for y in range(32)
            for x in range(96)
        ]
    )
    encoded = BytesIO()
    image.save(encoded, format="JPEG", quality=90)
    source = encoded.getvalue()
    structure = parse_jpeg(source)
    frame = structure.frames[0]
    scan = structure.scans[0]
    tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
    }
    entropy = source[scan.entropy_start : scan.entropy_end]
    prepared = prepare_entropy_bits(entropy)
    assert prepared is not None
    prefix = verify_entropy_horizons(
        prepared, frame, scan, tables, horizons=(1, 2, 3, 4, 5, 6)
    )[-1]
    assert prefix.decoded_mcus == 6

    # Remove bytes from the second MCU.  The resynchronizer must prove the
    # surviving final MCU independently instead of treating it as a prefix.
    damaged = entropy[:80] + entropy[88:]
    damaged_prepared = prepare_entropy_bits(damaged)
    assert damaged_prepared is not None
    failed_prefix = verify_entropy_horizons(
        damaged_prepared, frame, scan, tables, horizons=(1, 2, 3, 4, 5, 6)
    )[-1]
    assert failed_prefix.decoded_mcus < 6

    segments = find_baseline_entropy_resync_segments(
        damaged_prepared,
        frame,
        scan,
        tables,
        failure_bit=failed_prefix.consumed_bits,
        minimum_mcus=1,
        maximum_candidates=16,
        search_start_bit=failed_prefix.consumed_bits + 1,
        search_stop_bit=len(damaged_prepared.bits),
    )

    assert segments
    assert all(segment.start_bit > failed_prefix.consumed_bits for segment in segments)
    assert max(segment.decoded_mcus for segment in segments) >= 1
