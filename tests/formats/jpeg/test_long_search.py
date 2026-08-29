from __future__ import annotations

from recover_tool.formats.jpeg.long_search import (
    LongSearchConfig,
    SearchEvidence,
    candidate_dominates,
    verify_entropy_horizons,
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
