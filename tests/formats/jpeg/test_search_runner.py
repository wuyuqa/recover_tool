from __future__ import annotations

from pathlib import Path

import pytest

from recover_tool.formats.jpeg.long_search import SearchEvidence
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.priors import _prior_from_bytes
from recover_tool.formats.jpeg.search_runner import run_paired_prior_search, run_prior_search
from recover_tool.formats.jpeg.search_store import SearchStore
from tests.builders.jpeg import baseline_jpeg


def _evidence(bits: int, *, table: str = "b") -> SearchEvidence:
    return SearchEvidence(
        source_sha256="a" * 64,
        topology_id="baseline-420",
        table_sha256=table * 64,
        verified_bits=bits,
        verified_mcus=bits // 8,
        clean_end=False,
        exact_roundtrip=False,
        synthetic_mcus=0,
        horizon_mcus=(1, 2, 4),
    )


def test_search_store_resumes_completed_shards_and_best_evidence(tmp_path: Path) -> None:
    path = tmp_path / "search.sqlite"
    with SearchStore(path, source_sha256="a" * 64, config_sha256="c" * 64) as store:
        store.save_evidence(_evidence(1000, table="b"), output=b"older")
        store.save_evidence(_evidence(1200, table="d"), output=b"best")
        store.mark_shard_complete(7, tested_states=99)

    with SearchStore(path, source_sha256="a" * 64, config_sha256="c" * 64) as resumed:
        assert resumed.completed_shards() == frozenset({7})
        assert resumed.tested_states() == 99
        assert resumed.best_evidence() == _evidence(1200, table="d")
        assert resumed.best_output() == b"best"


def test_search_store_prefers_mcu_coverage_over_raw_bit_count(tmp_path: Path) -> None:
    path = tmp_path / "search.sqlite"
    lower_coverage = SearchEvidence(
        source_sha256="a" * 64,
        topology_id="baseline-420",
        table_sha256="b" * 64,
        verified_bits=40330,
        verified_mcus=121,
        clean_end=False,
        exact_roundtrip=False,
        synthetic_mcus=0,
        horizon_mcus=(1, 2, 4, 8, 16, 32, 64),
    )
    higher_coverage = SearchEvidence(
        source_sha256="a" * 64,
        topology_id="baseline-420",
        table_sha256="d" * 64,
        verified_bits=39235,
        verified_mcus=128,
        clean_end=False,
        exact_roundtrip=False,
        synthetic_mcus=0,
        horizon_mcus=(1, 2, 4, 8, 16, 32, 64, 128),
    )
    with SearchStore(path, source_sha256="a" * 64, config_sha256="c" * 64) as store:
        store.save_evidence(lower_coverage, output=b"lower")
        store.save_evidence(higher_coverage, output=b"higher")

    with SearchStore(path, source_sha256="a" * 64, config_sha256="c" * 64) as resumed:
        assert resumed.best_evidence() == higher_coverage
        assert resumed.best_output() == b"higher"


def test_search_store_does_not_let_canvas_pixels_hide_short_entropy_prefix(tmp_path: Path) -> None:
    path = tmp_path / "search.sqlite"
    short = SearchEvidence(
        source_sha256="a" * 64, topology_id="baseline-420", table_sha256="b" * 64,
        verified_bits=90000, verified_mcus=1, clean_end=False, exact_roundtrip=False,
        synthetic_mcus=0, horizon_mcus=(1,),
        loadable=True, content_yield=1.0, non_uniform_pixels=1000000, decoded_pixels=1000000,
    )
    long = SearchEvidence(
        source_sha256=short.source_sha256, topology_id=short.topology_id, table_sha256="c" * 64,
        verified_bits=2000, verified_mcus=20, clean_end=False, exact_roundtrip=False, synthetic_mcus=0,
        horizon_mcus=(1, 2, 4, 8, 16), loadable=False, content_yield=0.0, non_uniform_pixels=1, decoded_pixels=1000000,
    )
    with SearchStore(path, source_sha256="a" * 64, config_sha256="c" * 64) as store:
        store.save_evidence(short, output=b"short")
        store.save_evidence(long, output=b"long")
        assert store.best_output() == b"long"


def test_search_store_rejects_wrong_source_or_config(tmp_path: Path) -> None:
    path = tmp_path / "search.sqlite"
    with SearchStore(path, source_sha256="a" * 64, config_sha256="c" * 64):
        pass

    with pytest.raises(ValueError, match="source hash"):
        SearchStore(path, source_sha256="b" * 64, config_sha256="c" * 64)
    with pytest.raises(ValueError, match="configuration hash"):
        SearchStore(path, source_sha256="a" * 64, config_sha256="d" * 64)


def test_prior_search_proves_and_checkpoints_complete_headerless_source(
    tmp_path: Path,
) -> None:
    clean = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    frame_offset = structure.frames[0].offset
    dc0_segment = next(
        segment
        for segment in structure.huffman_segments
        if segment.payload and segment.payload[0] == 0
    )
    damaged = (
        clean[:frame_offset]
        + clean[dc0_segment.offset : dc0_segment.end_offset]
        + clean[scan.entropy_start : scan.entropy_end]
        + b"\xff\xd9"
    )
    prior = _prior_from_bytes(clean)
    assert prior is not None

    result = run_prior_search(
        damaged,
        priors=(prior,),
        store_path=tmp_path / "search.sqlite",
        max_candidates=16,
    )

    assert result.best_evidence is not None
    assert result.best_evidence.clean_end
    assert result.best_evidence.synthetic_mcus == 0
    assert result.best_output is not None
    assert parse_jpeg(result.best_output).scans


def test_prior_search_records_full_stream_mcus_beyond_screening_horizon(
    tmp_path: Path,
) -> None:
    """A completed source stream must not be reported as only 128 MCUs."""
    clean = baseline_jpeg(size=(512, 512), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    frame_offset = structure.frames[0].offset
    dc0_segment = next(
        segment
        for segment in structure.huffman_segments
        if segment.payload and segment.payload[0] == 0
    )
    damaged = (
        clean[:frame_offset]
        + clean[dc0_segment.offset : dc0_segment.end_offset]
        + clean[scan.entropy_start : scan.entropy_end]
        + b"\xff\xd9"
    )
    prior = _prior_from_bytes(clean)
    assert prior is not None

    result = run_prior_search(
        damaged,
        priors=(prior,),
        store_path=tmp_path / "search.sqlite",
        max_candidates=16,
    )

    assert result.best_evidence is not None
    assert result.best_evidence.clean_end
    assert result.best_evidence.verified_mcus > 128


def test_paired_prior_search_requires_candidate_shared_by_both_sources() -> None:
    clean_a = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    clean_b = baseline_jpeg(size=(48, 16), color=(67, 113, 173))
    prior = _prior_from_bytes(clean_a)
    assert prior is not None

    def headerless(clean: bytes) -> bytes:
        structure = parse_jpeg(clean)
        scan = structure.scans[0]
        dc0 = next(
            segment
            for segment in structure.huffman_segments
            if segment.payload and segment.payload[0] == 0
        )
        return (
            clean[: structure.frames[0].offset]
            + clean[dc0.offset : dc0.end_offset]
            + clean[scan.entropy_start : scan.entropy_end]
            + b"\xff\xd9"
        )

    result = run_paired_prior_search(
        {"a": headerless(clean_a), "b": headerless(clean_b)},
        priors=(prior,),
        max_candidates=16,
        horizons=(1, 2),
    )

    assert result.best_outcome is not None
    assert all(evidence.clean_end for _, evidence in result.best_outcome.evidence_by_source)
    assert set(result.best_outputs) == {"a", "b"}
