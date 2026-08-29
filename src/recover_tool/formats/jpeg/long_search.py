"""Durable evidence types for source-only JPEG long searches."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

from recover_tool.formats.jpeg.coefficients import HuffmanTable
from recover_tool.formats.jpeg.huffman_inference import (
    EntropyMcuScan,
    PreparedEntropy,
    scan_baseline_entropy_mcus,
)
from recover_tool.formats.jpeg.model import JpegFrame, JpegScan


@dataclass(frozen=True, slots=True)
class LongSearchConfig:
    """Operational limits for a resumable search; zero means unbounded."""

    timeout_seconds: float = 0.0
    max_candidates: int = 0
    horizon_mcus: tuple[int, ...] = (1, 2, 4, 8, 16, 32, 64, 128)
    beam_per_horizon: int = 4096
    shard_count: int = 256
    worker_count: int = 0
    checkpoint_every: int = 1000


@dataclass(frozen=True, slots=True)
class SearchEvidence:
    source_sha256: str
    topology_id: str
    table_sha256: str
    verified_bits: int
    verified_mcus: int
    clean_end: bool
    exact_roundtrip: bool
    synthetic_mcus: int
    horizon_mcus: tuple[int, ...]


def candidate_dominates(candidate: SearchEvidence, baseline: SearchEvidence) -> bool:
    """Accept only a source-bound, strictly larger verified recovery."""

    return (
        candidate.source_sha256 == baseline.source_sha256
        and candidate.synthetic_mcus == 0
        and candidate.verified_bits > baseline.verified_bits
        and candidate.verified_mcus >= baseline.verified_mcus
    )


def verify_entropy_horizons(
    prepared: PreparedEntropy,
    frame: JpegFrame,
    scan: JpegScan,
    tables: Mapping[tuple[int, int], HuffmanTable],
    *,
    horizons: tuple[int, ...],
) -> tuple[EntropyMcuScan, ...]:
    """Verify one candidate at increasing independent MCU horizons."""

    if (
        not horizons
        or any(isinstance(value, bool) or value <= 0 for value in horizons)
        or tuple(sorted(set(horizons))) != horizons
    ):
        return ()
    outcomes: list[EntropyMcuScan] = []
    for horizon in horizons:
        outcome = scan_baseline_entropy_mcus(
            prepared, frame, scan, tables, maximum_mcus=horizon
        )
        outcomes.append(outcome)
        if outcome.decoded_mcus < horizon and not outcome.clean_end:
            break
    return tuple(outcomes)
