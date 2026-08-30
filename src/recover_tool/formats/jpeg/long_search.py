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
    loadable: bool = False
    decoded_pixels: int = 0
    non_uniform_pixels: int = 0
    content_yield: float = 0.0


@dataclass(frozen=True, slots=True)
class PairedCandidateOutcome:
    candidate_id: str
    evidence_by_source: tuple[tuple[str, SearchEvidence], ...]


def rank_paired_candidate_outcomes(
    outcomes: tuple[PairedCandidateOutcome, ...],
    *,
    required_sources: tuple[str, ...],
) -> tuple[PairedCandidateOutcome, ...]:
    """Rank only candidates proven against every member of a sibling group."""
    required = frozenset(required_sources)
    if not required or len(required) != len(required_sources):
        return ()
    eligible: list[PairedCandidateOutcome] = []
    for outcome in outcomes:
        evidence = dict(outcome.evidence_by_source)
        if frozenset(evidence) != required:
            continue
        eligible.append(outcome)

    def rank(outcome: PairedCandidateOutcome) -> tuple[object, ...]:
        evidence = tuple(dict(outcome.evidence_by_source).values())
        return (
            -int(all(item.clean_end for item in evidence)),
            -min(item.verified_mcus for item in evidence),
            -min(item.verified_bits for item in evidence),
            -sum(item.verified_mcus for item in evidence),
            outcome.candidate_id,
        )

    return tuple(sorted(eligible, key=rank))


@dataclass(frozen=True, slots=True)
class EntropyResyncSegment:
    """A later MCU run proven directly from the retained entropy stream.

    ``start_bit`` is deliberately retained separately from the prefix cursor:
    callers must not mistake a resynchronized suffix for consecutive MCUs.
    """

    start_bit: int
    end_bit: int
    decoded_mcus: int
    clean_end: bool


def requires_full_entropy_verification(
    outcomes: tuple[EntropyMcuScan, ...],
    *,
    horizons: tuple[int, ...],
) -> bool:
    """Return whether a survivor warrants the expensive stream-tail proof."""
    if not outcomes or not horizons or len(outcomes) != len(horizons):
        return False
    highest = horizons[-1]
    return outcomes[-1].decoded_mcus >= highest


def find_baseline_entropy_resync_segments(
    prepared: PreparedEntropy,
    frame: JpegFrame,
    scan: JpegScan,
    tables: Mapping[tuple[int, int], HuffmanTable],
    *,
    failure_bit: int,
    minimum_mcus: int = 2,
    maximum_candidates: int = 32,
    search_start_bit: int | None = None,
    search_stop_bit: int | None = None,
) -> tuple[EntropyResyncSegment, ...]:
    """Find independent later baseline-MCU runs after a known prefix failure.

    JPEG byte deletion preserves bit phase.  Scanning only that phase avoids
    treating arbitrary bit shifts as evidence, while still considering every
    retained source byte after the proven failure.  A candidate is first
    screened over a small number of MCUs, then the strongest runs are decoded
    to their natural failure/end boundary.  This is intentionally a forensic
    primitive: it never joins a suffix to a prefix or invents missing MCUs.
    """
    if (
        not prepared.bits
        or isinstance(failure_bit, bool)
        or failure_bit < 0
        or failure_bit >= len(prepared.bits)
        or isinstance(minimum_mcus, bool)
        or minimum_mcus <= 0
        or isinstance(maximum_candidates, bool)
        or maximum_candidates <= 0
        or frame.marker != 0xC0
        or not frame.valid
        or not scan.valid
        or scan.spectral_start != 0
        or scan.spectral_end != 63
        or scan.successive_high != 0
        or scan.successive_low != 0
    ):
        return ()
    if search_start_bit is None:
        search_start_bit = failure_bit + 1
    if search_stop_bit is None:
        search_stop_bit = len(prepared.bits)
    if (
        isinstance(search_start_bit, bool)
        or not isinstance(search_start_bit, int)
        or search_start_bit <= failure_bit
        or search_start_bit >= len(prepared.bits)
        or isinstance(search_stop_bit, bool)
        or not isinstance(search_stop_bit, int)
        or search_stop_bit <= search_start_bit
        or search_stop_bit > len(prepared.bits)
    ):
        return ()
    from recover_tool.formats.jpeg.huffman_inference import _skip_baseline_block

    components = {component.component_id: component for component in frame.components}
    try:
        block_tables = tuple(
            (tables[(0, item.dc_table_id)], tables[(1, item.ac_table_id)])
            for item in scan.components
            for _ in range(
                components[item.component_id].horizontal_sampling
                * components[item.component_id].vertical_sampling
            )
        )
    except KeyError:
        return ()
    if not block_tables:
        return ()

    bits = prepared.bits

    def decode_run(start_bit: int, limit: int | None) -> EntropyResyncSegment | None:
        position = start_bit
        decoded_mcus = 0
        while position < len(bits) and (limit is None or decoded_mcus < limit):
            mcu_start = position
            for dc_table, ac_table in block_tables:
                next_position = _skip_baseline_block(bits, position, dc_table, ac_table)
                if next_position is None:
                    return (
                        None
                        if decoded_mcus == 0
                        else EntropyResyncSegment(start_bit, position, decoded_mcus, False)
                    )
                position = next_position
            if position == mcu_start:
                return None
            decoded_mcus += 1
            padding = bits[position:]
            if len(padding) <= 7 and all(bit == "1" for bit in padding):
                return EntropyResyncSegment(start_bit, position, decoded_mcus, True)
        return (
            None
            if decoded_mcus == 0
            else EntropyResyncSegment(start_bit, position, decoded_mcus, False)
        )

    # A byte deletion preserves the logical bit phase.  Start after the
    # failing MCU and sample every later byte exactly once.
    phase = failure_bit % 8
    first = search_start_bit + ((phase - search_start_bit) % 8)
    if first <= failure_bit:
        first += 8
    screened: list[EntropyResyncSegment] = []
    for start_bit in range(first, search_stop_bit, 8):
        outcome = decode_run(start_bit, minimum_mcus)
        if outcome is not None and outcome.decoded_mcus >= minimum_mcus:
            screened.append(outcome)

    # The bounded screen can retain many accidental one/two-MCU parses.  The
    # longest runs are rechecked without a limit; stable ordering keeps the
    # API resumable and deterministic.
    screened.sort(key=lambda item: (-item.decoded_mcus, item.start_bit, item.end_bit))
    verified: list[EntropyResyncSegment] = []
    seen: set[int] = set()
    for item in screened[:maximum_candidates]:
        if item.start_bit in seen:
            continue
        seen.add(item.start_bit)
        outcome = decode_run(item.start_bit, None)
        if outcome is not None and outcome.decoded_mcus >= minimum_mcus:
            verified.append(outcome)
    return tuple(
        sorted(
            verified,
            key=lambda item: (-item.decoded_mcus, -int(item.clean_end), item.start_bit),
        )
    )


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
