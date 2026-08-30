"""Resumable first-stage search over content-free JPEG structural priors."""

from __future__ import annotations

import json
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from recover_tool.formats.jpeg.huffman_inference import (
    FullEntropyVerification,
    prepare_entropy_bits,
    verify_baseline_entropy,
)
from recover_tool.formats.jpeg.long_search import (
    PairedCandidateOutcome,
    SearchEvidence,
    rank_paired_candidate_outcomes,
    requires_full_entropy_verification,
    verify_entropy_horizons,
)
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.priors import (
    JpegPrior,
    composite_headerless_jpeg_table_candidates,
    materialize_jpeg_table_candidate,
)
from recover_tool.formats.jpeg.search_store import SearchStore
from recover_tool.formats.jpeg.validate import validate_jpeg_bytes


@dataclass(frozen=True, slots=True)
class SearchResult:
    tested_states: int
    completed_shards: int
    best_evidence: SearchEvidence | None
    best_output: bytes | None


@dataclass(frozen=True, slots=True)
class PairedSearchResult:
    tested_candidates: int
    best_outcome: PairedCandidateOutcome | None
    best_outputs: dict[str, bytes]


def _table_digest(tables: tuple[object, ...]) -> str:
    payload = tuple(
        (
            table.table_class,
            table.table_id,
            table.counts,
            table.symbols,
        )
        for table in tables
    )
    return sha256(repr(payload).encode("ascii")).hexdigest()


def _candidate_digest(candidate: object) -> str:
    return sha256(
        (
            sha256(candidate.topology.header).hexdigest()  # type: ignore[attr-defined]
            + _table_digest(candidate.tables)  # type: ignore[attr-defined]
        ).encode("ascii")
    ).hexdigest()


def run_paired_prior_search(
    sources: dict[str, bytes],
    *,
    priors: tuple[JpegPrior, ...],
    max_candidates: int,
    horizons: tuple[int, ...] = (1, 2, 4, 8, 16, 32, 64, 128),
) -> PairedSearchResult:
    """Verify only structural/table candidates shared by every sibling source."""
    if len(sources) < 2 or max_candidates <= 0:
        raise ValueError("paired prior search requires siblings and a finite candidate phase")
    prepared_sources: dict[str, tuple[bytes, object, int]] = {}
    candidate_sets: list[dict[str, object]] = []
    for name, source in sorted(sources.items()):
        structure = parse_jpeg(source)
        entropy_start = max(
            (segment.end_offset for segment in structure.huffman_segments), default=0
        )
        if entropy_start <= 2 or entropy_start >= len(source) - 2:
            raise ValueError(f"source {name} has no bounded headerless entropy region")
        prepared = prepare_entropy_bits(source[entropy_start:-2])
        if prepared is None:
            raise ValueError(f"source {name} entropy contains an unsupported marker")
        prepared_sources[name] = source, prepared, entropy_start
        candidates = composite_headerless_jpeg_table_candidates(
            structure, priors, max_candidates=max_candidates
        )
        candidate_sets.append({_candidate_digest(candidate): candidate for candidate in candidates})
    candidates_by_id: dict[str, object] = {}
    for candidates in candidate_sets:
        candidates_by_id.update(candidates)

    outcomes: list[PairedCandidateOutcome] = []
    outputs_by_candidate: dict[str, dict[str, bytes]] = {}
    for candidate_id, candidate in sorted(candidates_by_id.items()):
        tables = {
            (table.table_class, table.table_id): table
            for table in candidate.tables  # type: ignore[attr-defined]
        }
        evidence_by_source: list[tuple[str, SearchEvidence]] = []
        for name, (source, prepared, entropy_start) in prepared_sources.items():
            screened = verify_entropy_horizons(
                prepared,
                candidate.frame,  # type: ignore[attr-defined]
                candidate.scan,  # type: ignore[attr-defined]
                tables,
                horizons=horizons,
            )
            last = screened[-1] if screened else None
            if last is None or last.decoded_mcus == 0:
                break
            if requires_full_entropy_verification(screened, horizons=horizons):
                full = verify_baseline_entropy(
                    prepared,
                    candidate.frame,  # type: ignore[attr-defined]
                    candidate.scan,  # type: ignore[attr-defined]
                    tables,
                )
            else:
                full = FullEntropyVerification(
                    False,
                    last.decoded_mcus,
                    0,
                    last.clean_end,
                    last.consumed_bits,
                )
            evidence_by_source.append(
                (
                    name,
                    SearchEvidence(
                        source_sha256=sha256(source).hexdigest(),
                        topology_id=sha256(candidate.topology.header).hexdigest(),  # type: ignore[attr-defined]
                        table_sha256=_table_digest(candidate.tables),  # type: ignore[attr-defined]
                        verified_bits=full.consumed_bits,
                        verified_mcus=full.decoded_mcus,
                        clean_end=full.clean_end,
                        exact_roundtrip=full.complete,
                        synthetic_mcus=0,
                        horizon_mcus=tuple(
                            horizon
                            for horizon, item in zip(horizons, screened)
                            if item.decoded_mcus >= horizon
                        ),
                    ),
                )
            )
        if len(evidence_by_source) == len(sources):
            outcomes.append(PairedCandidateOutcome(candidate_id, tuple(evidence_by_source)))
    ranked = rank_paired_candidate_outcomes(
        tuple(outcomes), required_sources=tuple(sorted(sources))
    )
    best = ranked[0] if ranked else None
    if best is not None:
        candidate = candidates_by_id[best.candidate_id]
        materialized = materialize_jpeg_table_candidate(candidate)  # type: ignore[arg-type]
        if materialized is not None:
            outputs_by_candidate[best.candidate_id] = {
                name: materialized.header + source[entropy_start:]
                for name, (source, _, entropy_start) in prepared_sources.items()
            }
    return PairedSearchResult(
        len(candidates_by_id),
        best,
        {} if best is None else outputs_by_candidate[best.candidate_id],
    )


def run_prior_search(
    source: bytes,
    *,
    priors: tuple[JpegPrior, ...],
    store_path: Path,
    max_candidates: int,
    horizons: tuple[int, ...] = (1, 2, 4, 8, 16, 32, 64, 128),
) -> SearchResult:
    """Exhaust the configured structural-prior phase and checkpoint each state."""

    if max_candidates <= 0:
        raise ValueError("prior phase requires a positive finite shard size")
    structure = parse_jpeg(source)
    entropy_start = max(
        (segment.end_offset for segment in structure.huffman_segments), default=0
    )
    if entropy_start <= 2 or entropy_start >= len(source) - 2:
        raise ValueError("source has no bounded headerless entropy region")
    raw_entropy = source[entropy_start:-2]
    prepared = prepare_entropy_bits(raw_entropy)
    if prepared is None:
        raise ValueError("source entropy contains an unsupported marker")
    source_digest = sha256(source).hexdigest()
    config_digest = sha256(
        json.dumps(
            {
                "phase": "structural-priors-v2-full-stream-evidence",
                "max_candidates": max_candidates,
                "horizons": horizons,
                "prior_ids": tuple(prior.record_id for prior in priors),
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    candidates = composite_headerless_jpeg_table_candidates(
        structure, priors, max_candidates=max_candidates
    )
    with SearchStore(
        store_path, source_sha256=source_digest, config_sha256=config_digest
    ) as store:
        completed = store.completed_shards()
        for index, candidate in enumerate(candidates):
            if index in completed:
                continue
            tables = {
                (table.table_class, table.table_id): table
                for table in candidate.tables
            }
            outcomes = verify_entropy_horizons(
                prepared,
                candidate.frame,
                candidate.scan,
                tables,
                horizons=horizons,
            )
            if requires_full_entropy_verification(outcomes, horizons=horizons):
                full = verify_baseline_entropy(
                    prepared, candidate.frame, candidate.scan, tables
                )
            else:
                screened = outcomes[-1] if outcomes else None
                full = FullEntropyVerification(
                    False,
                    0 if screened is None else screened.decoded_mcus,
                    0,
                    False if screened is None else screened.clean_end,
                    0 if screened is None else screened.consumed_bits,
                )
            # Horizons are a cheap rejection screen.  The subsequent full
            # scan is the actual source-bound proof and must control
            # persistence/ranking; otherwise every successful stream is
            # artificially capped at the largest screen horizon (128 MCUs).
            verified_mcus = full.decoded_mcus
            verified_bits = full.consumed_bits
            materialized = materialize_jpeg_table_candidate(candidate)
            output = (
                None
                if materialized is None
                else materialized.header + source[entropy_start:]
            )
            # Preserve partially verified candidates as well.  A damaged JPEG
            # may not have a clean EOI, but verified entropy prefix still
            # contains recoverable pixels useful for content scoring.
            if output is not None and (verified_bits > 0 or verified_mcus > 0):
                validation = validate_jpeg_bytes(output)
                metrics = validation.metrics
                evidence = SearchEvidence(
                    source_sha256=source_digest,
                    topology_id=sha256(candidate.topology.header).hexdigest(),
                    table_sha256=_table_digest(candidate.tables),
                    verified_bits=verified_bits,
                    verified_mcus=verified_mcus,
                    clean_end=full.clean_end,
                    exact_roundtrip=full.complete,
                    synthetic_mcus=0,
                    horizon_mcus=tuple(
                        horizon
                        for horizon, outcome in zip(horizons, outcomes)
                        if outcome.decoded_mcus >= horizon
                    ),
                    loadable=validation.loadable,
                    decoded_pixels=int(metrics.get("decoded_pixels", 0)),
                    non_uniform_pixels=int(metrics.get("non_uniform_pixels", 0)),
                    content_yield=validation.content_yield,
                )
                store.save_evidence(evidence, output=output)
            store.mark_shard_complete(index, tested_states=1)
        return SearchResult(
            tested_states=store.tested_states(),
            completed_shards=len(store.completed_shards()),
            best_evidence=store.best_evidence(),
            best_output=store.best_output(),
        )
