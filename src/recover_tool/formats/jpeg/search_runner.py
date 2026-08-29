"""Resumable first-stage search over content-free JPEG structural priors."""

from __future__ import annotations

import json
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from recover_tool.formats.jpeg.huffman_inference import (
    prepare_entropy_bits,
    verify_baseline_entropy,
)
from recover_tool.formats.jpeg.long_search import (
    SearchEvidence,
    verify_entropy_horizons,
)
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.priors import (
    JpegPrior,
    composite_headerless_jpeg_table_candidates,
    materialize_jpeg_table_candidate,
)
from recover_tool.formats.jpeg.search_store import SearchStore


@dataclass(frozen=True, slots=True)
class SearchResult:
    tested_states: int
    completed_shards: int
    best_evidence: SearchEvidence | None
    best_output: bytes | None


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
                "phase": "structural-priors-v1",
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
            full = verify_baseline_entropy(
                prepared, candidate.frame, candidate.scan, tables
            )
            verified_mcus = max(
                (outcome.decoded_mcus for outcome in outcomes), default=0
            )
            verified_bits = max(
                (outcome.consumed_bits for outcome in outcomes), default=0
            )
            materialized = materialize_jpeg_table_candidate(candidate)
            output = (
                None
                if materialized is None
                else materialized.header + source[entropy_start:]
            )
            if output is not None and verified_bits > 0:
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
                )
                store.save_evidence(evidence, output=output)
            store.mark_shard_complete(index, tested_states=1)
        return SearchResult(
            tested_states=store.tested_states(),
            completed_shards=len(store.completed_shards()),
            best_evidence=store.best_evidence(),
            best_output=store.best_output(),
        )
