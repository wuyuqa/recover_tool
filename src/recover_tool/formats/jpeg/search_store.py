"""SQLite checkpoints for resumable JPEG constraint searches."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from pathlib import Path
from types import TracebackType

from recover_tool.formats.jpeg.long_search import SearchEvidence


class SearchStore:
    """Checkpoint candidates, ranking coverage before raw bit count.

    MCU coverage is the stronger signal for preserving image content. A
    candidate with more decoded MCUs is therefore retained even when a
    shorter candidate happens to consume more entropy bits.
    """
    def __init__(self, path: Path, *, source_sha256: str, config_sha256: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._connection = sqlite3.connect(path)
        try:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS shards (
                    shard_id INTEGER PRIMARY KEY,
                    tested_states INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS evidence (
                    identity TEXT PRIMARY KEY,
                    verified_bits INTEGER NOT NULL,
                    verified_mcus INTEGER NOT NULL,
                    payload TEXT NOT NULL,
                    loadable INTEGER NOT NULL DEFAULT 0,
                    content_yield REAL NOT NULL DEFAULT 0,
                    non_uniform_pixels INTEGER NOT NULL DEFAULT 0,
                    decoded_pixels INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS best_output (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    verified_bits INTEGER NOT NULL,
                    verified_mcus INTEGER NOT NULL,
                    loadable INTEGER NOT NULL DEFAULT 0,
                    content_yield REAL NOT NULL DEFAULT 0,
                    non_uniform_pixels INTEGER NOT NULL DEFAULT 0,
                    output BLOB NOT NULL
                );
                """
            )
            columns = {row[1] for row in self._connection.execute("PRAGMA table_info(evidence)")}
            for name, definition in (
                ("loadable", "INTEGER NOT NULL DEFAULT 0"),
                ("content_yield", "REAL NOT NULL DEFAULT 0"),
                ("non_uniform_pixels", "INTEGER NOT NULL DEFAULT 0"),
                ("decoded_pixels", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if name not in columns:
                    self._connection.execute(
                        f"ALTER TABLE evidence ADD COLUMN {name} {definition}"
                    )
            best_columns = {row[1] for row in self._connection.execute("PRAGMA table_info(best_output)")}
            for name, definition in (
                ("loadable", "INTEGER NOT NULL DEFAULT 0"),
                ("content_yield", "REAL NOT NULL DEFAULT 0"),
                ("non_uniform_pixels", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if name not in best_columns:
                    self._connection.execute(
                        f"ALTER TABLE best_output ADD COLUMN {name} {definition}"
                    )
            self._bind_meta("source_sha256", source_sha256, "source hash")
            self._bind_meta("config_sha256", config_sha256, "configuration hash")
            self._connection.commit()
        except Exception:
            self._connection.close()
            raise

    def _bind_meta(self, key: str, value: str, label: str) -> None:
        row = self._connection.execute(
            "SELECT value FROM meta WHERE key = ?", (key,)
        ).fetchone()
        if row is not None and row[0] != value:
            raise ValueError(f"checkpoint {label} mismatch")
        self._connection.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES (?, ?)", (key, value)
        )

    def save_evidence(self, evidence: SearchEvidence, *, output: bytes = b"") -> None:
        payload = json.dumps(asdict(evidence), sort_keys=True, separators=(",", ":"))
        identity = f"{evidence.topology_id}:{evidence.table_sha256}"
        self._connection.execute(
            """
            INSERT INTO evidence(
                identity, verified_bits, verified_mcus, payload,
                loadable, content_yield, non_uniform_pixels, decoded_pixels
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(identity) DO UPDATE SET
                verified_bits=excluded.verified_bits,
                verified_mcus=excluded.verified_mcus,
                payload=excluded.payload
            WHERE excluded.verified_mcus > evidence.verified_mcus
               OR (excluded.verified_mcus = evidence.verified_mcus
                   AND excluded.verified_bits > evidence.verified_bits)
            """,
            (
                identity,
                evidence.verified_bits,
                evidence.verified_mcus,
                payload,
                int(evidence.loadable),
                evidence.content_yield,
                evidence.non_uniform_pixels,
                evidence.decoded_pixels,
            ),
        )
        current = self._connection.execute(
            "SELECT verified_bits, verified_mcus, loadable, content_yield, non_uniform_pixels FROM best_output WHERE id = 1"
        ).fetchone()
        # Entropy coverage is authoritative. Pixel metrics only break ties or
        # reject visibly empty candidates; Pillow can decode a canvas beyond
        # the independently verified MCU prefix.
        candidate_key = (evidence.verified_mcus, int(evidence.loadable), evidence.content_yield, evidence.non_uniform_pixels, evidence.verified_bits)
        current_key = None if current is None else (current[1], current[2], current[3], current[4], current[0])
        if current_key is None or candidate_key > current_key:
            self._connection.execute(
                """
                INSERT INTO best_output(id, verified_bits, verified_mcus, loadable, content_yield, non_uniform_pixels, output)
                VALUES (1, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    verified_bits=excluded.verified_bits,
                    verified_mcus=excluded.verified_mcus,
                    loadable=excluded.loadable,
                    content_yield=excluded.content_yield,
                    non_uniform_pixels=excluded.non_uniform_pixels,
                    output=excluded.output
                """,
                (evidence.verified_bits, evidence.verified_mcus, int(evidence.loadable), evidence.content_yield, evidence.non_uniform_pixels, output),
            )
        self._connection.commit()

    def best_evidence(self) -> SearchEvidence | None:
        row = self._connection.execute(
            """
            SELECT payload FROM evidence
            ORDER BY verified_mcus DESC, loadable DESC, content_yield DESC,
                     non_uniform_pixels DESC, verified_bits DESC, identity ASC
            LIMIT 1
            """
        ).fetchone()
        if row is None:
            return None
        payload = json.loads(row[0])
        payload["horizon_mcus"] = tuple(payload["horizon_mcus"])
        return SearchEvidence(**payload)

    def best_output(self) -> bytes | None:
        row = self._connection.execute(
            """
            SELECT output FROM best_output WHERE id = 1
            """
        ).fetchone()
        return None if row is None else bytes(row[0])

    def mark_shard_complete(self, shard_id: int, *, tested_states: int) -> None:
        self._connection.execute(
            """
            INSERT INTO shards(shard_id, tested_states) VALUES (?, ?)
            ON CONFLICT(shard_id) DO UPDATE SET tested_states=excluded.tested_states
            """,
            (shard_id, tested_states),
        )
        self._connection.commit()

    def completed_shards(self) -> frozenset[int]:
        rows = self._connection.execute("SELECT shard_id FROM shards").fetchall()
        return frozenset(row[0] for row in rows)

    def tested_states(self) -> int:
        row = self._connection.execute(
            "SELECT COALESCE(SUM(tested_states), 0) FROM shards"
        ).fetchone()
        return int(row[0])

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> "SearchStore":
        return self

    def __exit__(
        self,
        exception_type: type[BaseException] | None,
        exception: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
