"""SQLite checkpoints for resumable JPEG constraint searches."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from pathlib import Path
from types import TracebackType

from recover_tool.formats.jpeg.long_search import SearchEvidence


class SearchStore:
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
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS best_output (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    verified_bits INTEGER NOT NULL,
                    verified_mcus INTEGER NOT NULL,
                    output BLOB NOT NULL
                );
                """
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
            INSERT INTO evidence(identity, verified_bits, verified_mcus, payload)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(identity) DO UPDATE SET
                verified_bits=excluded.verified_bits,
                verified_mcus=excluded.verified_mcus,
                payload=excluded.payload
            WHERE excluded.verified_bits > evidence.verified_bits
               OR (excluded.verified_bits = evidence.verified_bits
                   AND excluded.verified_mcus > evidence.verified_mcus)
            """,
            (identity, evidence.verified_bits, evidence.verified_mcus, payload),
        )
        current = self._connection.execute(
            "SELECT verified_bits, verified_mcus FROM best_output WHERE id = 1"
        ).fetchone()
        if current is None or (
            evidence.verified_bits > current[0]
            or evidence.verified_bits == current[0]
            and evidence.verified_mcus > current[1]
        ):
            self._connection.execute(
                """
                INSERT INTO best_output(id, verified_bits, verified_mcus, output)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    verified_bits=excluded.verified_bits,
                    verified_mcus=excluded.verified_mcus,
                    output=excluded.output
                """,
                (evidence.verified_bits, evidence.verified_mcus, output),
            )
        self._connection.commit()

    def best_evidence(self) -> SearchEvidence | None:
        row = self._connection.execute(
            """
            SELECT payload FROM evidence
            ORDER BY verified_bits DESC, verified_mcus DESC, identity ASC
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
