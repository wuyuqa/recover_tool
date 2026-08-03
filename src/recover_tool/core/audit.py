from __future__ import annotations

import json
from dataclasses import dataclass, fields, is_dataclass
from enum import Enum
from hashlib import sha256
from pathlib import Path
from typing import Any, Mapping

from recover_tool.core.io import atomic_publish, atomic_publish_new
from recover_tool.core.model import PatchOp


@dataclass(frozen=True, slots=True)
class AuditEvidenceBytes:
    data: bytes


def evidence_bytes(data: bytes) -> AuditEvidenceBytes:
    if not isinstance(data, bytes):
        raise TypeError("evidence_bytes requires bytes")
    return AuditEvidenceBytes(data)


def _serialize(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Path):
        return value.name
    if isinstance(value, AuditEvidenceBytes):
        return value.data.hex()
    if isinstance(value, bytes):
        raise TypeError("bytes must be explicitly wrapped with evidence_bytes")
    if isinstance(value, PatchOp):
        return {
            "kind": _serialize(value.kind),
            "offset": value.offset,
            "delete_length": value.delete_length,
            "data_length": len(value.data),
            "data_sha256": sha256(value.data).hexdigest(),
            "reason": value.reason,
        }
    if is_dataclass(value) and not isinstance(value, type):
        return {field.name: _serialize(getattr(value, field.name)) for field in fields(value)}
    if isinstance(value, Mapping):
        items: list[tuple[str, Any]] = []
        normalized_keys: set[str] = set()
        for key, item in value.items():
            normalized_key = str(_serialize(key))
            if normalized_key in normalized_keys:
                raise ValueError(
                    f"audit mapping keys collide after normalization: {normalized_key}"
                )
            normalized_keys.add(normalized_key)
            items.append((normalized_key, _serialize(item)))
        return dict(sorted(items))
    if isinstance(value, (list, tuple)):
        return [_serialize(item) for item in value]
    return value


def serialize_audit(payload: Any) -> str:
    return json.dumps(
        _serialize(payload),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def write_audit(path: Path, payload: Any) -> None:
    atomic_publish(serialize_audit(payload).encode("utf-8"), path)


def write_audit_new(path: Path, payload: Any) -> None:
    atomic_publish_new(serialize_audit(payload).encode("utf-8"), path)
