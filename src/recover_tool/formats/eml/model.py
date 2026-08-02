from __future__ import annotations

from dataclasses import dataclass

from recover_tool.core.model import DamageIssue


@dataclass(frozen=True, slots=True)
class HeaderField:
    name: bytes
    value: bytes
    offset: int
    end_offset: int
    name_offset: int
    name_end_offset: int
    value_offset: int
    value_end_offset: int
    decoded_text: str | None = None
    decode_error: str | None = None


@dataclass(frozen=True, slots=True)
class MimePart:
    offset: int
    end_offset: int
    headers: tuple[HeaderField, ...]
    body_offset: int
    body_end_offset: int
    content_type: bytes | None
    transfer_encoding: bytes | None
    transfer_valid: bool | None
    boundary: bytes | None
    decoded_text: str | None = None
    decode_error: str | None = None
    children: tuple["MimePart", ...] = ()


@dataclass(frozen=True, slots=True)
class EmlStructure:
    source: bytes
    data_length: int
    headers: tuple[HeaderField, ...]
    body_offset: int
    parts: tuple[MimePart, ...]
    boundaries: tuple[bytes, ...]
    closed_boundaries: tuple[bytes, ...]
    issues: tuple[DamageIssue, ...]
