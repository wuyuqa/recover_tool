from __future__ import annotations

from dataclasses import dataclass
from typing import TypeAlias

from recover_tool.core.model import DamageIssue


@dataclass(frozen=True, slots=True)
class PdfReal:
    lexeme: bytes


PdfScalar: TypeAlias = bytes | int | PdfReal | bool | None
PdfValue: TypeAlias = PdfScalar | tuple["PdfValue", ...] | tuple[tuple[bytes, "PdfValue"], ...]


@dataclass(frozen=True, slots=True)
class PdfToken:
    kind: str
    value: bytes
    offset: int
    end_offset: int


@dataclass(frozen=True, slots=True)
class PdfReference:
    number: int
    generation: int
    offset: int
    end_offset: int
    container_number: int | None = None
    decoded_offset: int | None = None
    decoded_end_offset: int | None = None


@dataclass(frozen=True, slots=True)
class PdfStream:
    marker_offset: int
    end_marker_offset: int
    data_offset: int
    data_end_offset: int
    declared_length: int | None
    valid: bool
    filters: tuple[bytes, ...] = ()
    decoded: bytes | None = None


@dataclass(frozen=True, slots=True)
class PdfObject:
    number: int
    generation: int
    offset: int
    end_offset: int
    body_offset: int
    body_end_offset: int
    dictionary: tuple[tuple[bytes, PdfValue], ...]
    references: tuple[PdfReference, ...]
    stream: PdfStream | None
    container_number: int | None = None
    standalone: bool = True
    decoded_offset: int | None = None
    decoded_end_offset: int | None = None
    container_index: int | None = None
    orphan: bool = False
    body_kind: str | None = None


@dataclass(frozen=True, slots=True)
class PdfXrefEntry:
    number: int
    generation: int
    offset: int
    in_use: bool
    source_offset: int
    matches_object: bool | None
    compressed: bool = False
    object_stream_number: int | None = None
    object_index: int | None = None
    decoded_source_offset: int | None = None


@dataclass(frozen=True, slots=True)
class PdfGraph:
    source: bytes
    data_length: int
    tokens: tuple[PdfToken, ...]
    objects: tuple[PdfObject, ...]
    streams: tuple[PdfStream, ...]
    references: tuple[PdfReference, ...]
    xref_entries: tuple[PdfXrefEntry, ...]
    trailer: tuple[tuple[bytes, PdfValue], ...]
    startxref: int | None
    startxref_valid: bool
    dangling_references: tuple[PdfReference, ...]
    duplicate_object_keys: tuple[tuple[int, int], ...]
    issues: tuple[DamageIssue, ...]
    header_offsets: tuple[int, ...]
    eof_offsets: tuple[int, ...]
    orphan_objects: tuple[PdfObject, ...] = ()
