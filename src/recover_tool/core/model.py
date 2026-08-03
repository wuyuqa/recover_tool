from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Mapping


class FileType(str, Enum):
    JPEG = "JPEG"
    PDF = "PDF"
    EML = "EML"
    UNKNOWN = "UNKNOWN"


class DecisionState(str, Enum):
    CONFIDENT = "confident"
    AMBIGUOUS = "ambiguous"
    UNKNOWN_CANDIDATE = "unknown_candidate"
    FINAL_UNKNOWN = "final_unknown"


@dataclass(frozen=True, slots=True)
class Evidence:
    code: str
    weight: float
    offset: int | None
    detail: str


@dataclass(frozen=True, slots=True)
class FormatEvidence:
    file_type: FileType
    score: float
    evidence: tuple[Evidence, ...]
    conflicts: tuple[Evidence, ...]
    coverage: float


@dataclass(frozen=True, slots=True)
class DetectionResult:
    selected: FileType | None
    state: DecisionState
    scores: Mapping[FileType, float]
    evidence: tuple[Evidence, ...]
    conflicts: tuple[Evidence, ...]
    coverage: float


class DamagePrecision(str, Enum):
    EXACT = "exact"
    BOUNDED = "bounded"


@dataclass(frozen=True, slots=True)
class DamageIssue:
    file_type: FileType
    offset: int
    end_offset: int
    precision: DamagePrecision
    category: str
    severity: int
    evidence: tuple[Evidence, ...]
    strategies: tuple[str, ...]


class PatchOpKind(str, Enum):
    INSERT = "insert"
    REPLACE = "replace"
    DELETE = "delete"


@dataclass(frozen=True, slots=True)
class PatchOp:
    kind: PatchOpKind
    offset: int
    delete_length: int
    data: bytes
    reason: str

    def __post_init__(self) -> None:
        if self.offset < 0:
            raise ValueError("offset must be non-negative")
        if self.delete_length < 0:
            raise ValueError("delete_length must be non-negative")


@dataclass(frozen=True, slots=True)
class PatchPlan:
    name: str
    operations: tuple[PatchOp, ...]
    assumptions: tuple[str, ...]
    estimated_cost: float
    source_preservation: float


@dataclass(frozen=True, slots=True)
class ValidationResult:
    loadable: bool
    structural_score: float
    content_yield: float
    warnings: tuple[str, ...]
    metrics: Mapping[str, float | int | str | bool]


@dataclass(frozen=True, slots=True)
class RecoveredArtifact:
    kind: str
    data: bytes
    media_type: str | None
    source_ranges: tuple[tuple[int, int], ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RecoveredText:
    text: str
    source_ranges: tuple[tuple[int, int], ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RecoveredArtifacts:
    text: str
    images: tuple[RecoveredArtifact, ...]
    warnings: tuple[str, ...] = ()
    text_source_ranges: tuple[tuple[int, int], ...] = ()
    text_chunks: tuple[RecoveredText, ...] = ()


@dataclass(frozen=True, slots=True)
class CandidateResult:
    plan: PatchPlan
    output_path: Path
    validation: ValidationResult
    total_score: float
