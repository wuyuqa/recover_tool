"""Explicit same-source EML priors with byte-deletion verification."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from recover_tool.formats.eml.model import EmlStructure


@dataclass(frozen=True, slots=True)
class EmlPrior:
    data: bytes


def build_eml_prior_index(paths: tuple[Path, ...]) -> tuple[EmlPrior, ...]:
    """Read complete EML files from opt-in directories; ignore unreadable files."""
    priors: list[EmlPrior] = []
    seen: set[bytes] = set()
    for root in paths:
        if not root.is_dir():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix.lower() != ".eml":
                continue
            try:
                data = path.read_bytes()
            except OSError:
                continue
            if not data or data in seen:
                continue
            seen.add(data)
            priors.append(EmlPrior(data))
    return tuple(priors)


def _delete_only_match(complete: bytes, damaged: bytes) -> bool:
    if len(damaged) >= len(complete):
        return False
    cursor = 0
    for value in damaged:
        cursor = complete.find(bytes((value,)), cursor)
        if cursor < 0:
            return False
        cursor += 1
    return True


def matching_eml_content_priors(
    data: bytes,
    structure: EmlStructure,
    priors: tuple[EmlPrior, ...],
) -> tuple[EmlPrior, ...]:
    """Return one prior only when the source is its exact deletion subsequence."""
    matches = tuple(prior for prior in priors if _delete_only_match(prior.data, data))
    return matches if len(matches) == 1 else ()
