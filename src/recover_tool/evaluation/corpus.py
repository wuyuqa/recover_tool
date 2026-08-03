from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Iterator

from recover_tool.core.model import FileType


_DAMAGED_NAME = re.compile(r"(?P<file_id>\d{2})_(?P<difficulty>[^/\\]+)")
_FILE_TYPES = {
    ".jpg": FileType.JPEG,
    ".pdf": FileType.PDF,
    ".eml": FileType.EML,
}


@dataclass(frozen=True, slots=True)
class CorpusPair:
    file_id: str
    difficulty: str
    file_type: FileType
    damaged_path: Path
    reference_path: Path
    reference_text_paths: tuple[Path, ...]
    reference_image_paths: tuple[Path, ...]


def _material_paths(materials_root: Path, source_stem: str, suffix: str) -> tuple[Path, ...]:
    if not materials_root.is_dir():
        return ()
    return tuple(
        path
        for path in sorted(materials_root.iterdir(), key=lambda item: item.name)
        if path.is_file()
        and path.suffix.lower() == suffix
        and (path.stem == source_stem or path.stem.startswith(f"{source_stem}-"))
    )


def iter_training_pairs(root: Path) -> Iterator[CorpusPair]:
    """Yield evaluation pairs from the fixed damaged/ and reference/ layout."""
    root = Path(root)
    damaged_root = root / "damaged"
    reference_root = root / "reference"
    if not damaged_root.is_dir():
        raise ValueError(f"missing damaged directory: {damaged_root}")
    if not reference_root.is_dir():
        raise ValueError(f"missing reference directory: {reference_root}")

    for damaged_path in sorted(damaged_root.iterdir(), key=lambda path: path.name):
        if not damaged_path.is_file():
            raise ValueError(f"damaged entry is not a file: {damaged_path}")
        match = _DAMAGED_NAME.fullmatch(damaged_path.name)
        if match is None:
            raise ValueError(f"invalid damaged filename: {damaged_path.name}")

        file_id = match.group("file_id")
        difficulty = match.group("difficulty")
        reference_dir = reference_root / file_id
        if not reference_dir.is_dir():
            raise ValueError(f"missing reference directory for {file_id}: {reference_dir}")

        entries = [path for path in reference_dir.iterdir() if path.is_file()]
        unexpected = [path for path in entries if path.suffix not in _FILE_TYPES]
        if unexpected:
            raise ValueError(f"unexpected reference extension: {unexpected[0]}")
        if len(entries) != 1:
            raise ValueError(
                f"expected exactly one main reference for {file_id}, found {len(entries)}"
            )

        reference_path = entries[0]
        materials_root = reference_dir / "materials"
        yield CorpusPair(
            file_id=file_id,
            difficulty=difficulty,
            file_type=_FILE_TYPES[reference_path.suffix],
            damaged_path=damaged_path,
            reference_path=reference_path,
            reference_text_paths=_material_paths(
                materials_root / "texts", reference_path.stem, ".txt"
            ),
            reference_image_paths=_material_paths(
                materials_root / "images", reference_path.stem, ".jpg"
            ),
        )
