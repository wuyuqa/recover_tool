from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from recover_tool.core.io import atomic_move_new, atomic_publish_new
from recover_tool.core.model import RecoveredArtifact, RecoveredArtifacts
from recover_tool.formats.jpeg.validate import validate_jpeg_bytes

_MAX_TEXT_BYTES = 4 * 1024 * 1024
_MAX_IMAGE_BYTES = 64 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class StagedArtifact:
    staging_path: Path
    filename: str
    kind: str
    media_type: str | None
    source_ranges: tuple[tuple[int, int], ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class StagedArtifacts:
    staging_dir: Path
    entries: tuple[StagedArtifact, ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PublishedArtifact:
    path: Path
    kind: str
    media_type: str | None
    source_ranges: tuple[tuple[int, int], ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PublishedArtifacts:
    entries: tuple[PublishedArtifact, ...]
    warnings: tuple[str, ...] = ()


def _artifact_filename(stem: str, ordinal: int, kind: str, image_index: int = 0) -> str:
    suffix = ".txt" if kind == "text" else ".jpg"
    marker = f"-{ordinal}" if ordinal else ""
    image_marker = f"-{image_index}" if kind == "image" else ""
    return f"{stem}{marker}{image_marker}{suffix}"


def _has_valid_source_ranges(artifact: RecoveredArtifact) -> bool:
    return bool(artifact.source_ranges) and all(
        isinstance(source_range, tuple)
        and len(source_range) == 2
        and isinstance(source_range[0], int)
        and not isinstance(source_range[0], bool)
        and isinstance(source_range[1], int)
        and not isinstance(source_range[1], bool)
        and source_range[0] >= 0
        and source_range[0] < source_range[1]
        for source_range in artifact.source_ranges
    )


def _validated_images(
    artifacts: RecoveredArtifacts, warnings: list[str]
) -> tuple[RecoveredArtifact, ...]:
    images: list[RecoveredArtifact] = []
    seen: set[tuple[bytes, str | None]] = set()
    for artifact in artifacts.images:
        if (
            artifact.kind != "image"
            or not artifact.data
            or artifact.media_type != "image/jpeg"
            or not _has_valid_source_ranges(artifact)
        ):
            continue
        if len(artifact.data) > _MAX_IMAGE_BYTES:
            warnings.append("image artifact exceeds 64 MiB and was omitted")
            continue
        if not validate_jpeg_bytes(artifact.data).loadable:
            continue
        key = (artifact.data, artifact.media_type)
        if key not in seen:
            seen.add(key)
            images.append(artifact)
    return tuple(images)


def _stage(data: bytes, output_dir: Path, filename: str) -> Path:
    staging_path = output_dir / f".{filename}.{uuid4().hex}.tmp"
    with staging_path.open("xb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    return staging_path


def _available_ordinal(output_dir: Path, stem: str, image_count: int, has_text: bool) -> int:
    ordinal = 0
    while True:
        names = [
            _artifact_filename(stem, ordinal, "image", image_index)
            for image_index in range(1, image_count + 1)
        ]
        if has_text:
            names.insert(0, _artifact_filename(stem, ordinal, "text"))
        if not any((output_dir / name).exists() for name in names):
            return ordinal
        ordinal += 1


def publish_artifacts_new(
    output_dir: Path, stem: str, artifacts: RecoveredArtifacts, *, text_bom: bool = False
) -> tuple[tuple[Path, ...], tuple[str, ...]]:
    """Publish bounded source-derived artifacts without replacing user files."""
    destination_dir = Path(output_dir)
    destination_dir.mkdir(parents=True, exist_ok=True)
    staging_dir = destination_dir / f".{stem}.{uuid4().hex}.artifacts"
    staged = stage_artifacts_new(staging_dir, destination_dir, stem, artifacts, text_bom=text_bom)
    published = publish_staged_artifacts_new(destination_dir, staged)
    return tuple(entry.path for entry in published.entries), published.warnings


def stage_artifacts_new(
    staging_dir: Path,
    output_dir: Path,
    stem: str,
    artifacts: RecoveredArtifacts,
    *,
    text_bom: bool = False,
) -> StagedArtifacts:
    """Filter and stage source-derived artifacts in a worker-owned directory."""
    stage_root = Path(staging_dir)
    destination_dir = Path(output_dir)
    stage_root.mkdir(parents=True, exist_ok=False)
    warnings = list(artifacts.warnings)
    text_data = artifacts.text.encode("utf-8-sig" if text_bom else "utf-8", errors="replace") if artifacts.text else b""
    if len(text_data) > _MAX_TEXT_BYTES:
        warnings.append("text artifact exceeds 4 MiB and was omitted")
        text_data = b""
    images = _validated_images(artifacts, warnings)
    if not text_data and not images:
        return StagedArtifacts(stage_root, (), tuple(warnings))

    ordinal = _available_ordinal(destination_dir, stem, len(images), bool(text_data))
    staged: list[StagedArtifact] = []
    try:
        if text_data:
            name = _artifact_filename(stem, ordinal, "text")
            path = stage_root / "0.stage"
            atomic_publish_new(text_data, path)
            staged.append(
                StagedArtifact(
                    path,
                    name,
                    "text",
                    "text/plain",
                    artifacts.text_source_ranges,
                )
            )
        for image_index, artifact in enumerate(images, start=1):
            name = _artifact_filename(stem, ordinal, "image", image_index)
            path = stage_root / f"{len(staged)}.stage"
            atomic_publish_new(artifact.data, path)
            staged.append(
                StagedArtifact(path, name, artifact.kind, artifact.media_type, artifact.source_ranges, artifact.warnings)
            )
    except Exception:
        shutil.rmtree(stage_root, ignore_errors=True)
        raise
    return StagedArtifacts(stage_root, tuple(staged), tuple(warnings))


def publish_staged_artifacts_new(
    output_dir: Path,
    staged: StagedArtifacts,
) -> PublishedArtifacts:
    """Atomically publish staged artifacts while retaining each committed entry."""
    destination_dir = Path(output_dir)
    destination_dir.mkdir(parents=True, exist_ok=True)
    warnings = list(staged.warnings)
    published: list[PublishedArtifact] = []
    try:
        for entry in staged.entries:
            destination = destination_dir / entry.filename
            try:
                atomic_move_new(entry.staging_path, destination)
            except Exception as error:
                warnings.append(f"artifact_publish_error:{type(error).__name__}")
                break
            published.append(
                PublishedArtifact(
                    destination,
                    entry.kind,
                    entry.media_type,
                    entry.source_ranges,
                    entry.warnings,
                )
            )
    finally:
        shutil.rmtree(staged.staging_dir, ignore_errors=True)
    return PublishedArtifacts(tuple(published), tuple(warnings))
