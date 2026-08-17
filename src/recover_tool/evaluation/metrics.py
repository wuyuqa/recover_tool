from __future__ import annotations

from functools import lru_cache
from pathlib import Path
import re
import unicodedata

from PIL import Image


_WHITESPACE = re.compile(r"\s+")


def normalized_text_payload(payload: str) -> str:
    """Canonicalize text payloads before comparing their content."""
    line_endings = payload.replace("\r\n", "\n").replace("\r", "\n")
    return _WHITESPACE.sub(" ", unicodedata.normalize("NFC", line_endings))


def lcs_length(reference: str, recovered: str) -> int:
    """Return the exact longest-common-subsequence length."""
    if len(reference) < len(recovered):
        columns, rows = reference, recovered
    else:
        columns, rows = recovered, reference

    previous = [0] * (len(columns) + 1)
    for row_value in rows:
        current = [0]
        for index, column_value in enumerate(columns, start=1):
            if row_value == column_value:
                current.append(previous[index - 1] + 1)
            else:
                current.append(max(previous[index], current[-1]))
        previous = current
    return previous[-1]


def normalized_lcs(reference: str, recovered: str) -> float:
    """Return the LCS score normalized by the reference text length."""
    return lcs_length(reference, recovered) / max(1, len(reference))


def normalized_lcs_f1(reference: str, recovered: str) -> float:
    """Return a symmetric LCS score that penalizes candidate-only text."""
    return 2 * lcs_length(reference, recovered) / max(1, len(reference) + len(recovered))


def pixel_match(reference_path: Path, recovered_path: Path) -> float:
    """Return the exact per-channel RGB equality rate without resizing images."""
    with Image.open(reference_path) as reference, Image.open(recovered_path) as recovered:
        reference_rgb = reference.convert("RGB")
        recovered_rgb = recovered.convert("RGB")
        if reference_rgb.size != recovered_rgb.size:
            return 0.0

        matching_channels = sum(
            left == right
            for left, right in zip(reference_rgb.tobytes(), recovered_rgb.tobytes())
        )
        width, height = reference_rgb.size
        return matching_channels / (width * height * 3)


def _canonical_path_key(path: Path) -> str:
    return str(path.resolve()).replace("\\", "/").casefold()


def _maximum_weight_image_matching(
    reference_images: tuple[Path, ...], candidate_images: tuple[Path, ...]
) -> tuple[float, tuple[tuple[Path, Path | None], ...]]:
    """Return the maximum pixel-match score with lexical artifact tie-breaking."""
    if not reference_images:
        return 0.0, ()

    reference_images = tuple(sorted(reference_images, key=_canonical_path_key))
    candidate_images = tuple(sorted(candidate_images, key=_canonical_path_key))

    scores: tuple[tuple[float, ...], ...] = tuple(
        tuple(
            _safe_pixel_match(reference_path, candidate_path)
            for candidate_path in candidate_images
        )
        for reference_path in reference_images
    )
    candidate_count = len(candidate_images)
    unmatched = candidate_count + len(reference_images)

    @lru_cache(maxsize=None)
    def best_match(reference_index: int, used: frozenset[int]) -> tuple[float, tuple[int, ...]]:
        if reference_index == len(reference_images):
            return 0.0, ()

        tail_score, tail_assignment = best_match(reference_index + 1, used)
        best_score = tail_score
        best_assignment = (unmatched + reference_index, *tail_assignment)
        for candidate_index in range(candidate_count):
            if candidate_index in used:
                continue
            tail_score, tail_assignment = best_match(
                reference_index + 1, used | frozenset((candidate_index,))
            )
            score = scores[reference_index][candidate_index] + tail_score
            assignment = (candidate_index, *tail_assignment)
            if score > best_score + 1e-12 or (
                abs(score - best_score) <= 1e-12 and assignment < best_assignment
            ):
                best_score = score
                best_assignment = assignment
        return best_score, best_assignment

    score, assignment = best_match(0, frozenset())
    pairs = tuple(
        (reference_path, candidate_images[candidate_index] if candidate_index < candidate_count else None)
        for reference_path, candidate_index in zip(reference_images, assignment)
    )
    return score, pairs


def _image_match_rate(
    reference_images: tuple[Path, ...], candidate_images: tuple[Path, ...]
) -> float:
    if not reference_images:
        return 0.0
    score, _ = _maximum_weight_image_matching(reference_images, candidate_images)
    return score / len(reference_images)


def _safe_pixel_match(reference_path: Path, candidate_path: Path) -> float:
    try:
        return pixel_match(reference_path, candidate_path)
    except Exception:
        return 0.0


def weighted_content_score(
    reference_text: str,
    candidate_text: str,
    reference_images: tuple[Path, ...],
    candidate_images: tuple[Path, ...],
    *,
    reference_text_bytes: int | None = None,
) -> tuple[float, float, float, float]:
    """Score text and image artifacts with reference-payload weighting."""
    text_rate = normalized_lcs(
        normalized_text_payload(reference_text), normalized_text_payload(candidate_text)
    )
    image_rate = _image_match_rate(reference_images, candidate_images)
    text_bytes = (
        len(reference_text.encode("utf-8"))
        if reference_text_bytes is None
        else reference_text_bytes
    )
    image_bytes = sum(path.stat().st_size for path in reference_images)
    if reference_text and not reference_images:
        text_weight = 1.0
    elif reference_images and not reference_text:
        text_weight = 0.0
    elif not reference_text and not reference_images:
        text_weight = 0.0
    else:
        text_weight = text_bytes / max(1, text_bytes + image_bytes)
    combined = text_weight * text_rate + (1.0 - text_weight) * image_rate
    return combined, text_rate, image_rate, text_weight
