from __future__ import annotations

from dataclasses import dataclass
from random import Random


Range = tuple[int, int]


@dataclass(frozen=True, slots=True)
class MutationSpec:
    seed: int
    deletions: tuple[Range, ...]
    replacements: tuple[Range, ...]
    zero_ranges: tuple[Range, ...]


def apply_mutation(data: bytes, spec: MutationSpec) -> bytes:
    """Apply source-coordinate deletions and deterministic same-length mutations."""
    _validate_ranges(data, spec)

    mutated = bytearray(data)
    random = Random(spec.seed)
    for start, end in spec.replacements:
        mutated[start:end] = bytes(random.randrange(256) for _ in range(end - start))
    for start, end in spec.zero_ranges:
        mutated[start:end] = b"\x00" * (end - start)

    parts: list[bytes] = []
    cursor = 0
    for start, end in spec.deletions:
        parts.append(bytes(mutated[cursor:start]))
        cursor = end
    parts.append(bytes(mutated[cursor:]))
    return b"".join(parts)


def _validate_ranges(data: bytes, spec: MutationSpec) -> None:
    named_ranges = (
        ("deletion", spec.deletions),
        ("replacement", spec.replacements),
        ("zero", spec.zero_ranges),
    )
    all_ranges: list[tuple[int, int, str]] = []
    for name, ranges in named_ranges:
        if not isinstance(ranges, tuple):
            raise ValueError(f"{name} ranges must be a tuple of integer pairs")
        previous_start = -1
        previous_end = -1
        for span in ranges:
            if (
                not isinstance(span, tuple)
                or len(span) != 2
                or type(span[0]) is not int
                or type(span[1]) is not int
            ):
                raise ValueError(f"{name} range must be an integer pair")
            start, end = span
            if start < 0 or end < start or end > len(data):
                raise ValueError(f"{name} range is outside source bounds: {(start, end)}")
            if start < previous_start:
                raise ValueError(f"{name} ranges must be sorted by source offset")
            if start < previous_end:
                raise ValueError(f"{name} ranges overlap: {(previous_start, previous_end)} and {(start, end)}")
            previous_start, previous_end = start, end
            all_ranges.append((start, end, name))

    all_ranges.sort(key=lambda item: (item[0], item[1]))
    for previous, current in zip(all_ranges, all_ranges[1:]):
        if current[0] < previous[1]:
            raise ValueError(
                "mutation ranges overlap: "
                f"{previous[2]} {previous[:2]} and {current[2]} {current[:2]}"
            )
