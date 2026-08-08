"""Bounded, source-only constraints for missing baseline JPEG Huffman tables.

The routines in this module deliberately infer only what the entropy grammar
proves.  They never create entropy bytes or inspect a comparison image.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from statistics import median

from recover_tool.formats.jpeg.coefficients import HuffmanTable, build_huffman_table


_MAX_HUFFMAN_BITS = 16
_MAX_DC_CATEGORY = 11


@dataclass(frozen=True, slots=True)
class DcAnchoredPrefix:
    """One legal partial DC codebook and its proven entropy cursor."""

    code_to_category: tuple[tuple[str, int], ...]
    next_bit: int
    completed_blocks: int
    last_dc: int
    variation_cost: int
    ac_nonzero_count: int = 0
    ac_weighted_energy: int = 0


@dataclass(frozen=True, slots=True)
class AcBlockEvidence:
    next_bit: int
    nonzero_count: int
    weighted_energy: int


def _entropy_bits(raw: bytes) -> str | None:
    """Return stuffed entropy bits, rejecting embedded markers."""
    logical = bytearray()
    offset = 0
    while offset < len(raw):
        value = raw[offset]
        if value != 0xFF:
            logical.append(value)
            offset += 1
            continue
        if offset + 1 >= len(raw) or raw[offset + 1] != 0x00:
            return None
        logical.append(0xFF)
        offset += 2
    return "".join(f"{value:08b}" for value in logical)


def _decode_symbol(
    bits: str,
    position: int,
    code_lookup: Mapping[str, int],
) -> tuple[int, int] | None:
    for length in range(1, _MAX_HUFFMAN_BITS + 1):
        end = position + length
        symbol = code_lookup.get(bits[position:end])
        if symbol is not None:
            return symbol, end
    return None


def _decode_known_ac_block(
    bits: str,
    position: int,
    code_lookup: Mapping[str, int],
) -> AcBlockEvidence | None:
    """Decode one sequential AC block and return the first following bit."""
    spectral = 1
    nonzero_count = 0
    weighted_energy = 0
    while spectral <= 63:
        decoded = _decode_symbol(bits, position, code_lookup)
        if decoded is None:
            return None
        symbol, position = decoded
        run, size = symbol >> 4, symbol & 0x0F
        if size == 0:
            if run == 15:
                spectral += 16
                if spectral > 64:
                    return None
                continue
            return AcBlockEvidence(position, nonzero_count, weighted_energy)
        if size > 10:
            return None
        spectral += run
        if spectral > 63 or position + size > len(bits):
            return None
        value = _receive_extend(bits[position : position + size])
        nonzero_count += 1
        weighted_energy += spectral * abs(value)
        position += size
        spectral += 1
    return AcBlockEvidence(position, nonzero_count, weighted_energy)


def _legal_code_addition(codebook: dict[str, int], code: str) -> bool:
    if any(code.startswith(existing) or existing.startswith(code) for existing in codebook):
        return False
    # JPEG disallows a DHT whose canonical tree consumes every codeword: the
    # all-ones code is reserved for marker padding.  This is the same
    # constraint enforced by ``build_huffman_table`` for serialized tables.
    occupied = sum(1 << (_MAX_HUFFMAN_BITS - len(existing)) for existing in codebook)
    occupied += 1 << (_MAX_HUFFMAN_BITS - len(code))
    return occupied < 1 << _MAX_HUFFMAN_BITS


@lru_cache(maxsize=65_536)
def _canonical_dc_codes_are_extendable(
    codes: tuple[str, ...],
    symbol_count: int | None,
) -> bool:
    observed: dict[int, tuple[int, ...]] = {}
    for code in codes:
        observed.setdefault(len(code), ())
        observed[len(code)] = (*observed[len(code)], int(code, 2))
    future_prefixes: dict[int, tuple[int, ...]] = {}
    for length in range(1, _MAX_HUFFMAN_BITS + 1):
        future_prefixes[length] = tuple(
            value >> (other_length - length)
            for other_length, other_values in observed.items()
            if other_length > length
            for value in other_values
        )

    @lru_cache(maxsize=None)
    def search(length: int, start_code: int, slots: int, symbols: int) -> bool:
        if length > _MAX_HUFFMAN_BITS:
            return symbols >= len(codes) and slots > 0 and (
                symbol_count is None or symbols == symbol_count
            )
        values = observed.get(length, ())
        maximum = min(slots, _MAX_DC_CATEGORY + 1 - symbols)
        if symbol_count is not None:
            maximum = min(maximum, symbol_count - symbols)
        later_prefixes = future_prefixes[length]
        if later_prefixes:
            maximum = min(maximum, min(later_prefixes) - start_code)
        minimum = max((value - start_code + 1 for value in values), default=0)
        if minimum > maximum or any(value < start_code for value in values):
            return False
        for count in range(minimum, maximum + 1):
            end_code = start_code + count
            next_slots = (slots - count) * 2
            # A full tree has no reserved all-ones padding code and is not a
            # legal JPEG DHT, even when no longer codes are needed.
            if next_slots <= 0:
                continue
            if search(length + 1, end_code << 1, next_slots, symbols + count):
                return True
        return False

    return search(1, 0, 2, 0)


def can_extend_to_canonical_dc_table(
    code_to_category: tuple[tuple[str, int], ...],
    *,
    symbol_count: int | None = None,
) -> bool:
    """Whether observed codewords fit at least one legal canonical DC DHT.

    A DHT stores counts by code length, then assigns codes consecutively at
    each length.  This routine enumerates only those count vectors that can
    still contain the observed leaves.  DC tables have at most twelve legal
    symbols, which keeps the proof search small and deterministic.
    """
    if (
        not code_to_category
        or len({category for _, category in code_to_category}) != len(code_to_category)
        or symbol_count is not None
        and (isinstance(symbol_count, bool) or not 1 <= symbol_count <= _MAX_DC_CATEGORY + 1)
        or symbol_count is not None
        and symbol_count < len(code_to_category)
    ):
        return False
    codes: list[str] = []
    for code, category in code_to_category:
        if not 0 <= category <= _MAX_DC_CATEGORY or not 1 <= len(code) <= _MAX_HUFFMAN_BITS:
            return False
        if any(bit not in "01" for bit in code):
            return False
        codes.append(code)
    if len(set(codes)) != len(codes):
        return False
    return _canonical_dc_codes_are_extendable(tuple(sorted(codes)), symbol_count)


def infer_canonical_dc_tables(
    code_to_category: tuple[tuple[str, int], ...],
    *,
    symbol_count: int,
    max_tables: int,
) -> tuple[HuffmanTable, ...]:
    """Complete a partial canonical DC mapping without manufacturing entropy.

    Only canonical count vectors compatible with the observed codewords are
    considered.  Unseen codewords receive the remaining legal DC categories
    in deterministic order; callers validate a completed table against the
    source entropy before publishing anything.
    """
    if (
        max_tables <= 0
        or not can_extend_to_canonical_dc_table(code_to_category, symbol_count=symbol_count)
    ):
        return ()
    observed = {code: category for code, category in code_to_category}
    values_by_length: dict[int, tuple[int, ...]] = {}
    for code in observed:
        values_by_length.setdefault(len(code), ())
        values_by_length[len(code)] = (*values_by_length[len(code)], int(code, 2))
    future_prefixes: dict[int, tuple[int, ...]] = {}
    for length in range(1, _MAX_HUFFMAN_BITS + 1):
        future_prefixes[length] = tuple(
            value >> (other_length - length)
            for other_length, values in values_by_length.items()
            if other_length > length
            for value in values
        )

    count_vectors: list[tuple[int, ...]] = []

    def visit(length: int, start_code: int, slots: int, used: int, counts: tuple[int, ...]) -> None:
        if len(count_vectors) >= max_tables:
            return
        if length > _MAX_HUFFMAN_BITS:
            if used == symbol_count and slots > 0:
                count_vectors.append(counts)
            return
        values = values_by_length.get(length, ())
        maximum = min(slots, symbol_count - used)
        later_prefixes = future_prefixes[length]
        if later_prefixes:
            maximum = min(maximum, min(later_prefixes) - start_code)
        minimum = max((value - start_code + 1 for value in values), default=0)
        if minimum > maximum or any(value < start_code for value in values):
            return
        for count in range(minimum, maximum + 1):
            next_slots = (slots - count) * 2
            if next_slots <= 0:
                continue
            visit(
                length + 1,
                (start_code + count) << 1,
                next_slots,
                used + count,
                counts + (count,),
            )

    visit(1, 0, 2, 0, ())
    tables: list[HuffmanTable] = []
    for counts in count_vectors:
        code = 0
        symbols: list[int] = []
        unused = iter(category for category in range(_MAX_DC_CATEGORY + 1) if category not in observed.values())
        try:
            for length, count in enumerate(counts, start=1):
                for current in range(code, code + count):
                    codeword = f"{current:0{length}b}"
                    symbols.append(observed[codeword] if codeword in observed else next(unused))
                code = (code + count) << 1
        except StopIteration:
            continue
        try:
            tables.append(build_huffman_table(b"\x00" + bytes(counts) + bytes(symbols)))
        except ValueError:
            continue
    return tuple(tables)


def _state_rank(candidate: DcAnchoredPrefix) -> tuple[int, int, int, tuple[tuple[str, int], ...]]:
    # DC predictors reset only at a restart marker.  Once the first block has
    # established the local level, small adjacent differences are stronger
    # source-derived evidence than an arbitrary short-code preference.
    return (
        candidate.variation_cost,
        len(candidate.code_to_category),
        sum(len(code) for code, _ in candidate.code_to_category),
        candidate.code_to_category,
    )


def select_dc_prefix_beam(
    candidates: tuple[DcAnchoredPrefix, ...],
    *,
    max_states: int,
) -> tuple[DcAnchoredPrefix, ...]:
    """Keep a bounded beam without collapsing every DC-smoothness mode."""
    if max_states <= 0:
        return ()
    if len(candidates) > max_states and len(candidates) >= 64:
        # Once the graph is large, structural ranking is the only bounded
        # approximation that preserves a path known to remain near the top of
        # the complete state graph.  Diversity is retained for small beams,
        # where it is useful and cheap.
        return tuple(sorted(candidates, key=_state_rank)[:max_states])
    center_nonzero = median(candidate.ac_nonzero_count for candidate in candidates)
    center_energy = median(candidate.ac_weighted_energy for candidate in candidates)

    def beam_rank(candidate: DcAnchoredPrefix) -> tuple[float, tuple[int, int, int, tuple[tuple[str, int], ...]]]:
        # Random bit offsets often create immediate EOBs.  Select candidates
        # close to the robust source-derived AC centre before structural ties.
        typicality = (
            abs(candidate.ac_nonzero_count - center_nonzero) / max(1, center_nonzero)
            + abs(candidate.ac_weighted_energy - center_energy) / max(1, center_energy)
        )
        return typicality, _state_rank(candidate)

    by_cost: dict[tuple[int, int], list[DcAnchoredPrefix]] = {}
    for candidate in sorted(candidates, key=beam_rank):
        # Costs that differ only by a small absolute amount at the same scale
        # are one mode; spreading the beam over every exact value would evict
        # normal high-contrast first-row transitions.
        by_cost.setdefault(
            (candidate.variation_cost.bit_length(), len(candidate.code_to_category)),
            [],
        ).append(candidate)
    selected: list[DcAnchoredPrefix] = []
    cursors = {cost: 0 for cost in by_cost}
    while len(selected) < max_states:
        added = False
        for cost in sorted(by_cost):
            cursor = cursors[cost]
            group = by_cost[cost]
            if cursor >= len(group):
                continue
            selected.append(group[cursor])
            cursors[cost] = cursor + 1
            added = True
            if len(selected) >= max_states:
                break
        if not added:
            break
    return tuple(sorted(selected, key=_state_rank))


def _receive_extend(bits: str) -> int:
    size = len(bits)
    if size == 0:
        return 0
    value = int(bits, 2)
    return value if value >= 1 << (size - 1) else value - (1 << size) + 1


def infer_dc_anchored_prefixes(
    entropy: bytes,
    ac_table: HuffmanTable,
    *,
    block_count: int,
    max_states: int = 256,
    minimum_code_length: int = 1,
    dc_symbol_count: int | None = None,
) -> tuple[DcAnchoredPrefix, ...]:
    """Infer legal DC code prefixes that land on known sequential-AC blocks.

    A baseline DC symbol is an unknown prefix code followed by ``category``
    amplitude bits.  If the matching AC table survives, a candidate DC choice
    is retained only when it reaches a complete legal AC block.  Repeated
    prefixes must retain the same category and all inferred codes stay
    prefix-free.  This makes the result useful as an evidence generator for a
    later full-table solver, while keeping the search bounded.
    """
    if (
        ac_table.table_class != 1
        or isinstance(block_count, bool)
        or not isinstance(block_count, int)
        or block_count <= 0
        or isinstance(max_states, bool)
        or not isinstance(max_states, int)
        or max_states <= 0
        or isinstance(minimum_code_length, bool)
        or not isinstance(minimum_code_length, int)
        or not 1 <= minimum_code_length <= _MAX_HUFFMAN_BITS
        or dc_symbol_count is not None
        and (isinstance(dc_symbol_count, bool) or not 1 <= dc_symbol_count <= _MAX_DC_CATEGORY + 1)
    ):
        return ()
    bits = _entropy_bits(entropy)
    if bits is None:
        return ()
    ac_lookup = {
        f"{code.code:0{code.bit_length}b}": code.symbol
        for code in ac_table.codes
    }
    states = (DcAnchoredPrefix((), 0, 0, 0, 0),)
    for _ in range(block_count):
        expanded: dict[tuple[tuple[tuple[str, int], ...], int], DcAnchoredPrefix] = {}
        for state in states:
            codebook = dict(state.code_to_category)
            assigned = set(codebook.values())
            for length in range(minimum_code_length, _MAX_HUFFMAN_BITS + 1):
                code_end = state.next_bit + length
                if code_end > len(bits):
                    break
                code = bits[state.next_bit:code_end]
                known_category = codebook.get(code)
                if known_category is None and not _legal_code_addition(codebook, code):
                    continue
                categories = (known_category,) if known_category is not None else tuple(
                    category for category in range(_MAX_DC_CATEGORY + 1) if category not in assigned
                )
                for category in categories:
                    assert category is not None
                    amplitude_end = code_end + category
                    if amplitude_end > len(bits):
                        continue
                    ac_evidence = _decode_known_ac_block(bits, amplitude_end, ac_lookup)
                    if ac_evidence is None:
                        continue
                    next_codebook = codebook if known_category is not None else {**codebook, code: category}
                    canonical = tuple(sorted(next_codebook.items()))
                    if not can_extend_to_canonical_dc_table(canonical, symbol_count=dc_symbol_count):
                        continue
                    delta = _receive_extend(bits[code_end:amplitude_end])
                    candidate = DcAnchoredPrefix(
                        canonical,
                        ac_evidence.next_bit,
                        state.completed_blocks + 1,
                        state.last_dc + delta,
                        state.variation_cost + (abs(delta) if state.completed_blocks else 0),
                        state.ac_nonzero_count + ac_evidence.nonzero_count,
                        state.ac_weighted_energy + ac_evidence.weighted_energy,
                    )
                    key = (canonical, ac_evidence.next_bit)
                    previous = expanded.get(key)
                    if previous is None or _state_rank(candidate) < _state_rank(previous):
                        expanded[key] = candidate
        if not expanded:
            return ()
        states = select_dc_prefix_beam(tuple(expanded.values()), max_states=max_states)
    return states
