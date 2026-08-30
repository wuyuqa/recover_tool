"""Bounded, source-only constraints for missing baseline JPEG Huffman tables.

The routines in this module deliberately infer only what the entropy grammar
proves.  They never create entropy bytes or inspect a comparison image.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from functools import lru_cache
from itertools import permutations
from statistics import median
from typing import TypeVar

from recover_tool.formats.jpeg.coefficients import HuffmanTable, build_huffman_table
from recover_tool.formats.jpeg.model import JpegFrame, JpegScan


_MAX_HUFFMAN_BITS = 16
_MAX_DC_CATEGORY = 11
_MAX_AC_SYMBOLS = 162
_MAX_AC_INFERENCE_CODE_BITS = 8
_LEGAL_AC_SYMBOLS = frozenset(
    (0x00, 0xF0, *((run << 4) | size for run in range(16) for size in range(1, 11)))
)
_BoundaryState = TypeVar("_BoundaryState")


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
class YDcTableCandidate:
    """A completed luminance DC table and its source-proven prefix."""

    table: HuffmanTable
    decoded_blocks: int
    next_bit: int
    last_dc: int


@dataclass(frozen=True, slots=True)
class AcAnchoredPrefix:
    """One source-bit AC prefix with a legal, partially observed codebook."""

    code_to_symbol: tuple[tuple[str, int], ...]
    next_bit: int
    completed_blocks: int
    spectral: int = 1
    nonzero_count: int = 0
    weighted_energy: int = 0


@dataclass(frozen=True, slots=True)
class AcBoundaryPrefix:
    """AC block-boundary evidence with deferred codeword semantics."""

    codeword_domains: tuple[tuple[str, frozenset[int]], ...]
    next_bit: int
    completed_blocks: int
    spectral: int = 1


@dataclass(frozen=True, slots=True)
class ChromaBoundaryPrefix:
    """One Cb/Cr pair bounded entirely by source entropy positions."""

    next_bit: int
    dc_code_to_category: tuple[tuple[str, int], ...]
    ac_codeword_domains: tuple[tuple[str, frozenset[int]], ...]
    completed_blocks: int


@dataclass(frozen=True, slots=True)
class BaselineMcuPrefix:
    """A source-bit MCU prefix with separate luminance/chroma predictors."""

    next_bit: int
    y_dc_code_to_category: tuple[tuple[str, int], ...]
    chroma_dc_code_to_category: tuple[tuple[str, int], ...]
    ac_code_to_symbol: tuple[tuple[str, int], ...]
    y_dc_predictor: int
    cb_dc_predictor: int
    cr_dc_predictor: int
    completed_mcus: int
    variation_cost: int = 0
    ac_nonzero_count: int = 0
    ac_weighted_energy: int = 0
    ac_block_boundaries: tuple[tuple[int, int], ...] = ()
    chroma_dc_block_boundaries: tuple[tuple[int, int], ...] = ()
    y_block_boundaries: tuple[tuple[int, int], ...] = ()


@dataclass(frozen=True, slots=True)
class AcBlockEvidence:
    next_bit: int
    nonzero_count: int
    weighted_energy: int


@dataclass(frozen=True, slots=True)
class InterleavedYGroupEvidence:
    """Source-proven starts for groups of four 4:2:0 luminance blocks."""

    group_count: int
    y_group_starts: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class PreparedEntropy:
    bits: str
    source_bytes: int


@dataclass(frozen=True, slots=True)
class FullEntropyVerification:
    complete: bool
    decoded_mcus: int
    expected_mcus: int
    clean_end: bool
    consumed_bits: int


@dataclass(frozen=True, slots=True)
class EntropyMcuScan:
    decoded_mcus: int
    clean_end: bool
    consumed_bits: int


def score_interleaved_y_mcu_groups(
    entropy: bytes,
    y_dc_table: HuffmanTable,
    y_ac_table: HuffmanTable,
    *,
    max_groups: int = 8,
    max_chroma_bits: int = 512,
    minimum_chroma_bits: int = 4,
) -> InterleavedYGroupEvidence:
    """Find repeatable Y MCU groups while treating Cb/Cr bits as unknown.

    A headerless 4:2:0 stream retains the four luminance blocks per MCU even
    when both chroma Huffman tables are missing.  This bounded search verifies
    a candidate Y DC table against later source regions by looking for another
    complete four-block Y group after an unknown chroma span.  It records only
    source cursors and never interprets skipped bits as recovered samples.
    """
    if (
        not entropy
        or y_dc_table.table_class != 0
        or y_ac_table.table_class != 1
        or isinstance(max_groups, bool)
        or not isinstance(max_groups, int)
        or max_groups <= 0
        or isinstance(max_chroma_bits, bool)
        or not isinstance(max_chroma_bits, int)
        or max_chroma_bits < 0
        or isinstance(minimum_chroma_bits, bool)
        or not isinstance(minimum_chroma_bits, int)
        or minimum_chroma_bits < 0
        or minimum_chroma_bits > max_chroma_bits
    ):
        return InterleavedYGroupEvidence(0, ())
    bits = _entropy_bits(entropy)
    if bits is None:
        return InterleavedYGroupEvidence(0, ())
    dc_lookup = {
        f"{code.code:0{code.bit_length}b}": code.symbol
        for code in y_dc_table.codes
    }
    ac_lookup = {
        f"{code.code:0{code.bit_length}b}": code.symbol
        for code in y_ac_table.codes
    }

    def y_group_end(start: int) -> int | None:
        position = start
        for _ in range(4):
            decoded = _decode_symbol(bits, position, dc_lookup)
            if decoded is None:
                return None
            category, code_end = decoded
            amplitude_end = code_end + category
            if amplitude_end > len(bits):
                return None
            block = _decode_known_ac_block(bits, amplitude_end, ac_lookup)
            if block is None:
                return None
            position = block.next_bit
        return position

    first_end = y_group_end(0)
    if first_end is None:
        return InterleavedYGroupEvidence(0, ())
    # Keep source positions distinct and retain the shortest gap on ties. A
    # real chroma interval is bounded by the source bytes; no synthetic span
    # is introduced by this proof.
    frontier: dict[int, tuple[int, ...]] = {first_end: (0,)}
    best = (0,)
    for _ in range(1, max_groups):
        expanded: dict[int, tuple[int, ...]] = {}
        for previous_end, starts in frontier.items():
            stop = min(len(bits), previous_end + max_chroma_bits)
            for candidate_start in range(previous_end + minimum_chroma_bits, stop + 1):
                next_end = y_group_end(candidate_start)
                if next_end is None:
                    continue
                candidate = (*starts, candidate_start)
                current = expanded.get(next_end)
                if current is None or candidate < current:
                    expanded[next_end] = candidate
        if not expanded:
            break
        # The current Y table gives all parsing evidence.  A fixed cap keeps
        # adversarial entropy from growing the cross-MCU search without
        # choosing a particular candidate table by image appearance.
        frontier = dict(sorted(expanded.items(), key=lambda item: (item[1], item[0]))[:128])
        leading = min(frontier.values())
        if len(leading) > len(best):
            best = leading
    return InterleavedYGroupEvidence(len(best), best)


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


def prepare_entropy_bits(raw: bytes) -> PreparedEntropy | None:
    bits = _entropy_bits(raw)
    return None if bits is None else PreparedEntropy(bits, len(raw))


@lru_cache(maxsize=512)
def _huffman_prefix_lookup(
    counts: tuple[int, ...],
    symbols: tuple[int, ...],
) -> tuple[tuple[int, int], ...]:
    table = build_huffman_table(bytes([0]) + bytes(counts) + bytes(symbols))
    lookup = [(-1, 0)] * (1 << _MAX_HUFFMAN_BITS)
    for entry in table.codes:
        shift = _MAX_HUFFMAN_BITS - entry.bit_length
        start = entry.code << shift
        value = entry.symbol, entry.bit_length
        lookup[start : start + (1 << shift)] = [value] * (1 << shift)
    return tuple(lookup)


def _table_symbol(table: HuffmanTable, bits: str, position: int) -> tuple[int, int] | None:
    remaining = len(bits) - position
    if remaining <= 0:
        return None
    width = min(_MAX_HUFFMAN_BITS, remaining)
    prefix = bits[position : position + width]
    key = int(prefix, 2) << (_MAX_HUFFMAN_BITS - width)
    symbol, bit_length = _huffman_prefix_lookup(table.counts, table.symbols)[key]
    if bit_length == 0 or bit_length > remaining:
        return None
    return symbol, position + bit_length


def _skip_baseline_block(
    bits: str,
    position: int,
    dc_table: HuffmanTable,
    ac_table: HuffmanTable,
) -> int | None:
    decoded = _table_symbol(dc_table, bits, position)
    if decoded is None:
        return None
    category, position = decoded
    if category > _MAX_DC_CATEGORY or position + category > len(bits):
        return None
    position += category
    spectral = 1
    while spectral <= 63:
        decoded = _table_symbol(ac_table, bits, position)
        if decoded is None:
            return None
        symbol, position = decoded
        run, size = symbol >> 4, symbol & 0x0F
        if size == 0:
            if run == 0:
                return position
            if run != 15 or spectral + 16 > 64:
                return None
            spectral += 16
            continue
        if size > 10:
            return None
        spectral += run
        if spectral > 63 or position + size > len(bits):
            return None
        position += size
        spectral += 1
    return position


def verify_baseline_entropy(
    prepared: PreparedEntropy,
    frame: JpegFrame,
    scan: JpegScan,
    tables: Mapping[tuple[int, int], HuffmanTable],
) -> FullEntropyVerification:
    """Validate a baseline interleaved scan without allocating coefficients."""
    if (
        frame.marker != 0xC0
        or not frame.valid
        or not scan.valid
        or scan.spectral_start != 0
        or scan.spectral_end != 63
        or scan.successive_high != 0
        or scan.successive_low != 0
        or scan.component_ids != frame.component_ids
    ):
        return FullEntropyVerification(False, 0, 0, False, 0)
    components = {component.component_id: component for component in frame.components}
    hmax = max(component.horizontal_sampling for component in frame.components)
    vmax = max(component.vertical_sampling for component in frame.components)
    columns = (frame.width + 8 * hmax - 1) // (8 * hmax)
    rows = (frame.height + 8 * vmax - 1) // (8 * vmax)
    expected = columns * rows
    scanned = scan_baseline_entropy_mcus(prepared, frame, scan, tables)
    complete = scanned.clean_end and scanned.decoded_mcus == expected
    return FullEntropyVerification(
        complete,
        scanned.decoded_mcus,
        expected,
        scanned.clean_end,
        scanned.consumed_bits,
    )


def scan_baseline_entropy_mcus(
    prepared: PreparedEntropy,
    frame: JpegFrame,
    scan: JpegScan,
    tables: Mapping[tuple[int, int], HuffmanTable],
    *,
    maximum_mcus: int | None = None,
) -> EntropyMcuScan:
    """Scan complete MCU boundaries; frame dimensions do not affect parsing."""
    if (
        maximum_mcus is not None
        and (isinstance(maximum_mcus, bool) or not isinstance(maximum_mcus, int) or maximum_mcus <= 0)
    ):
        return EntropyMcuScan(0, False, 0)
    components = {component.component_id: component for component in frame.components}
    position = 0
    decoded_mcus = 0
    try:
        scan_tables = tuple(
            (
                components[item.component_id],
                tables[(0, item.dc_table_id)],
                tables[(1, item.ac_table_id)],
            )
            for item in scan.components
        )
    except KeyError:
        return EntropyMcuScan(0, False, 0)
    while position < len(prepared.bits):
        for component, dc_table, ac_table in scan_tables:
            for _ in range(component.horizontal_sampling * component.vertical_sampling):
                next_position = _skip_baseline_block(prepared.bits, position, dc_table, ac_table)
                if next_position is None:
                    return EntropyMcuScan(decoded_mcus, False, position)
                position = next_position
        decoded_mcus += 1
        padding = prepared.bits[position:]
        if len(padding) <= 7 and all(bit == "1" for bit in padding):
            return EntropyMcuScan(decoded_mcus, True, position)
        if maximum_mcus is not None and decoded_mcus >= maximum_mcus:
            return EntropyMcuScan(decoded_mcus, False, position)
    return EntropyMcuScan(decoded_mcus, position == len(prepared.bits), position)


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

    # A table budget must cover distinct canonical tree shapes before it
    # explores permutations within a single shape.  The old depth-first walk
    # returned the first shape's permutations only, which could permanently
    # hide a valid optimized DHT whose observed codes force a deeper branch.
    count_vectors = list(
        _canonical_count_vectors(
            tuple(sorted(observed)),
            symbol_count=symbol_count,
            max_vectors=min(4_096, max(512, max_tables * 64)),
        )
    )
    count_vectors.sort(
        key=lambda counts: (
            sum((index + 1) * count for index, count in enumerate(counts)),
            counts,
        )
    )
    if not count_vectors:
        return ()
    active_vectors = count_vectors[: min(len(count_vectors), max_tables)]
    tables_per_vector, vector_remainder = divmod(max_tables, len(active_vectors))
    tables: list[HuffmanTable] = []
    for vector_index, counts in enumerate(active_vectors):
        vector_budget = tables_per_vector + (1 if vector_index < vector_remainder else 0)
        if vector_budget <= 0:
            continue
        code = 0
        codewords: list[str] = []
        for length, count in enumerate(counts, start=1):
            codewords.extend(f"{current:0{length}b}" for current in range(code, code + count))
            code = (code + count) << 1
        missing_codes = [codeword for codeword in codewords if codeword not in observed]
        remaining = tuple(
            category for category in range(_MAX_DC_CATEGORY + 1) if category not in observed.values()
        )
        # Optimized JPEGs commonly reorder unseen categories. Enumerate those
        # assignments instead of forcing ascending order; later entropy
        # validation supplies the source-derived ranking.
        for permutation in permutations(remaining, len(missing_codes)):
            if len(tables) >= max_tables or vector_budget <= 0:
                break
            assignment = dict(zip(missing_codes, permutation))
            symbols = [
                observed[codeword] if codeword in observed else assignment[codeword]
                for codeword in codewords
            ]
            try:
                tables.append(build_huffman_table(b"\x00" + bytes(counts) + bytes(symbols)))
            except ValueError:
                continue
            vector_budget -= 1
        if len(tables) >= max_tables:
            break
    return tuple(tables)


@lru_cache(maxsize=65_536)
def _canonical_count_vectors(
    observed_codes: tuple[str, ...],
    *,
    symbol_count: int,
    max_vectors: int,
) -> tuple[tuple[int, ...], ...]:
    """Enumerate bounded canonical count vectors containing observed codes."""
    values_by_length: dict[int, tuple[int, ...]] = {}
    for code in observed_codes:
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

    vectors: list[tuple[int, ...]] = []

    def visit(length: int, start_code: int, slots: int, used: int, counts: tuple[int, ...]) -> None:
        if len(vectors) >= max_vectors:
            return
        if length > _MAX_HUFFMAN_BITS:
            if used == symbol_count and slots > 0:
                vectors.append(counts)
            return
        values = values_by_length.get(length, ())
        if any(value < start_code for value in values):
            return
        maximum = min(slots, symbol_count - used)
        later = future_prefixes[length]
        if later:
            maximum = min(maximum, min(later) - start_code)
        minimum = max((value - start_code + 1 for value in values), default=0)
        if minimum > maximum:
            return
        for count in range(minimum, maximum + 1):
            next_slots = (slots - count) * 2
            if next_slots <= 0:
                continue
            visit(length + 1, (start_code + count) << 1, next_slots, used + count, counts + (count,))

    visit(1, 0, 2, 0, ())
    return tuple(vectors)


def can_extend_to_canonical_ac_table(
    code_to_symbol: tuple[tuple[str, int], ...],
    *,
    symbol_count: int | None = None,
) -> bool:
    """Return whether observations fit a legal canonical baseline AC table."""
    if not code_to_symbol:
        return False
    if len({symbol for _, symbol in code_to_symbol}) != len(code_to_symbol):
        return False
    if any(symbol not in _LEGAL_AC_SYMBOLS for _, symbol in code_to_symbol):
        return False
    if symbol_count is None:
        symbol_count = len(code_to_symbol)
    if (
        isinstance(symbol_count, bool)
        or not 1 <= symbol_count <= _MAX_AC_SYMBOLS
        or symbol_count < len(code_to_symbol)
    ):
        return False
    codes = tuple(code for code, _ in code_to_symbol)
    if len(set(codes)) != len(codes):
        return False
    if any(not 1 <= len(code) <= _MAX_HUFFMAN_BITS or any(bit not in "01" for bit in code) for code in codes):
        return False
    return bool(
        _canonical_count_vectors(
            tuple(sorted(codes)),
            symbol_count=symbol_count,
            max_vectors=1,
        )
    )


def infer_ac_count_vector_candidates(
    code_to_symbol: tuple[tuple[str, int], ...],
    *,
    symbol_count: int,
    max_vectors: int = 32,
) -> tuple[tuple[int, ...], ...]:
    """Infer canonical AC count shapes without assigning unseen symbols.

    This is the inexpensive first stage of missing-table recovery.  Entropy
    evidence fixes codeword locations, while the returned vectors describe
    only how many canonical codes may exist at each length.  Symbol
    permutations are intentionally deferred until a candidate survives
    multi-block boundary checks.
    """
    if (
        not isinstance(code_to_symbol, tuple)
        or isinstance(symbol_count, bool)
        or not isinstance(symbol_count, int)
        or not 1 <= symbol_count <= _MAX_AC_SYMBOLS
        or isinstance(max_vectors, bool)
        or not isinstance(max_vectors, int)
        or max_vectors <= 0
    ):
        return ()
    if not code_to_symbol or len({code for code, _ in code_to_symbol}) != len(code_to_symbol):
        return ()
    if any(
        not isinstance(code, str)
        or not 1 <= len(code) <= _MAX_HUFFMAN_BITS
        or any(bit not in "01" for bit in code)
        or not isinstance(symbol, int)
        or symbol not in _LEGAL_AC_SYMBOLS
        for code, symbol in code_to_symbol
    ):
        return ()
    observed_codes = tuple(sorted(code for code, _ in code_to_symbol))
    return _canonical_count_vectors(
        observed_codes,
        symbol_count=symbol_count,
        max_vectors=max_vectors,
    )


def infer_canonical_ac_tables(
    code_to_symbol: tuple[tuple[str, int], ...],
    *,
    symbol_count: int,
    max_tables: int,
    preferred_symbols: tuple[int, ...] | None = None,
    count_vectors: tuple[tuple[int, ...], ...] | None = None,
) -> tuple[HuffmanTable, ...]:
    """Complete a partial AC mapping using only legal canonical tables."""
    if (
        max_tables <= 0
        or not can_extend_to_canonical_ac_table(code_to_symbol, symbol_count=symbol_count)
    ):
        return ()
    observed = {code: symbol for code, symbol in code_to_symbol}
    preferred = tuple(dict.fromkeys(preferred_symbols or ()))
    unused = [
        *[symbol for symbol in preferred if symbol in _LEGAL_AC_SYMBOLS and symbol not in observed.values()],
        *[
            symbol
            for symbol in sorted(_LEGAL_AC_SYMBOLS)
            if symbol not in observed.values() and symbol not in preferred
        ],
    ]
    tables: list[HuffmanTable] = []
    vectors = count_vectors or infer_ac_count_vector_candidates(
        code_to_symbol, symbol_count=symbol_count, max_vectors=max_tables
    )
    for counts in vectors:
        code = 0
        symbols: list[int] = []
        unused_index = 0
        try:
            for length, count in enumerate(counts, start=1):
                for current in range(code, code + count):
                    codeword = f"{current:0{length}b}"
                    if codeword in observed:
                        symbols.append(observed[codeword])
                    else:
                        symbols.append(unused[unused_index])
                        unused_index += 1
                code = (code + count) << 1
            payload = b"\x10" + bytes(counts) + bytes(symbols)
            tables.append(build_huffman_table(payload))
        except (IndexError, ValueError):
            continue
    return tuple(tables)


_AC_INFERENCE_SYMBOLS = (
    0xF0,
    *((run << 4) | size for run in range(4) for size in range(1, 5)),
    0x00,
)


def _spread_boundary_states(
    states: tuple[_BoundaryState, ...] | list[_BoundaryState],
    *,
    max_states: int,
    position: Callable[[_BoundaryState], object],
) -> tuple[_BoundaryState, ...]:
    """Retain source cursors across a span instead of preferring short parses."""
    ordered = tuple(sorted(states, key=position))
    if len(ordered) <= max_states:
        return ordered
    return tuple(
        ordered[round(index * (len(ordered) - 1) / (max_states - 1))]
        for index in range(max_states)
    )


def infer_ac_boundary_prefixes(
    entropy: bytes,
    *,
    start_bit: int,
    block_count: int,
    max_states: int = 128,
    maximum_end: int | None = None,
    allowed_symbols: tuple[int, ...] | None = None,
    ac_symbol_count: int | None = None,
    required_end: int | None = None,
    initial_code_to_symbol: tuple[tuple[str, int], ...] = (),
    initial_codeword_domains: tuple[tuple[str, frozenset[int]], ...] = (),
) -> tuple[AcBoundaryPrefix, ...]:
    """Infer sequential AC block ends before completing a Huffman table.

    The parser carries legal run/size domains for each observed codeword and
    only commits a singleton when a source boundary makes that meaning
    unavoidable.  It is deliberately independent of DC predictors and is
    suitable for validating Cb/Cr spans between known luminance MCU groups.
    """
    if (
        isinstance(start_bit, bool)
        or not isinstance(start_bit, int)
        or start_bit < 0
        or isinstance(block_count, bool)
        or not isinstance(block_count, int)
        or block_count <= 0
        or isinstance(max_states, bool)
        or not isinstance(max_states, int)
        or max_states <= 0
        or maximum_end is not None and maximum_end < start_bit
        or allowed_symbols is not None
        and (
            not allowed_symbols
            or any(symbol not in _LEGAL_AC_SYMBOLS for symbol in allowed_symbols)
        )
        or ac_symbol_count is not None
        and (not 1 <= ac_symbol_count <= _MAX_AC_SYMBOLS)
        or required_end is not None and required_end < start_bit
        or initial_code_to_symbol
        and not can_extend_to_canonical_ac_table(
            initial_code_to_symbol, symbol_count=ac_symbol_count
        )
        or initial_codeword_domains
        and (
            len({code for code, _ in initial_codeword_domains}) != len(initial_codeword_domains)
            or any(
                not code
                or len(code) > _MAX_HUFFMAN_BITS
                or any(bit not in "01" for bit in code)
                or not domain
                or any(symbol not in _LEGAL_AC_SYMBOLS for symbol in domain)
                for code, domain in initial_codeword_domains
            )
            or any(
                left != right and (left.startswith(right) or right.startswith(left))
                for left, _ in initial_codeword_domains
                for right, _ in initial_codeword_domains
            )
        )
    ):
        return ()
    bits = _entropy_bits(entropy)
    if bits is None or start_bit >= len(bits):
        return ()
    seeded_domains = dict(initial_codeword_domains)
    for code, symbol in initial_code_to_symbol:
        domain = seeded_domains.get(code)
        if domain is not None and symbol not in domain:
            return ()
        seeded_domains[code] = frozenset((symbol,))
    states = (
        AcBoundaryPrefix(
            tuple(sorted(seeded_domains.items())),
            start_bit,
            0,
        ),
    )
    symbols = tuple(dict.fromkeys(allowed_symbols)) if allowed_symbols is not None else tuple(sorted(_LEGAL_AC_SYMBOLS))
    for _ in range(block_count):
        completed: dict[tuple[tuple[tuple[str, frozenset[int]], ...], int], AcBoundaryPrefix] = {}
        frontier = states
        for _step in range(64):
            expanded: list[AcBoundaryPrefix] = []
            for state in frontier:
                domains = dict(state.codeword_domains)
                for length in range(1, min(_MAX_HUFFMAN_BITS, len(bits) - state.next_bit) + 1):
                    code_end = state.next_bit + length
                    code = bits[state.next_bit:code_end]
                    if code not in domains and any(
                        code.startswith(existing) or existing.startswith(code) for existing in domains
                    ):
                        continue
                    domain = domains.get(code, frozenset(symbols))
                    for symbol in domain:
                        run, size = symbol >> 4, symbol & 0x0F
                        if symbol == 0x00:
                            if maximum_end is not None and code_end > maximum_end:
                                continue
                            next_domains = {**domains, code: frozenset((symbol,))}
                            if ac_symbol_count is not None and not _canonical_count_vectors(
                                tuple(sorted(next_domains)),
                                symbol_count=ac_symbol_count,
                                max_vectors=1,
                            ):
                                continue
                            candidate = AcBoundaryPrefix(
                                tuple(sorted(next_domains.items())),
                                code_end,
                                state.completed_blocks + 1,
                            )
                            if required_end is None or candidate.next_bit == required_end:
                                completed[(candidate.codeword_domains, candidate.next_bit)] = candidate
                            continue
                        if symbol == 0xF0:
                            spectral = state.spectral + 16
                            next_bit = code_end
                        else:
                            spectral = state.spectral + run + 1
                            next_bit = code_end + size
                        if spectral > 64 or next_bit > len(bits):
                            continue
                        if maximum_end is not None and next_bit > maximum_end:
                            continue
                        next_domains = {**domains, code: frozenset((symbol,))}
                        if ac_symbol_count is not None and not _canonical_count_vectors(
                            tuple(sorted(next_domains)),
                            symbol_count=ac_symbol_count,
                            max_vectors=1,
                        ):
                            continue
                        expanded.append(
                            AcBoundaryPrefix(tuple(sorted(next_domains.items())), next_bit, state.completed_blocks, spectral)
                        )
            if completed and required_end is None:
                break
            if not expanded:
                break
            frontier = _spread_boundary_states(
                expanded,
                max_states=max_states,
                position=lambda item: (item.next_bit, len(item.codeword_domains)),
            )
        if not completed:
            return ()
        states = _spread_boundary_states(
            tuple(completed.values()),
            max_states=max_states,
            position=lambda item: (item.next_bit, item.codeword_domains),
        )
    if maximum_end is not None:
        states = tuple(state for state in states if state.next_bit <= maximum_end)
    if required_end is not None:
        states = tuple(state for state in states if state.next_bit == required_end)
    return states


def infer_chroma_boundary_prefixes(
    entropy: bytes,
    *,
    start_bit: int,
    block_count: int = 2,
    dc_symbol_count: int = 8,
    max_states: int = 64,
    expected_end: int | None = None,
    ac_allowed_symbols: tuple[int, ...] | None = None,
    ac_symbol_count: int | None = None,
    initial_states: tuple[ChromaBoundaryPrefix, ...] | None = None,
) -> tuple[ChromaBoundaryPrefix, ...]:
    """Infer bounded Cb/Cr DC+AC boundaries without completing AC symbols."""
    if (
        block_count <= 0
        or max_states <= 0
        or not 1 <= dc_symbol_count <= _MAX_DC_CATEGORY + 1
        or expected_end is not None and expected_end < start_bit
        or initial_states is not None
        and (
            not initial_states
            or any(state.next_bit != start_bit for state in initial_states)
        )
    ):
        return ()
    bits = _entropy_bits(entropy)
    if bits is None or start_bit < 0 or start_bit >= len(bits):
        return ()
    states = initial_states or (ChromaBoundaryPrefix(start_bit, (), (), 0),)
    for _ in range(block_count):
        expanded: dict[tuple[object, ...], ChromaBoundaryPrefix] = {}
        for state in states:
            mapping = dict(state.dc_code_to_category)
            assigned = set(mapping.values())
            for length in range(1, min(_MAX_HUFFMAN_BITS, len(bits) - state.next_bit) + 1):
                code_end = state.next_bit + length
                code = bits[state.next_bit:code_end]
                known = mapping.get(code)
                if known is None and not _legal_code_addition(mapping, code):
                    continue
                # Chroma DC category 0 is disproportionately common, but
                # optimized JPEGs may assign it to a later canonical code.
                # Keep it separate from the generic category ordering so a
                # short false EOB parse cannot consume the complete beam.
                categories = (known,) if known is not None else tuple(
                    sorted(
                        (value for value in range(_MAX_DC_CATEGORY + 1) if value not in assigned),
                        key=lambda value: (value != 0, value),
                    )
                )
                for category in categories:
                    ac_start = code_end + category
                    if ac_start > len(bits):
                        continue
                    next_mapping = mapping if known is not None else {**mapping, code: category}
                    canonical = tuple(sorted(next_mapping.items()))
                    if not can_extend_to_canonical_dc_table(canonical, symbol_count=dc_symbol_count):
                        continue
                    known_ac = tuple(
                        (code, next(iter(domain)))
                        for code, domain in state.ac_codeword_domains
                        if len(domain) == 1
                    )
                    if not can_extend_to_canonical_ac_table(
                        known_ac, symbol_count=ac_symbol_count
                    ):
                        known_ac = ()
                    for ac_state in infer_ac_boundary_prefixes(
                        entropy,
                        start_bit=ac_start,
                        block_count=1,
                        max_states=max_states,
                        maximum_end=expected_end,
                        allowed_symbols=ac_allowed_symbols,
                        ac_symbol_count=ac_symbol_count,
                        initial_code_to_symbol=known_ac,
                        initial_codeword_domains=state.ac_codeword_domains,
                        required_end=expected_end if state.completed_blocks + 1 == block_count else None,
                    ):
                        if expected_end is not None and ac_state.next_bit > expected_end:
                            continue
                        domains = dict(state.ac_codeword_domains)
                        compatible = True
                        for ac_code, domain in ac_state.codeword_domains:
                            existing = domains.get(ac_code)
                            if existing is not None and not (existing & domain):
                                compatible = False
                                break
                            domains[ac_code] = domain if existing is None else existing & domain
                        if not compatible:
                            continue
                        candidate = ChromaBoundaryPrefix(
                            ac_state.next_bit,
                            canonical,
                            tuple(sorted(domains.items())),
                            state.completed_blocks + 1,
                        )
                        key = (candidate.next_bit, candidate.dc_code_to_category, candidate.ac_codeword_domains)
                        expanded[key] = candidate
        if not expanded:
            return ()
        groups: dict[tuple[int, int, tuple[tuple[int, int], ...]], list[ChromaBoundaryPrefix]] = {}
        for candidate in expanded.values():
            shape = tuple(sorted((len(code), category) for code, category in candidate.dc_code_to_category))
            groups.setdefault(
                (candidate.next_bit, len(candidate.ac_codeword_domains), shape), []
            ).append(candidate)
        representatives = tuple(
            min(values, key=lambda item: (len(item.dc_code_to_category), item.dc_code_to_category))
            for _, values in sorted(groups.items())
        )
        states = _spread_boundary_states(
            representatives,
            max_states=max_states,
            position=lambda item: (
                item.next_bit,
                len(item.dc_code_to_category),
                len(item.ac_codeword_domains),
            ),
        )
    if expected_end is not None:
        return tuple(state for state in states if state.next_bit == expected_end)
    return states


def extend_chroma_boundary_prefixes(
    entropy: bytes,
    initial_states: tuple[ChromaBoundaryPrefix, ...],
    *,
    block_count: int = 2,
    dc_symbol_count: int = 8,
    max_states: int = 64,
) -> tuple[ChromaBoundaryPrefix, ...]:
    """Extend shared chroma-table constraints through later source blocks."""
    if not initial_states or block_count <= 0 or max_states <= 0:
        return ()
    bits = _entropy_bits(entropy)
    if bits is None:
        return ()
    states = initial_states
    for _ in range(block_count):
        expanded: dict[tuple[object, ...], ChromaBoundaryPrefix] = {}
        for state in states:
            if state.next_bit >= len(bits):
                continue
            mapping = dict(state.dc_code_to_category)
            assigned = set(mapping.values())
            for length in range(1, min(_MAX_HUFFMAN_BITS, len(bits) - state.next_bit) + 1):
                code_end = state.next_bit + length
                code = bits[state.next_bit:code_end]
                known = mapping.get(code)
                if known is None and not _legal_code_addition(mapping, code):
                    continue
                categories = (known,) if known is not None else tuple(
                    value for value in range(_MAX_DC_CATEGORY + 1) if value not in assigned
                )
                for category in categories:
                    ac_start = code_end + category
                    if ac_start > len(bits):
                        continue
                    next_mapping = mapping if known is not None else {**mapping, code: category}
                    canonical = tuple(sorted(next_mapping.items()))
                    if not can_extend_to_canonical_dc_table(canonical, symbol_count=dc_symbol_count):
                        continue
                    for ac_state in infer_ac_boundary_prefixes(
                        entropy, start_bit=ac_start, block_count=1, max_states=max_states
                    ):
                        domains = dict(state.ac_codeword_domains)
                        compatible = True
                        for ac_code, domain in ac_state.codeword_domains:
                            previous = domains.get(ac_code)
                            if previous is not None and not (previous & domain):
                                compatible = False
                                break
                            domains[ac_code] = domain if previous is None else previous & domain
                        if not compatible:
                            continue
                        candidate = ChromaBoundaryPrefix(
                            ac_state.next_bit,
                            canonical,
                            tuple(sorted(domains.items())),
                            state.completed_blocks + 1,
                        )
                        expanded[(candidate.next_bit, candidate.dc_code_to_category, candidate.ac_codeword_domains)] = candidate
        if not expanded:
            return ()
        states = _spread_boundary_states(
            tuple(expanded.values()),
            max_states=max_states,
            position=lambda item: (item.next_bit, len(item.dc_code_to_category), len(item.ac_codeword_domains)),
        )
    return states


def screen_chroma_boundaries(
    entropy: bytes,
    candidates: tuple[ChromaBoundaryPrefix, ...],
    *,
    expected_end: int,
) -> tuple[ChromaBoundaryPrefix, ...]:
    """Keep Cb/Cr parses that reach a separately proven next-Y boundary."""
    if expected_end < 0:
        return ()
    return tuple(candidate for candidate in candidates if candidate.next_bit == expected_end)


def intersect_chroma_boundary_sequences(
    groups: tuple[tuple[ChromaBoundaryPrefix, ...], ...],
    *,
    max_states: int = 128,
) -> tuple[ChromaBoundaryPrefix, ...]:
    """Intersect DC and AC domains from successive source-proven MCU spans."""
    if not groups or max_states <= 0 or any(not group for group in groups):
        return ()
    states = groups[0]
    for group in groups[1:]:
        combined: dict[tuple[object, ...], ChromaBoundaryPrefix] = {}
        for left in states:
            left_dc = dict(left.dc_code_to_category)
            left_ac = dict(left.ac_codeword_domains)
            for right in group:
                right_dc = dict(right.dc_code_to_category)
                if any(left_dc.get(code) != category for code, category in right_dc.items() if code in left_dc):
                    continue
                merged_dc = {**left_dc, **right_dc}
                if not can_extend_to_canonical_dc_table(
                    tuple(sorted(merged_dc.items())), symbol_count=8
                ):
                    continue
                merged_ac = dict(left_ac)
                valid = True
                for code, domain in right.ac_codeword_domains:
                    existing = merged_ac.get(code)
                    if existing is not None and not (existing & domain):
                        valid = False
                        break
                    merged_ac[code] = domain if existing is None else existing & domain
                if not valid:
                    continue
                candidate = ChromaBoundaryPrefix(
                    right.next_bit,
                    tuple(sorted(merged_dc.items())),
                    tuple(sorted(merged_ac.items())),
                    left.completed_blocks + right.completed_blocks,
                )
                key = (candidate.next_bit, candidate.dc_code_to_category, candidate.ac_codeword_domains)
                combined[key] = candidate
        if not combined:
            return ()
        states = _spread_boundary_states(
            tuple(combined.values()),
            max_states=max_states,
            position=lambda item: (
                item.next_bit,
                len(item.dc_code_to_category),
                len(item.ac_codeword_domains),
            ),
        )
    return states


def infer_ac_anchored_prefixes(
    entropy: bytes,
    *,
    block_count: int,
    max_states: int = 128,
    start_bit: int = 0,
    minimum_code_length: int = 1,
    ac_symbol_count: int | None = None,
    initial_code_to_symbol: tuple[tuple[str, int], ...] = (),
    allowed_symbols: tuple[int, ...] | None = None,
) -> tuple[AcAnchoredPrefix, ...]:
    """Infer unknown sequential AC prefixes from a known bit cursor.

    This is intentionally a bounded evidence generator. New symbols are
    limited to common baseline run/size pairs; callers must still complete and
    decode a table before publishing a colour candidate.
    """
    if initial_code_to_symbol and not can_extend_to_canonical_ac_table(
        initial_code_to_symbol,
        symbol_count=ac_symbol_count,
    ):
        return ()
    if (
        isinstance(block_count, bool)
        or not isinstance(block_count, int)
        or block_count <= 0
        or isinstance(max_states, bool)
        or not isinstance(max_states, int)
        or max_states <= 0
        or isinstance(start_bit, bool)
        or not isinstance(start_bit, int)
        or start_bit < 0
        or isinstance(minimum_code_length, bool)
        or not isinstance(minimum_code_length, int)
        or not 1 <= minimum_code_length <= _MAX_AC_INFERENCE_CODE_BITS
        or ac_symbol_count is not None
        and (isinstance(ac_symbol_count, bool) or not 1 <= ac_symbol_count <= _MAX_AC_SYMBOLS)
        or allowed_symbols is not None
        and (
            not allowed_symbols
            or any(
                isinstance(symbol, bool)
                or not isinstance(symbol, int)
                or symbol not in _LEGAL_AC_SYMBOLS
                for symbol in allowed_symbols
            )
        )
    ):
        return ()
    bits = _entropy_bits(entropy)
    if bits is None or start_bit >= len(bits):
        return ()
    proof_symbol_count = ac_symbol_count if ac_symbol_count is not None else _MAX_AC_SYMBOLS
    if allowed_symbols is not None:
        # The caller's order is source DHT canonical order and is useful when
        # several unseen symbols satisfy the same local grammar.  Preserve it
        # instead of replacing it with numeric order, but try the two symbols
        # that most often anchor a chroma block before the remaining source
        # order.  The set remains source-derived; this only changes bounded
        # beam tie-breaking.
        unique_symbols = tuple(dict.fromkeys(allowed_symbols))
        symbol_pool = tuple(
            symbol
            for symbol in (0x00, 0xF0)
            if symbol in unique_symbols
        ) + tuple(symbol for symbol in unique_symbols if symbol not in {0x00, 0xF0})
    else:
        symbol_pool = _AC_INFERENCE_SYMBOLS

    states = (AcAnchoredPrefix(tuple(sorted(initial_code_to_symbol)), start_bit, 0),)
    completion_cap = max_states * 256
    for _ in range(block_count):
        completed: dict[tuple[tuple[tuple[str, int], ...], int], AcAnchoredPrefix] = {}
        frontier = states
        for _step in range(64):
            expanded: list[AcAnchoredPrefix] = []
            for state in frontier:
                if len(completed) >= completion_cap:
                    break
                if state.next_bit >= len(bits):
                    continue
                codebook = dict(state.code_to_symbol)
                assigned = set(codebook.values())
                for length in range(
                    minimum_code_length,
                    min(_MAX_AC_INFERENCE_CODE_BITS, len(bits) - state.next_bit) + 1,
                ):
                    if len(completed) >= completion_cap:
                        break
                    code = bits[state.next_bit : state.next_bit + length]
                    known = codebook.get(code)
                    if known is None and not _legal_code_addition(codebook, code):
                        continue
                    symbols = (known,) if known is not None else tuple(
                        symbol for symbol in symbol_pool if symbol not in assigned
                    )
                    for symbol in symbols:
                        assert symbol is not None
                        run, size = symbol >> 4, symbol & 0x0F
                        symbol_end = state.next_bit + length
                        next_map = codebook if known is not None else {**codebook, code: symbol}
                        if symbol == 0x00:
                            canonical_map = tuple(sorted(next_map.items()))
                            if not can_extend_to_canonical_ac_table(
                                canonical_map,
                                symbol_count=proof_symbol_count,
                            ):
                                continue
                            candidate = AcAnchoredPrefix(
                                canonical_map,
                                symbol_end,
                                state.completed_blocks + 1,
                                1,
                                state.nonzero_count,
                                state.weighted_energy,
                            )
                            key = (candidate.code_to_symbol, candidate.next_bit)
                            previous = completed.get(key)
                            if previous is None or _ac_state_rank(candidate) < _ac_state_rank(previous):
                                completed[key] = candidate
                            if len(completed) >= completion_cap:
                                break
                            continue
                        if symbol == 0xF0:
                            next_spectral = state.spectral + 16
                            if next_spectral > 64:
                                continue
                        else:
                            if size == 0 or size > 10 or run > 15:
                                continue
                            amplitude_end = symbol_end + size
                            if amplitude_end > len(bits):
                                continue
                            next_spectral = state.spectral + run + 1
                            if next_spectral > 64:
                                continue
                        expanded.append(
                            AcAnchoredPrefix(
                                tuple(sorted(next_map.items())),
                                symbol_end + (0 if symbol == 0xF0 else size),
                                state.completed_blocks,
                                next_spectral,
                                state.nonzero_count + (0 if symbol == 0xF0 else 1),
                                state.weighted_energy + (0 if symbol == 0xF0 else next_spectral),
                            )
                        )
            if len(completed) >= completion_cap or not expanded:
                break
            frontier = _select_ac_state_beam(
                tuple(expanded),
                max_states=max(32, max_states * 8),
            )
        if not completed:
            return ()
        states = _select_ac_state_beam(tuple(completed.values()), max_states=max_states)
    return states


def infer_known_dc_ac_prefixes(
    entropy: bytes,
    dc_table: HuffmanTable,
    *,
    block_count: int,
    max_states: int = 128,
    start_bit: int = 0,
    ac_symbol_count: int | None = None,
    initial_code_to_symbol: tuple[tuple[str, int], ...] = (),
    allowed_symbols: tuple[int, ...] | None = None,
) -> tuple[AcAnchoredPrefix, ...]:
    """Infer a shared AC table after consecutive blocks with a known DC table.

    Each DC code and its amplitude width are decoded from the surviving DHT
    before the unknown AC parser runs.  Consequently every returned boundary
    is anchored in source entropy, rather than in an assumed Annex-K AC table.
    """
    if (
        dc_table.table_class != 0
        or not dc_table.codes
        or isinstance(block_count, bool)
        or not isinstance(block_count, int)
        or block_count <= 0
        or isinstance(max_states, bool)
        or not isinstance(max_states, int)
        or max_states <= 0
        or isinstance(start_bit, bool)
        or not isinstance(start_bit, int)
        or start_bit < 0
        or initial_code_to_symbol
        and not can_extend_to_canonical_ac_table(
            initial_code_to_symbol,
            symbol_count=ac_symbol_count,
        )
    ):
        return ()
    bits = _entropy_bits(entropy)
    if bits is None or start_bit >= len(bits):
        return ()
    dc_lookup = {
        f"{code.code:0{code.bit_length}b}": code.symbol
        for code in dc_table.codes
    }
    states = (AcAnchoredPrefix(tuple(sorted(initial_code_to_symbol)), start_bit, 0),)
    for _ in range(block_count):
        expanded: list[AcAnchoredPrefix] = []
        for state in states:
            decoded_dc = _decode_symbol(bits, state.next_bit, dc_lookup)
            if decoded_dc is None:
                continue
            category, dc_end = decoded_dc
            ac_start = dc_end + category
            if ac_start > len(bits):
                continue
            for ac_state in infer_ac_anchored_prefixes(
                entropy,
                block_count=1,
                max_states=max_states,
                start_bit=ac_start,
                ac_symbol_count=ac_symbol_count,
                initial_code_to_symbol=state.code_to_symbol,
                allowed_symbols=allowed_symbols,
            ):
                expanded.append(
                    AcAnchoredPrefix(
                        ac_state.code_to_symbol,
                        ac_state.next_bit,
                        state.completed_blocks + 1,
                        1,
                        state.nonzero_count + ac_state.nonzero_count,
                        state.weighted_energy + ac_state.weighted_energy,
                    )
                )
        if not expanded:
            return ()
        states = _select_ac_state_beam(tuple(expanded), max_states=max_states)
    return states


def screen_ac_table_candidates(
    entropy: bytes,
    candidates: tuple[HuffmanTable, ...],
    boundaries: tuple[tuple[int, int], ...],
) -> tuple[HuffmanTable, ...]:
    """Keep AC tables that reproduce every source-proven block boundary.

    ``boundaries`` are bit offsets captured while decoding DC and other
    components.  Requiring the candidate AC table to end each block at the
    same source bit rejects locally plausible tables before they reach the
    JPEG writer or the candidate ranker.
    """
    if not candidates or not boundaries:
        return ()
    bits = _entropy_bits(entropy)
    if bits is None:
        return ()
    verified: list[HuffmanTable] = []
    for table in candidates:
        lookup = {
            f"{code.code:0{code.bit_length}b}": code.symbol
            for code in table.codes
        }
        if all(
            (evidence := _decode_known_ac_block(bits, start, lookup)) is not None
            and evidence.next_bit == end
            for start, end in boundaries
        ):
            verified.append(table)
    return tuple(verified)


def screen_dc_table_candidates(
    entropy: bytes,
    candidates: tuple[HuffmanTable, ...],
    ac_table: HuffmanTable,
    boundaries: tuple[tuple[int, int], ...],
) -> tuple[HuffmanTable, ...]:
    """Keep DC tables whose blocks terminate at source-proven AC boundaries."""
    if not candidates or ac_table.table_class != 1 or not boundaries:
        return ()
    bits = _entropy_bits(entropy)
    if bits is None:
        return ()
    ac_lookup = {
        f"{code.code:0{code.bit_length}b}": code.symbol
        for code in ac_table.codes
    }
    verified: list[HuffmanTable] = []
    for table in candidates:
        dc_lookup = {
            f"{code.code:0{code.bit_length}b}": code.symbol
            for code in table.codes
        }
        valid = True
        for start, expected_end in boundaries:
            decoded = _decode_symbol(bits, start, dc_lookup)
            if decoded is None:
                valid = False
                break
            category, code_end = decoded
            amplitude_end = code_end + category
            if amplitude_end > len(bits):
                valid = False
                break
            evidence = _decode_known_ac_block(bits, amplitude_end, ac_lookup)
            if evidence is None or evidence.next_bit != expected_end:
                valid = False
                break
        if valid:
            verified.append(table)
    return tuple(verified)


def screen_joint_mcu_candidates(
    entropy: bytes,
    y_ac_table: HuffmanTable,
    candidates: tuple[BaselineMcuPrefix, ...],
    *,
    y_dc_symbol_count: int = 10,
    chroma_dc_symbol_counts: tuple[int, ...] = (7, 8, 9, 10),
    chroma_ac_symbol_counts: tuple[int, ...] = tuple(range(24, 49)),
    preferred_ac_symbols: tuple[int, ...] | None = None,
    max_tables: int = 8,
) -> tuple[BaselineMcuPrefix, ...]:
    """Keep MCU states whose three component tables share every boundary.

    Local AC parses are deliberately insufficient for a missing DHT: a short
    EOB path can look valid until a later MCU introduces a new symbol.  This
    routine completes the partial canonical maps, screens each completed table
    against all recorded Y/Cb/Cr boundaries, and returns only jointly proven
    states.  It never creates entropy bytes.
    """
    if (
        y_ac_table.table_class != 1
        or not entropy
        or not candidates
        or max_tables <= 0
        or not chroma_dc_symbol_counts
        or not chroma_ac_symbol_counts
    ):
        return ()

    def mapping(table: HuffmanTable) -> tuple[tuple[str, int], ...]:
        return tuple(sorted((f"{code.code:0{code.bit_length}b}", code.symbol) for code in table.codes))

    results: dict[tuple[object, ...], BaselineMcuPrefix] = {}
    for state in candidates:
        y_tables = infer_canonical_dc_tables(
            state.y_dc_code_to_category,
            symbol_count=y_dc_symbol_count,
            max_tables=max_tables,
        )
        if state.y_block_boundaries:
            y_tables = screen_dc_table_candidates(
                entropy,
                y_tables,
                y_ac_table,
                state.y_block_boundaries,
            )
        if not y_tables:
            continue
        ac_tables: list[HuffmanTable] = []
        for symbol_count in chroma_ac_symbol_counts:
            if symbol_count < len(state.ac_code_to_symbol):
                continue
            ac_tables.extend(
                infer_canonical_ac_tables(
                    state.ac_code_to_symbol,
                    symbol_count=symbol_count,
                    max_tables=max_tables,
                    preferred_symbols=preferred_ac_symbols,
                )
            )
            if len(ac_tables) >= max_tables * 4:
                break
        ac_tables = list(
            screen_ac_table_candidates(
                entropy,
                tuple(ac_tables),
                state.ac_block_boundaries,
            )
        )
        if not ac_tables:
            continue
        for ac_table in ac_tables[: max_tables * 2]:
            for symbol_count in chroma_dc_symbol_counts:
                if symbol_count < len(state.chroma_dc_code_to_category):
                    continue
                dc_tables = infer_canonical_dc_tables(
                    state.chroma_dc_code_to_category,
                    symbol_count=symbol_count,
                    max_tables=max_tables,
                )
                dc_tables = screen_dc_table_candidates(
                    entropy,
                    tuple(dc_tables),
                    ac_table,
                    state.chroma_dc_block_boundaries,
                )
                for y_table in y_tables[:max_tables]:
                    for chroma_table in dc_tables[:max_tables]:
                        completed = replace(
                            state,
                            y_dc_code_to_category=mapping(y_table),
                            chroma_dc_code_to_category=mapping(chroma_table),
                            ac_code_to_symbol=mapping(ac_table),
                        )
                        key = (
                            completed.next_bit,
                            completed.y_dc_code_to_category,
                            completed.chroma_dc_code_to_category,
                            completed.ac_code_to_symbol,
                        )
                        results.setdefault(key, completed)
                        if len(results) >= max_tables * 8:
                            break
                    if len(results) >= max_tables * 8:
                        break
                if len(results) >= max_tables * 8:
                    break
            if len(results) >= max_tables * 8:
                break
        if len(results) >= max_tables * 8:
            break
    return tuple(sorted(results.values(), key=_mcu_state_rank)[: max_tables * 8])


def _ac_state_rank(candidate: AcAnchoredPrefix) -> tuple[int, int, int, tuple[tuple[str, int], ...]]:
    return (
        candidate.nonzero_count,
        candidate.weighted_energy,
        len(candidate.code_to_symbol),
        candidate.code_to_symbol,
    )


def _select_ac_state_beam(
    candidates: tuple[AcAnchoredPrefix, ...],
    *,
    max_states: int,
) -> tuple[AcAnchoredPrefix, ...]:
    """Retain both sparse and non-zero AC paths in a bounded beam."""
    if max_states <= 0 or not candidates:
        return ()
    groups: dict[tuple[int, int], list[AcAnchoredPrefix]] = {}
    for candidate in sorted(candidates, key=_ac_state_rank):
        groups.setdefault((candidate.nonzero_count, len(candidate.code_to_symbol)), []).append(candidate)
    selected: list[AcAnchoredPrefix] = []
    modes = [groups[key] for key in sorted(groups)]
    base_quota, remainder = divmod(max_states, len(modes))
    for mode_index, mode in enumerate(modes):
        quota = min(len(mode), max(1, base_quota + (1 if mode_index < remainder else 0)))
        if quota == 1:
            selected.append(mode[0])
            continue
        for sample_index in range(quota):
            position = round(sample_index * (len(mode) - 1) / (quota - 1))
            selected.append(mode[position])
    if len(selected) > max_states:
        selected = selected[:max_states]
    if selected and not any(candidate.nonzero_count > 0 for candidate in selected):
        nonzero = next(
            (
                candidate
                for candidate in sorted(candidates, key=_ac_state_rank)
                if candidate.nonzero_count > 0
            ),
            None,
        )
        if nonzero is not None:
            selected[-1] = nonzero
    return tuple(selected)


def infer_baseline_mcu_prefixes(
    entropy: bytes,
    y_ac_table: HuffmanTable,
    *,
    mcu_count: int,
    max_states: int = 64,
    dc_symbol_count: int | None = None,
    chroma_dc_symbol_count: int | None = None,
    chroma_ac_symbol_count: int | None = None,
    chroma_ac_minimum_code_length: int = 1,
    chroma_ac_allowed_symbols: tuple[int, ...] | None = None,
    chroma_dc_table: HuffmanTable | None = None,
    initial_states: tuple[BaselineMcuPrefix, ...] | None = None,
    initial_y_states: tuple[DcAnchoredPrefix, ...] | None = None,
    wide_first_mcu: bool = False,
) -> tuple[BaselineMcuPrefix, ...]:
    """Infer bounded 4:2:0 baseline MCU states from source entropy.

    The routine is deliberately coefficient-free: it proves block boundaries,
    table-prefix consistency and predictor transitions, leaving pixel/size
    publication to a later decoder verification step.
    """
    if (
        isinstance(mcu_count, bool)
        or not isinstance(mcu_count, int)
        or mcu_count <= 0
        or isinstance(max_states, bool)
        or not isinstance(max_states, int)
        or max_states <= 0
        or y_ac_table.table_class != 1
        or chroma_dc_table is not None
        and chroma_dc_table.table_class != 0
        or initial_states is not None
        and (
            not isinstance(initial_states, tuple)
            or any(not isinstance(state, BaselineMcuPrefix) for state in initial_states)
        )
        or initial_y_states is not None
        and (
            not isinstance(initial_y_states, tuple)
            or any(not isinstance(state, DcAnchoredPrefix) for state in initial_y_states)
        )
        or initial_states is not None
        and initial_y_states is not None
        or not isinstance(wide_first_mcu, bool)
        or isinstance(chroma_ac_minimum_code_length, bool)
        or not isinstance(chroma_ac_minimum_code_length, int)
        or not 1 <= chroma_ac_minimum_code_length <= _MAX_AC_INFERENCE_CODE_BITS
    ):
        return ()
    bits = _entropy_bits(entropy)
    if bits is None:
        return ()
    y_lookup = {
        f"{code.code:0{code.bit_length}b}": code.symbol
        for code in y_ac_table.codes
    }
    fixed_chroma_dc_mapping = (
        {
            f"{code.code:0{code.bit_length}b}": code.symbol
            for code in chroma_dc_table.codes
        }
        if chroma_dc_table is not None
        else None
    )
    ac_prefix_cache: dict[tuple[int, tuple[tuple[str, int], ...]], tuple[AcAnchoredPrefix, ...]] = {}
    y_count = dc_symbol_count or _MAX_DC_CATEGORY + 1
    chroma_count = chroma_dc_symbol_count or _MAX_DC_CATEGORY + 1
    initial = BaselineMcuPrefix(0, (), (), (), 0, 0, 0, 0)
    if initial_y_states:
        if any(state.completed_blocks != 4 for state in initial_y_states):
            return ()
        states = tuple(
            BaselineMcuPrefix(
                state.next_bit,
                state.code_to_category,
                (),
                (),
                state.last_dc,
                0,
                0,
                0,
                state.variation_cost,
                state.ac_nonzero_count,
                state.ac_weighted_energy,
                (),
            )
            for state in initial_y_states
        )
    else:
        states = initial_states or (initial,)
    if any(state.completed_mcus < 0 or state.completed_mcus > mcu_count for state in states):
        return ()
    if len({state.completed_mcus for state in states}) != 1:
        return ()
    start_mcu = states[0].completed_mcus

    def expand_dc(
        state: BaselineMcuPrefix,
        *,
        component: str,
    ) -> tuple[BaselineMcuPrefix, ...]:
        codebook = (
            fixed_chroma_dc_mapping
            if component != "y" and fixed_chroma_dc_mapping is not None
            else dict(state.y_dc_code_to_category if component == "y" else state.chroma_dc_code_to_category)
        )
        assigned = set(codebook.values())
        predictor = {
            "y": state.y_dc_predictor,
            "cb": state.cb_dc_predictor,
            "cr": state.cr_dc_predictor,
        }[component]
        result: list[BaselineMcuPrefix] = []
        for length in range(1, min(_MAX_AC_INFERENCE_CODE_BITS, len(bits) - state.next_bit) + 1):
            code_end = state.next_bit + length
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
                next_map = codebook if known_category is not None else {**codebook, code: category}
                canonical = tuple(sorted(next_map.items()))
                required_count = (
                    y_count
                    if component == "y"
                    else len(chroma_dc_table.codes) if chroma_dc_table is not None else chroma_count
                )
                if not can_extend_to_canonical_dc_table(canonical, symbol_count=required_count):
                    continue
                delta = _receive_extend(bits[code_end:amplitude_end])
                if component == "y":
                    evidence = _decode_known_ac_block(bits, amplitude_end, y_lookup)
                    if evidence is None:
                        continue
                    result.append(
                        replace(
                            state,
                            next_bit=evidence.next_bit,
                            y_dc_code_to_category=canonical,
                            y_dc_predictor=predictor + delta,
                            variation_cost=state.variation_cost + abs(delta),
                            ac_nonzero_count=state.ac_nonzero_count + evidence.nonzero_count,
                            ac_weighted_energy=state.ac_weighted_energy + evidence.weighted_energy,
                            y_block_boundaries=state.y_block_boundaries
                            + ((state.next_bit, evidence.next_bit),),
                        )
                    )
                    continue
                cache_key = (amplitude_end, state.ac_code_to_symbol)
                ac_states = ac_prefix_cache.get(cache_key)
                if ac_states is None:
                    ac_states = infer_ac_anchored_prefixes(
                        entropy,
                        block_count=1,
                        max_states=(
                            min(128, max(2, max_states * 16))
                            if wide_first_mcu and initial_y_states
                            else max(1, max_states)
                        ),
                        start_bit=amplitude_end,
                        minimum_code_length=chroma_ac_minimum_code_length,
                        ac_symbol_count=chroma_ac_symbol_count,
                        initial_code_to_symbol=state.ac_code_to_symbol,
                        allowed_symbols=chroma_ac_allowed_symbols,
                    )
                    ac_prefix_cache[cache_key] = ac_states
                for ac_state in ac_states:
                    result.append(
                        replace(
                            state,
                            next_bit=ac_state.next_bit,
                            chroma_dc_code_to_category=canonical,
                            ac_code_to_symbol=ac_state.code_to_symbol,
                            cb_dc_predictor=predictor + delta if component == "cb" else state.cb_dc_predictor,
                            cr_dc_predictor=predictor + delta if component == "cr" else state.cr_dc_predictor,
                            variation_cost=state.variation_cost + abs(delta),
                            ac_nonzero_count=state.ac_nonzero_count + ac_state.nonzero_count,
                            ac_block_boundaries=state.ac_block_boundaries
                            + ((amplitude_end, ac_state.next_bit),),
                            chroma_dc_block_boundaries=state.chroma_dc_block_boundaries
                            + ((state.next_bit, ac_state.next_bit),),
                        )
                    )
        return tuple(result)

    for mcu_index in range(start_mcu, mcu_count):
        current = states
        components: tuple[str, ...] = ("y", "y", "y", "y", "cb", "cr")
        if (
            not initial_states
            and not initial_y_states
            and mcu_count == 1
            and mcu_index == 0
            and dc_symbol_count not in (None, 1)
        ):
            y_states = infer_y_mcu_prefixes(
                entropy,
                y_ac_table,
                block_count=4,
                dc_symbol_count=y_count,
                max_states=max_states,
            )
            current = tuple(
                BaselineMcuPrefix(
                    state.next_bit,
                    state.code_to_category,
                    (),
                    (),
                    state.last_dc,
                    0,
                    0,
                    0,
                    state.variation_cost,
                    state.ac_nonzero_count,
                    state.ac_weighted_energy,
                )
                for state in y_states
            )
            components = ("cb", "cr")
            if not current:
                current = states
                components = ("y", "y", "y", "y", "cb", "cr")
        elif initial_y_states and mcu_index == 0:
            components = ("cb", "cr")
        for component in components:
            expanded: dict[tuple[object, ...], BaselineMcuPrefix] = {}
            for state in current:
                for candidate in expand_dc(state, component=component):
                    key = (
                        candidate.next_bit,
                        candidate.y_dc_code_to_category,
                        candidate.chroma_dc_code_to_category,
                        candidate.ac_code_to_symbol,
                        candidate.y_dc_predictor,
                        candidate.cb_dc_predictor,
                        candidate.cr_dc_predictor,
                    )
                    previous = expanded.get(key)
                    if previous is None or _mcu_state_rank(candidate) < _mcu_state_rank(previous):
                        expanded[key] = candidate
            if not expanded:
                return ()
            expanded_states = tuple(expanded.values())
            if component in {"cb", "cr"}:
                current = _select_mcu_ac_diversity_beam(expanded_states, max_states=max_states)
            elif initial_y_states and mcu_index == 0:
                current = _select_mcu_boundary_beam(expanded_states, max_states=max_states)
            else:
                current = tuple(sorted(expanded_states, key=_mcu_state_rank)[:max_states])
        states = tuple(
            replace(candidate, completed_mcus=candidate.completed_mcus + 1)
            for candidate in current
        )
    # Keep AC1 observations partial while later MCUs can still reveal symbols.
    # DC tables are cheap to complete and are needed by downstream decoders;
    # completion preserves every source-observed code/category assignment.
    completed: list[BaselineMcuPrefix] = []
    for state in states:
        y_tables = infer_canonical_dc_tables(
            state.y_dc_code_to_category,
            symbol_count=y_count,
            max_tables=max_states,
        )
        chroma_tables = infer_canonical_dc_tables(
            state.chroma_dc_code_to_category,
            symbol_count=chroma_count,
            max_tables=max_states,
        )
        if not y_tables or not chroma_tables:
            completed.append(state)
            continue
        for y_table in y_tables:
            y_mapping = tuple(
                sorted(
                    (f"{code.code:0{code.bit_length}b}", code.symbol)
                    for code in y_table.codes
                )
            )
            for chroma_table in chroma_tables:
                chroma_mapping = tuple(
                    sorted(
                        (f"{code.code:0{code.bit_length}b}", code.symbol)
                        for code in chroma_table.codes
                    )
                )
                base = replace(
                    state,
                    y_dc_code_to_category=y_mapping,
                    chroma_dc_code_to_category=chroma_mapping,
                )
                if (
                    chroma_ac_symbol_count is not None
                    and len(base.ac_code_to_symbol) == chroma_ac_symbol_count
                    and base.ac_block_boundaries
                ):
                    ac_tables = infer_canonical_ac_tables(
                        base.ac_code_to_symbol,
                        symbol_count=chroma_ac_symbol_count,
                        max_tables=max_states,
                        preferred_symbols=chroma_ac_allowed_symbols,
                    )
                    ac_tables = screen_ac_table_candidates(
                        entropy,
                        ac_tables,
                        base.ac_block_boundaries,
                    )
                    ac_tables = tuple(
                        ac_table
                        for ac_table in ac_tables
                        if screen_dc_table_candidates(
                            entropy,
                            (chroma_table,),
                            ac_table,
                            state.chroma_dc_block_boundaries,
                        )
                    )
                    for ac_table in ac_tables:
                        ac_mapping = tuple(
                            sorted(
                                (f"{code.code:0{code.bit_length}b}", code.symbol)
                                for code in ac_table.codes
                            )
                        )
                        completed.append(replace(base, ac_code_to_symbol=ac_mapping))
                else:
                    completed.append(base)
                if len(completed) >= max_states * 4:
                    break
            if len(completed) >= max_states * 4:
                break
    return tuple(sorted(completed, key=_mcu_state_rank)[:max_states])


def _mcu_state_rank(candidate: BaselineMcuPrefix) -> tuple[int, int, int, int, tuple[tuple[str, int], ...]]:
    return (
        -len(candidate.ac_block_boundaries),
        candidate.variation_cost,
        candidate.ac_nonzero_count,
        candidate.ac_weighted_energy,
        len(candidate.ac_code_to_symbol),
        candidate.ac_code_to_symbol,
    )


def _select_mcu_boundary_beam(
    candidates: tuple[BaselineMcuPrefix, ...],
    *,
    max_states: int,
) -> tuple[BaselineMcuPrefix, ...]:
    """Retain distinct entropy cursors while ranking a first-MCU beam."""
    if max_states <= 0 or not candidates:
        return ()
    ordered = sorted(candidates, key=lambda item: (item.next_bit, _mcu_state_rank(item)))
    if len(ordered) <= max_states:
        return tuple(ordered)
    selected = [
        ordered[round(index * (len(ordered) - 1) / (max_states - 1))]
        for index in range(max_states)
    ]
    return tuple(sorted(selected, key=_mcu_state_rank))


def _select_mcu_ac_diversity_beam(
    candidates: tuple[BaselineMcuPrefix, ...],
    *,
    max_states: int,
) -> tuple[BaselineMcuPrefix, ...]:
    """Keep distinct AC code-length shapes at a chroma boundary."""
    if max_states <= 0 or not candidates:
        return ()
    groups: dict[tuple[int, tuple[int, ...]], list[BaselineMcuPrefix]] = {}
    for candidate in sorted(candidates, key=_mcu_state_rank):
        shape = tuple(sorted(len(code) for code, _ in candidate.ac_code_to_symbol))
        groups.setdefault((candidate.next_bit, shape), []).append(candidate)
    selected = [items[0] for _, items in sorted(groups.items())]
    if len(selected) < max_states:
        seen = {id(item) for item in selected}
        for item in sorted(candidates, key=_mcu_state_rank):
            if id(item) in seen:
                continue
            selected.append(item)
            seen.add(id(item))
            if len(selected) >= max_states:
                break
    return tuple(sorted(selected[:max_states], key=_mcu_state_rank))


def infer_y_mcu_prefixes(
    entropy: bytes,
    ac_table: HuffmanTable,
    *,
    block_count: int = 4,
    dc_symbol_count: int = 10,
    max_states: int = 32,
) -> tuple[DcAnchoredPrefix, ...]:
    """Complete a DC table from its first block, then verify a Y MCU prefix.

    Repeatedly inferring an unknown DC code at every block creates a large
    beam before the table has enough observations to be useful.  A canonical
    completion after the first block makes the remaining blocks deterministic
    while retaining only tables that decode the source AC stream cleanly.
    """
    if (
        isinstance(block_count, bool)
        or not isinstance(block_count, int)
        or block_count <= 0
        or isinstance(dc_symbol_count, bool)
        or not isinstance(dc_symbol_count, int)
        or not 1 <= dc_symbol_count <= _MAX_DC_CATEGORY + 1
        or isinstance(max_states, bool)
        or not isinstance(max_states, int)
        or max_states <= 0
    ):
        return ()
    bits = _entropy_bits(entropy)
    if bits is None:
        return ()
    first = infer_dc_anchored_prefixes(
        entropy,
        ac_table,
        block_count=1,
        max_states=max_states * 4,
        minimum_code_length=2,
        dc_symbol_count=dc_symbol_count,
    )
    results: dict[tuple[tuple[tuple[str, int], ...], int], DcAnchoredPrefix] = {}
    for prefix in first:
        for table in infer_canonical_dc_tables(
            prefix.code_to_category,
            symbol_count=dc_symbol_count,
            max_tables=max_states,
        ):
            lookup = {
                f"{code.code:0{code.bit_length}b}": code.symbol
                for code in table.codes
            }
            position = prefix.next_bit
            predictor = prefix.last_dc
            variation = prefix.variation_cost
            nonzero_count = prefix.ac_nonzero_count
            weighted_energy = prefix.ac_weighted_energy
            completed = 1
            valid = True
            while completed < block_count:
                decoded = _decode_symbol(bits, position, lookup)
                if decoded is None:
                    valid = False
                    break
                category, code_end = decoded
                amplitude_end = code_end + category
                if amplitude_end > len(bits):
                    valid = False
                    break
                evidence = _decode_known_ac_block(
                    bits,
                    amplitude_end,
                    {
                        f"{code.code:0{code.bit_length}b}": code.symbol
                        for code in ac_table.codes
                    },
                )
                if evidence is None:
                    valid = False
                    break
                delta = _receive_extend(bits[code_end:amplitude_end])
                predictor += delta
                variation += abs(delta)
                nonzero_count += evidence.nonzero_count
                weighted_energy += evidence.weighted_energy
                position = evidence.next_bit
                completed += 1
            if not valid:
                continue
            candidate = DcAnchoredPrefix(
                tuple(
                    sorted(
                        (f"{code.code:0{code.bit_length}b}", code.symbol)
                        for code in table.codes
                    )
                ),
                position,
                completed,
                predictor,
                variation,
                nonzero_count,
                weighted_energy,
            )
            key = (candidate.code_to_category, candidate.next_bit)
            previous = results.get(key)
            if previous is None or _state_rank(candidate) < _state_rank(previous):
                results[key] = candidate
    return tuple(sorted(results.values(), key=_state_rank)[:max_states])


def infer_y_dc_table_candidates(
    entropy: bytes,
    ac_table: HuffmanTable,
    *,
    max_states: int = 128,
    dc_symbol_count: int = 10,
    minimum_code_length: int = 2,
    max_tables: int = 32,
    max_blocks: int = 2048,
) -> tuple[YDcTableCandidate, ...]:
    """Infer complete Y DC tables from one 4:2:0 MCU's Y block prefix.

    Baseline 4:2:0 entropy is interleaved as four Y blocks followed by Cb and
    Cr.  The initial partial search therefore never crosses four Y blocks;
    doing so would interpret chroma bits as luminance.  A completed canonical
    table is validated against that source-proven prefix and ranked by the
    number of Y blocks explained.
    """
    if (
        not entropy
        or ac_table.table_class != 1
        or isinstance(max_states, bool)
        or not isinstance(max_states, int)
        or max_states <= 0
        or isinstance(dc_symbol_count, bool)
        or not isinstance(dc_symbol_count, int)
        or not 1 <= dc_symbol_count <= _MAX_DC_CATEGORY + 1
        or isinstance(minimum_code_length, bool)
        or not isinstance(minimum_code_length, int)
        or not 1 <= minimum_code_length <= _MAX_HUFFMAN_BITS
        or isinstance(max_tables, bool)
        or not isinstance(max_tables, int)
        or max_tables <= 0
        or isinstance(max_blocks, bool)
        or not isinstance(max_blocks, int)
        or max_blocks <= 0
    ):
        return ()
    bits = _entropy_bits(entropy)
    if bits is None:
        return ()
    y_block_limit = min(max_blocks, 4)
    first_seeds = infer_dc_anchored_prefixes(
        entropy,
        ac_table,
        block_count=y_block_limit,
        # Preserve rare first-code modes (23/46 need a wider frontier before
        # their complete DC mappings become distinguishable).
        max_states=max(max_states * 8, 64),
        minimum_code_length=minimum_code_length,
        dc_symbol_count=dc_symbol_count,
        preserve_variation_paths=True,
    )
    first_states = first_seeds
    if y_block_limit > 1:
        one_block_seeds = infer_dc_anchored_prefixes(
            entropy,
            ac_table,
            block_count=1,
            max_states=max(max_states * 4, 64),
            minimum_code_length=minimum_code_length,
            dc_symbol_count=dc_symbol_count,
            preserve_variation_paths=True,
        )
        if one_block_seeds:
            branched = infer_dc_anchored_prefixes(
                entropy,
                ac_table,
                block_count=y_block_limit,
                max_states=max(64, max_states // 2),
                minimum_code_length=minimum_code_length,
                dc_symbol_count=dc_symbol_count,
                preserve_variation_paths=True,
                preserve_initial_modes=True,
                initial_states=one_block_seeds,
            )
            if branched:
                first_states = branched
    if not first_states:
        return ()
    ac_lookup = {
        f"{code.code:0{code.bit_length}b}": code.symbol
        for code in ac_table.codes
    }

    def structured_tables(
        partial: tuple[tuple[str, int], ...],
        *,
        limit: int,
    ) -> tuple[HuffmanTable, ...]:
        """Complete several count vectors without spending all budget on one.

        Optimized JPEG writers keep symbol order monotonic within a canonical
        code-length group.  Enumerating those group-preserving assignments is
        source-compatible, covers the common optimized-table convention, and
        keeps later MCU boundaries responsible for rejecting false tables.
        """
        if not partial or limit <= 0:
            return ()
        observed = dict(partial)
        vectors = _canonical_count_vectors(
            tuple(sorted(observed)),
            symbol_count=dc_symbol_count,
            max_vectors=min(4_096, max(512, limit * 64)),
        )
        vectors = tuple(
            sorted(
                vectors,
                key=lambda counts: (
                    sum((index + 1) * count for index, count in enumerate(counts)),
                    counts,
                ),
            )
        )
        tables: list[HuffmanTable] = []
        fingerprints: set[tuple[tuple[int, ...], tuple[int, ...]]] = set()
        for counts in vectors:
            code = 0
            codewords: list[str] = []
            for length, count in enumerate(counts, start=1):
                codewords.extend(f"{value:0{length}b}" for value in range(code, code + count))
                code = (code + count) << 1
            if any(codeword not in codewords for codeword in observed):
                continue
            missing = [codeword for codeword in codewords if codeword not in observed]
            remaining = tuple(
                category for category in range(_MAX_DC_CATEGORY + 1)
                if category not in observed.values()
            )
            if len(missing) > len(remaining):
                continue
            groups: list[list[int]] = []
            for length in range(1, _MAX_HUFFMAN_BITS + 1):
                groups.append(
                    [index for index, codeword in enumerate(missing) if len(codeword) == length]
                )
            # Try monotonic assignments first.  The bounded fallback below
            # still retains a few non-monotonic assignments for unusual files.
            permutations_seen = 0
            for assignment in permutations(remaining, len(missing)):
                valid_groups = True
                for group in groups:
                    values = tuple(assignment[index] for index in group)
                    if values and values != tuple(sorted(values)):
                        valid_groups = False
                        break
                if not valid_groups and permutations_seen >= 8:
                    continue
                permutations_seen += 1
                table_symbols = [
                    observed[codeword] if codeword in observed else assignment[missing.index(codeword)]
                    for codeword in codewords
                ]
                try:
                    table = build_huffman_table(b"\x00" + bytes(counts) + bytes(table_symbols))
                except ValueError:
                    continue
                fingerprint = (table.counts, table.symbols)
                if fingerprint in fingerprints:
                    continue
                fingerprints.add(fingerprint)
                tables.append(table)
                if len(tables) >= limit:
                    return tuple(tables)
                if permutations_seen >= 256:
                    break
        return tuple(tables)

    results: dict[tuple[tuple[tuple[str, int], ...], int], YDcTableCandidate] = {}
    # Keep several first-code modes, but cap expansion per mode so a single
    # noisy prefix cannot consume the whole table-completion budget.
    modes: dict[tuple[str, int], list[DcAnchoredPrefix]] = {}
    for prefix in first_states:
        first_code = min(prefix.code_to_category, key=lambda item: (len(item[0]), item[0]))
        modes.setdefault(first_code, []).append(prefix)
    prefix_pool: list[DcAnchoredPrefix] = []
    per_mode = max(16, min(64, max_states // max(1, len(modes))))
    for mode in sorted(modes):
        values = modes[mode]
        if len(values) <= per_mode:
            prefix_pool.extend(values)
            continue
        prefix_pool.extend(values[round(index * (len(values) - 1) / (per_mode - 1))] for index in range(per_mode))
    if len(prefix_pool) > max_states * 4:
        prefix_pool = [
            prefix_pool[round(index * (len(prefix_pool) - 1) / (max_states * 4 - 1))]
            for index in range(max_states * 4)
        ]
    for prefix in prefix_pool:
        tables = structured_tables(prefix.code_to_category, limit=max_tables)
        if not tables:
            tables = infer_canonical_dc_tables(
                prefix.code_to_category,
                symbol_count=dc_symbol_count,
                max_tables=max_tables,
            )
        for table in tables:
            lookup = {
                f"{code.code:0{code.bit_length}b}": code.symbol
                for code in table.codes
            }
            position = prefix.next_bit
            predictor = prefix.last_dc
            decoded_blocks = prefix.completed_blocks
            # ``prefix`` already covers the bounded Y-only region.  Do not
            # continue into the following Cb/Cr blocks without their tables.
            while decoded_blocks < y_block_limit:
                decoded = _decode_symbol(bits, position, lookup)
                if decoded is None:
                    break
                category, code_end = decoded
                amplitude_end = code_end + category
                if amplitude_end > len(bits):
                    break
                evidence = _decode_known_ac_block(bits, amplitude_end, ac_lookup)
                if evidence is None:
                    break
                predictor += _receive_extend(bits[code_end:amplitude_end])
                position = evidence.next_bit
                decoded_blocks += 1
            mapping = tuple(
                sorted(
                    (f"{code.code:0{code.bit_length}b}", code.symbol)
                    for code in table.codes
                )
            )
            candidate = YDcTableCandidate(table, decoded_blocks, position, predictor)
            key = (mapping, position)
            previous = results.get(key)
            if previous is None or candidate.decoded_blocks > previous.decoded_blocks:
                results[key] = candidate
            if len(results) >= max_tables * max_states * 4:
                break
        if len(results) >= max_tables * max_states * 4:
            break
    return tuple(
        sorted(
            results.values(),
            key=lambda candidate: (-candidate.decoded_blocks, -candidate.next_bit, candidate.last_dc),
        )[:max_tables]
    )


def infer_y_dc_boundary_candidates(
    entropy: bytes,
    ac_table: HuffmanTable,
    *,
    max_candidates: int = 128,
    dc_symbol_count: int = 10,
) -> tuple[DcAnchoredPrefix, ...]:
    """Recover diverse four-Y prefixes before chroma-table inference.

    The search budget is intentionally spent only on the four luminance
    blocks.  Results are compressed by source cursor and canonical/category
    shape, preserving independent boundary hypotheses without carrying every
    symbol permutation into the RGB solver.
    """
    if max_candidates <= 0:
        return ()
    raw = infer_dc_anchored_prefixes(
        entropy,
        ac_table,
        block_count=4,
        max_states=100_000,
        minimum_code_length=2,
        dc_symbol_count=dc_symbol_count,
        preserve_variation_paths=True,
    )
    unique: dict[tuple[object, ...], DcAnchoredPrefix] = {}
    for state in raw:
        key = (
            state.next_bit,
            tuple(sorted(len(code) for code, _ in state.code_to_category)),
            tuple(sorted(state.code_to_category)),
        )
        previous = unique.get(key)
        if previous is None or _state_rank(state) < _state_rank(previous):
            unique[key] = state
    ordered = sorted(unique.values(), key=_state_rank)
    if len(ordered) <= max_candidates:
        return tuple(ordered)
    selected = [
        ordered[round(index * (len(ordered) - 1) / (max_candidates - 1))]
        for index in range(max_candidates)
    ]
    return tuple(sorted(selected, key=_state_rank))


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
        # Keep canonical code-length shapes and the first two bits of the
        # observed prefix separate.  These are cheap source-derived
        # fingerprints of distinct Huffman trees; collapsing them into one
        # span-sampled bucket can discard the only path that remains
        # extendable after a later MCU boundary.
        by_cost.setdefault(
            (candidate.variation_cost.bit_length(), len(candidate.code_to_category)),
            [],
        ).append(candidate)
    selected: list[DcAnchoredPrefix] = []
    groups = [by_cost[cost] for cost in sorted(by_cost)]
    if not groups:
        return ()
    # Sample each structural mode across its ranked span.  Taking only the
    # first entries of a large mode systematically loses valid high-variation
    # paths before the missing DHT can be identified from later blocks.
    base_quota, remainder = divmod(max_states, len(groups))
    for group_index, group in enumerate(groups):
        quota = base_quota + (1 if group_index < remainder else 0)
        quota = min(len(group), max(1, quota))
        if quota == 1:
            selected.append(group[0])
            continue

        subgroups: dict[tuple[tuple[int, ...], tuple[str, ...]], list[DcAnchoredPrefix]] = {}
        for candidate in group:
            code_shape = tuple(sorted(len(code) for code, _ in candidate.code_to_category))
            prefix_shape = tuple(code[:2] for code, _ in candidate.code_to_category[:2])
            subgroups.setdefault((code_shape, prefix_shape), []).append(candidate)
        modes = [subgroups[key] for key in sorted(subgroups)]
        if len(modes) > quota:
            # Sample distinct Huffman shapes across the mode span so a rare
            # but source-compatible tree is not lost in the middle.
            for sample_index in range(quota):
                mode_position = round(sample_index * (len(modes) - 1) / (quota - 1))
                selected.append(min(modes[mode_position], key=beam_rank))
            continue
        mode_quota, mode_remainder = divmod(quota, len(modes))
        for mode_index, mode in enumerate(modes):
            mode_limit = min(len(mode), max(1, mode_quota + (1 if mode_index < mode_remainder else 0)))
            if mode_limit == 1:
                selected.append(mode[0])
                continue
            for sample_index in range(mode_limit):
                position = round(sample_index * (len(mode) - 1) / (mode_limit - 1))
                selected.append(mode[position])
    if len(selected) > max_states:
        selected = selected[:max_states]
    return tuple(sorted(selected, key=_state_rank))


def _select_dc_smooth_beam(
    candidates: tuple[DcAnchoredPrefix, ...],
    *,
    max_states: int,
) -> tuple[DcAnchoredPrefix, ...]:
    """Retain low-variation DC paths for headerless RGB inference."""
    if max_states <= 0 or not candidates:
        return ()
    ranked = sorted(
        candidates,
        key=lambda candidate: (
            candidate.variation_cost,
            candidate.next_bit,
            len(candidate.code_to_category),
            tuple(sorted(len(code) for code, _ in candidate.code_to_category)),
            candidate.code_to_category,
        ),
    )
    return tuple(ranked[:max_states])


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
    smoothness_first: bool = False,
    preserve_variation_paths: bool = False,
    defer_canonical_validation: bool = False,
    preserve_initial_modes: bool = False,
    initial_states: tuple[DcAnchoredPrefix, ...] | None = None,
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
        or not isinstance(smoothness_first, bool)
        or not isinstance(preserve_variation_paths, bool)
        or not isinstance(defer_canonical_validation, bool)
        or not isinstance(preserve_initial_modes, bool)
        or initial_states is not None
        and (
            not isinstance(initial_states, tuple)
            or any(not isinstance(state, DcAnchoredPrefix) for state in initial_states)
        )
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
    if preserve_initial_modes and initial_states and len(initial_states) > 1:
        branched: list[DcAnchoredPrefix] = []
        for seed in initial_states:
            branched.extend(
                infer_dc_anchored_prefixes(
                    entropy,
                    ac_table,
                    block_count=block_count,
                    max_states=max_states,
                    minimum_code_length=minimum_code_length,
                    dc_symbol_count=dc_symbol_count,
                    smoothness_first=smoothness_first,
                    preserve_variation_paths=preserve_variation_paths,
                    defer_canonical_validation=defer_canonical_validation,
                    initial_states=(seed,),
                )
            )
        unique: dict[tuple[tuple[tuple[str, int], ...], int], DcAnchoredPrefix] = {}
        for candidate in branched:
            key = (candidate.code_to_category, candidate.next_bit)
            previous = unique.get(key)
            if previous is None or _state_rank(candidate) < _state_rank(previous):
                unique[key] = candidate
        return tuple(sorted(unique.values(), key=_state_rank)[: max_states * 4])
    ac_lookup = {
        f"{code.code:0{code.bit_length}b}": code.symbol
        for code in ac_table.codes
    }
    states = initial_states or (DcAnchoredPrefix((), 0, 0, 0, 0),)
    if any(state.completed_blocks > block_count for state in states):
        return ()
    if all(state.completed_blocks == block_count for state in states):
        return states
    if len({state.completed_blocks for state in states}) != 1:
        return ()
    for _ in range(block_count - states[0].completed_blocks):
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
                    if (
                        (not defer_canonical_validation or state.completed_blocks + 1 == block_count)
                        and not can_extend_to_canonical_dc_table(canonical, symbol_count=dc_symbol_count)
                    ):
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
        selector = (
            select_dc_prefix_beam
            if preserve_variation_paths
            else _select_dc_smooth_beam
            if smoothness_first
            else select_dc_prefix_beam
        )
        states = selector(tuple(expanded.values()), max_states=max_states)
    return states
