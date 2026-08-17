"""Proof helpers for baseline JPEGs using optimized Huffman tables.

The full-stream verifier in this module accepts only source entropy bytes and
complete candidate tables.  A proof is published only when every 4:2:0 MCU
decodes on an exact block boundary and re-encodes byte-for-byte.
"""

from __future__ import annotations

from dataclasses import dataclass

from recover_tool.formats.jpeg.coefficients import HuffmanTable, build_huffman_table


_BLOCK_LAYOUT = ((1, 0), (1, 1), (1, 2), (1, 3), (2, 0), (3, 0))


@dataclass(frozen=True, slots=True)
class BlockBoundary:
    component: int
    block_index: int
    start_bit: int
    end_bit: int
    dc_value: int
    symbols: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class McuConstraintState:
    bit_cursor: int
    mcu_index: int
    block_phase: int
    dc_predictors: tuple[int, int, int]
    tables: tuple[HuffmanTable, ...]
    frequencies: tuple[tuple[int, ...], ...]
    boundaries: tuple[BlockBoundary, ...]


@dataclass(frozen=True, slots=True)
class OptimizedHuffmanProof:
    tables: tuple[HuffmanTable, ...]
    boundaries: tuple[BlockBoundary, ...]
    mcu_count: int
    entropy_bits: int
    clean_end: bool
    roundtrip_exact: bool
    fixed_point: bool
    width: int | None = None
    height: int | None = None


@dataclass(frozen=True, slots=True)
class _Token:
    table_key: tuple[int, int]
    symbol: int
    amplitude: int
    amplitude_bits: int


def generate_optimal_huffman_table(
    frequencies: tuple[int, ...],
    table_class: int,
    selector: int,
) -> HuffmanTable:
    """Generate the deterministic length-limited table used by IJG/libjpeg."""
    if len(frequencies) != 256 or any(value < 0 for value in frequencies):
        raise ValueError("frequencies must contain 256 non-negative values")
    if table_class not in (0, 1) or not 0 <= selector <= 3:
        raise ValueError("invalid Huffman table selector")
    if not any(frequencies):
        raise ValueError("at least one symbol must have non-zero frequency")

    freq = list(frequencies) + [1]
    codesize = [0] * 257
    others = [-1] * 257

    while True:
        active = [index for index, value in enumerate(freq) if value]
        if len(active) < 2:
            break
        # IJG scans with <= and therefore chooses the greatest symbol index
        # when frequencies tie.
        first = min(active, key=lambda index: (freq[index], -index))
        second = min(
            (index for index in active if index != first),
            key=lambda index: (freq[index], -index),
        )
        freq[first] += freq[second]
        freq[second] = 0

        cursor = first
        codesize[cursor] += 1
        while others[cursor] >= 0:
            cursor = others[cursor]
            codesize[cursor] += 1
        others[cursor] = second
        cursor = second
        codesize[cursor] += 1
        while others[cursor] >= 0:
            cursor = others[cursor]
            codesize[cursor] += 1

    bits = [0] * 33
    for size in codesize:
        if size:
            if size >= len(bits):
                raise ValueError("Huffman tree exceeds supported IJG depth")
            bits[size] += 1

    for size in range(32, 16, -1):
        while bits[size] > 0:
            shorter = size - 2
            while shorter > 0 and bits[shorter] == 0:
                shorter -= 1
            if shorter == 0:
                raise ValueError("cannot length-limit Huffman table")
            bits[size] -= 2
            bits[size - 1] += 1
            bits[shorter + 1] += 2
            bits[shorter] -= 1

    longest = 16
    while longest > 0 and bits[longest] == 0:
        longest -= 1
    if longest == 0:
        raise ValueError("cannot remove pseudo-symbol")
    bits[longest] -= 1

    symbols = tuple(
        symbol
        for size in range(1, 33)
        for symbol in range(256)
        if codesize[symbol] == size
    )
    counts = tuple(bits[1:17])
    if len(symbols) != sum(counts):
        raise ValueError("length-limited symbol count mismatch")
    payload = bytes([(table_class << 4) | selector, *counts, *symbols])
    return build_huffman_table(payload)


def solve_optimized_huffman(
    entropy: bytes,
    known_tables: tuple[HuffmanTable, ...],
    *,
    horizons: tuple[int, ...],
    beam_size: int,
) -> tuple[OptimizedHuffmanProof, ...]:
    """Prove complete known-table 4:2:0 baseline candidates.

    Unknown-table expansion is intentionally separate: this verifier is the
    final acceptance gate for candidates produced by that search.
    """
    if not entropy or not horizons or beam_size <= 0:
        return ()
    table_map = {(table.table_class, table.table_id): table for table in known_tables}
    required = ((0, 0), (1, 0), (0, 1), (1, 1))
    if any(key not in table_map for key in required):
        return ()
    tables = tuple(table_map[key] for key in required)
    logical = _unstuff(entropy)
    if logical is None:
        return ()
    bits = "".join(f"{value:08b}" for value in logical)
    proofs: list[OptimizedHuffmanProof] = []

    for horizon in tuple(dict.fromkeys(horizons)):
        if horizon <= 0:
            continue
        decoded = _decode_horizon(bits, tables, horizon)
        if decoded is None:
            continue
        cursor, boundaries, tokens, frequencies = decoded
        tail = bits[cursor:]
        clean_end = len(tail) <= 7 and all(bit == "1" for bit in tail)
        roundtrip = clean_end and _encode_tokens(tokens, table_map) == entropy
        fixed_point = all(
            _same_definition(
                generate_optimal_huffman_table(tuple(frequencies[key]), *key),
                table_map[key],
            )
            for key in required
        )
        proofs.append(
            OptimizedHuffmanProof(
                tables,
                boundaries,
                horizon,
                cursor,
                clean_end,
                roundtrip,
                fixed_point,
            )
        )
    return tuple(proofs[:beam_size])


def _decode_horizon(
    bits: str,
    tables: tuple[HuffmanTable, ...],
    mcu_count: int,
) -> tuple[int, tuple[BlockBoundary, ...], tuple[_Token, ...], dict[tuple[int, int], list[int]]] | None:
    table_map = {(table.table_class, table.table_id): table for table in tables}
    frequencies = {key: [0] * 256 for key in table_map}
    predictors = [0, 0, 0]
    boundaries: list[BlockBoundary] = []
    tokens: list[_Token] = []
    cursor = 0
    try:
        for _ in range(mcu_count):
            for component, block_index in _BLOCK_LAYOUT:
                start = cursor
                dc_key = (0, 0 if component == 1 else 1)
                ac_key = (1, 0 if component == 1 else 1)
                dc_symbol, cursor = _decode_symbol(bits, cursor, table_map[dc_key])
                if dc_symbol > 11 or cursor + dc_symbol > len(bits):
                    return None
                amplitude = int(bits[cursor : cursor + dc_symbol] or "0", 2)
                tokens.append(_Token(dc_key, dc_symbol, amplitude, dc_symbol))
                frequencies[dc_key][dc_symbol] += 1
                difference = _extend(amplitude, dc_symbol)
                predictor_index = component - 1
                predictors[predictor_index] += difference
                cursor += dc_symbol

                symbols = [dc_symbol]
                spectral = 1
                while spectral <= 63:
                    symbol, cursor = _decode_symbol(bits, cursor, table_map[ac_key])
                    symbols.append(symbol)
                    frequencies[ac_key][symbol] += 1
                    run, size = symbol >> 4, symbol & 0x0F
                    if size == 0:
                        if run == 0:
                            tokens.append(_Token(ac_key, symbol, 0, 0))
                            break
                        if run != 15 or spectral + 16 > 64:
                            return None
                        tokens.append(_Token(ac_key, symbol, 0, 0))
                        spectral += 16
                        continue
                    if size > 10:
                        return None
                    spectral += run
                    if spectral > 63 or cursor + size > len(bits):
                        return None
                    value = int(bits[cursor : cursor + size], 2)
                    tokens.append(_Token(ac_key, symbol, value, size))
                    cursor += size
                    spectral += 1
                boundaries.append(
                    BlockBoundary(
                        component,
                        block_index,
                        start,
                        cursor,
                        predictors[predictor_index],
                        tuple(symbols),
                    )
                )
    except (IndexError, ValueError):
        return None
    return cursor, tuple(boundaries), tuple(tokens), frequencies


def _decode_symbol(bits: str, position: int, table: HuffmanTable) -> tuple[int, int]:
    code = 0
    for bit_length in range(1, 17):
        if position >= len(bits):
            raise ValueError("entropy ended mid-code")
        code = (code << 1) | int(bits[position])
        position += 1
        minimum, maximum, symbol_base = table.decode_ranges[bit_length]
        if minimum <= code <= maximum:
            return table.symbols[symbol_base + code - minimum], position
    raise ValueError("invalid Huffman prefix")


def _encode_tokens(tokens: tuple[_Token, ...], tables: dict[tuple[int, int], HuffmanTable]) -> bytes:
    output_bits: list[str] = []
    for token in tokens:
        code, size = tables[token.table_key].encode_lookup[token.symbol]
        if size == 0:
            return b""
        output_bits.append(f"{code:0{size}b}")
        if token.amplitude_bits:
            output_bits.append(f"{token.amplitude:0{token.amplitude_bits}b}")
    joined = "".join(output_bits)
    joined += "1" * ((-len(joined)) % 8)
    logical = bytes(int(joined[index : index + 8], 2) for index in range(0, len(joined), 8))
    return logical.replace(b"\xff", b"\xff\x00")


def _unstuff(entropy: bytes) -> bytes | None:
    logical = bytearray()
    index = 0
    while index < len(entropy):
        value = entropy[index]
        logical.append(value)
        index += 1
        if value == 0xFF:
            if index >= len(entropy) or entropy[index] != 0x00:
                return None
            index += 1
    return bytes(logical)


def _extend(value: int, size: int) -> int:
    if size == 0:
        return 0
    return value if value >= 1 << (size - 1) else value - (1 << size) + 1


def _same_definition(left: HuffmanTable, right: HuffmanTable) -> bool:
    return left.counts == right.counts and left.symbols == right.symbols
