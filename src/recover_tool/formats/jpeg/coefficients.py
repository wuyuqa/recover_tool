from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Mapping

from recover_tool.formats.jpeg.model import JpegFrame, JpegScan


ZIGZAG_TO_NATURAL = (
    0, 1, 8, 16, 9, 2, 3, 10,
    17, 24, 32, 25, 18, 11, 4, 5,
    12, 19, 26, 33, 40, 48, 41, 34,
    27, 20, 13, 6, 7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36,
    29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46,
    53, 60, 61, 54, 47, 55, 62, 63,
)


@dataclass(frozen=True, slots=True)
class HuffmanCode:
    symbol: int
    code: int
    bit_length: int


@dataclass(frozen=True, slots=True)
class HuffmanTable:
    table_class: int
    table_id: int
    counts: tuple[int, ...]
    symbols: tuple[int, ...]
    codes: tuple[HuffmanCode, ...]
    decode_ranges: tuple[tuple[int, int, int], ...]
    encode_lookup: tuple[tuple[int, int], ...]


@dataclass(frozen=True, slots=True)
class DecodeFailure:
    code: str
    raw_byte_offset: int
    bit_offset: int
    interval_index: int
    mcu_index: int
    component_id: int | None
    block_index: int | None
    spectral_index: int | None
    detail: str


@dataclass(frozen=True, slots=True)
class IntervalOutcome:
    interval_index: int
    raw_start: int
    raw_end: int
    expected_mcus: int
    decoded_mcus: int
    restart_marker: int | None
    disposition: str
    failure: DecodeFailure | None


@dataclass(frozen=True, slots=True)
class ScanOutcome:
    expected_mcus: int
    decoded_mcus: int
    preserved_mcus: int
    synthetic_mcus: int
    raw_bytes_consumed: int
    clean_end: bool
    complete: bool
    first_error_offset: int | None
    intervals: tuple[IntervalOutcome, ...]
    failure: DecodeFailure | None


@dataclass(frozen=True, slots=True)
class ComponentCoefficients:
    component_id: int
    horizontal_sampling: int
    vertical_sampling: int
    padded_block_columns: int
    padded_block_rows: int
    actual_block_columns: int
    actual_block_rows: int
    coefficients: bytes
    approximation_low: bytes
    synthetic_masks: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class CoefficientGrid:
    width: int
    height: int
    precision: int
    max_horizontal_sampling: int
    max_vertical_sampling: int
    mcu_columns: int
    mcu_rows: int
    components: tuple[ComponentCoefficients, ...]
    mcu_availability: tuple[bool, ...] = ()
    scan_outcomes: tuple[ScanOutcome, ...] = ()


class _CodecError(ValueError):
    pass


def _decode_work_budget(
    scan_bytes: bytes,
    restart_interval: int | None,
) -> int:
    """Bound coefficient work by the source entropy payload.

    A malformed stream can otherwise make a decoder spend disproportionate
    effort revisiting a large coefficient grid.  The source-byte allowance is
    deliberately finite (64 units normally, 256 with restart markers), with a
    small floor for short valid scans.  Exceeding this budget is a validation
    failure, never a reason to synthesize coefficients.
    """
    source_units = 256 if restart_interval and restart_interval > 0 else 64
    return max(4096, len(scan_bytes) * source_units)


def _scan_geometry(frame: JpegFrame, scan: JpegScan) -> tuple[int, int]:
    """Return MCU count and blocks per MCU without allocating coefficient state."""
    if not frame.valid or not frame.components or not scan.components:
        raise ValueError("invalid JPEG scan geometry")
    hmax = max(component.horizontal_sampling for component in frame.components)
    vmax = max(component.vertical_sampling for component in frame.components)
    component_ids = {component.component_id for component in frame.components}
    selected = tuple(item for item in scan.components if item.component_id in component_ids)
    if len(selected) != len(scan.components):
        raise ValueError("scan references unknown frame component")
    if len(selected) > 1:
        mcu_columns = (frame.width + 8 * hmax - 1) // (8 * hmax)
        mcu_rows = (frame.height + 8 * vmax - 1) // (8 * vmax)
        blocks_per_mcu = sum(
            component.horizontal_sampling * component.vertical_sampling
            for component in frame.components
            if component.component_id in {item.component_id for item in selected}
        )
        return mcu_columns * mcu_rows, blocks_per_mcu
    component = next(
        component for component in frame.components if component.component_id == selected[0].component_id
    )
    block_columns = (frame.width * component.horizontal_sampling + 8 * hmax - 1) // (8 * hmax)
    block_rows = (frame.height * component.vertical_sampling + 8 * vmax - 1) // (8 * vmax)
    return block_columns * block_rows, 1


def _snapshot_blocks(
    mutable: list[_MutableComponent],
    mcus: tuple[tuple[int, int], ...],
) -> tuple[tuple[int, int, tuple[int, ...]], ...]:
    return tuple(
        (component_index, block_index, tuple(
            mutable[component_index].values[block_index * 64 : block_index * 64 + 64]
        ))
        for component_index, block_index in mcus
    )


def _restore_blocks(
    mutable: list[_MutableComponent],
    snapshot: tuple[tuple[int, int, tuple[int, ...]], ...],
) -> None:
    for component_index, block_index, values in snapshot:
        start = block_index * 64
        mutable[component_index].values[start : start + 64] = values


def build_huffman_table(payload: bytes) -> HuffmanTable:
    """Build one canonical JPEG Huffman table from a complete DHT definition."""
    if len(payload) < 17:
        raise ValueError("truncated Huffman table")
    selector = payload[0]
    table_class = selector >> 4
    table_id = selector & 0x0F
    if table_class not in (0, 1) or table_id > 3:
        raise ValueError("invalid Huffman table selector")
    counts = tuple(payload[1:17])
    symbol_count = sum(counts)
    if symbol_count == 0 or symbol_count > 256 or len(payload) != 17 + symbol_count:
        raise ValueError("invalid Huffman symbol count")
    symbols = tuple(payload[17:])
    if len(set(symbols)) != len(symbols):
        raise ValueError("duplicate Huffman symbol")

    slots = 1
    for count in counts:
        slots = slots * 2 - count
        if slots < 0:
            raise ValueError("oversubscribed Huffman tree")
        if slots == 0:
            raise ValueError("Huffman tree uses reserved all-ones code")

    codes: list[HuffmanCode] = []
    ranges: list[tuple[int, int, int]] = [(-1, -1, -1)] * 17
    lookup: list[tuple[int, int]] = [(-1, 0)] * 256
    code = 0
    symbol_index = 0
    for bit_length, count in enumerate(counts, start=1):
        if count:
            start = code
            ranges[bit_length] = (start, start + count - 1, symbol_index)
            for _ in range(count):
                symbol = symbols[symbol_index]
                entry = HuffmanCode(symbol, code, bit_length)
                codes.append(entry)
                lookup[symbol] = (code, bit_length)
                code += 1
                symbol_index += 1
        code <<= 1
    return HuffmanTable(
        table_class,
        table_id,
        counts,
        symbols,
        tuple(codes),
        tuple(ranges),
        tuple(lookup),
    )


def parse_huffman_tables(payload: bytes) -> tuple[HuffmanTable, ...]:
    tables: list[HuffmanTable] = []
    offset = 0
    while offset < len(payload):
        if offset + 17 > len(payload):
            raise ValueError("truncated Huffman table")
        size = 17 + sum(payload[offset + 1 : offset + 17])
        if offset + size > len(payload):
            raise ValueError("truncated Huffman table")
        tables.append(build_huffman_table(payload[offset : offset + size]))
        offset += size
    return tuple(tables)


class _BitReader:
    def __init__(self, raw: bytes) -> None:
        logical = bytearray()
        raw_offsets: list[int] = []
        index = 0
        while index < len(raw):
            value = raw[index]
            if value != 0xFF:
                logical.append(value)
                raw_offsets.append(index)
                index += 1
                continue
            if index + 1 >= len(raw):
                raise _CodecError("dangling FF byte")
            following = raw[index + 1]
            if following == 0x00:
                logical.append(0xFF)
                raw_offsets.append(index)
                index += 2
                continue
            raise _CodecError("unexpected marker in entropy data")
        self._data = bytes(logical)
        self._raw_offsets = tuple(raw_offsets)
        self._bit_position = 0

    @property
    def raw_offset(self) -> int:
        byte_index = self._bit_position // 8
        if byte_index >= len(self._raw_offsets):
            return self._raw_offsets[-1] + 1 if self._raw_offsets else 0
        return self._raw_offsets[byte_index]

    @property
    def bit_offset(self) -> int:
        return self._bit_position & 7

    def read_bit(self) -> int:
        if self._bit_position >= len(self._data) * 8:
            raise _CodecError("entropy data ended mid-code")
        byte = self._data[self._bit_position // 8]
        value = (byte >> (7 - (self._bit_position & 7))) & 1
        self._bit_position += 1
        return value

    def read_bits(self, count: int) -> int:
        value = 0
        for _ in range(count):
            value = (value << 1) | self.read_bit()
        return value

    def clean_end(self) -> bool:
        while self._bit_position < len(self._data) * 8:
            if self.read_bit() != 1:
                return False
        return True


class _BitWriter:
    def __init__(self) -> None:
        self._data = bytearray()
        self._current = 0
        self._bits = 0

    def write(self, value: int, bit_count: int) -> None:
        if bit_count < 0 or value < 0 or value >= (1 << bit_count if bit_count else 1):
            raise _CodecError("invalid bit value")
        for shift in range(bit_count - 1, -1, -1):
            self._current = (self._current << 1) | ((value >> shift) & 1)
            self._bits += 1
            if self._bits == 8:
                self._emit(self._current)
                self._current = 0
                self._bits = 0

    def _emit(self, value: int) -> None:
        self._data.append(value)
        if value == 0xFF:
            self._data.append(0x00)

    def finish(self) -> bytes:
        if self._bits:
            value = (self._current << (8 - self._bits)) | ((1 << (8 - self._bits)) - 1)
            self._emit(value)
            self._current = 0
            self._bits = 0
        return bytes(self._data)


def _decode_symbol(reader: _BitReader, table: HuffmanTable) -> int:
    code = 0
    for bit_length in range(1, 17):
        code = (code << 1) | reader.read_bit()
        minimum, maximum, symbol_base = table.decode_ranges[bit_length]
        if minimum <= code <= maximum:
            return table.symbols[symbol_base + code - minimum]
    raise _CodecError("invalid Huffman prefix")


def _write_symbol(writer: _BitWriter, table: HuffmanTable, symbol: int) -> None:
    if not 0 <= symbol <= 255:
        raise _CodecError("invalid Huffman symbol")
    code, bit_length = table.encode_lookup[symbol]
    if bit_length == 0:
        raise _CodecError("unencodable Huffman symbol")
    writer.write(code, bit_length)


def _receive_extend(reader: _BitReader, size: int) -> int:
    if size == 0:
        return 0
    bits = reader.read_bits(size)
    return bits if bits >= 1 << (size - 1) else bits - (1 << size) + 1


def _amplitude(value: int) -> tuple[int, int]:
    if value == 0:
        return 0, 0
    size = abs(value).bit_length()
    bits = value if value > 0 else value + (1 << size) - 1
    return size, bits


@dataclass(slots=True)
class _MutableComponent:
    record: ComponentCoefficients
    values: list[int]
    approximation: list[int]
    synthetic_masks: list[int]


def _unpack_coefficients(data: bytes, block_count: int) -> list[int]:
    if len(data) != block_count * 128:
        raise ValueError("coefficient byte length does not match geometry")
    return [int.from_bytes(data[index : index + 2], "big", signed=True) for index in range(0, len(data), 2)]


def _pack_coefficients(values: list[int]) -> bytes:
    output = bytearray()
    for value in values:
        if not -32768 <= value <= 32767:
            raise _CodecError("coefficient exceeds signed 16-bit storage")
        output.extend(value.to_bytes(2, "big", signed=True))
    return bytes(output)


def _new_grid(frame: JpegFrame) -> tuple[CoefficientGrid, list[_MutableComponent]]:
    if not frame.valid or frame.marker not in {0xC0, 0xC1, 0xC2}:
        raise ValueError("unsupported JPEG frame")
    hmax = max(component.horizontal_sampling for component in frame.components)
    vmax = max(component.vertical_sampling for component in frame.components)
    mcu_columns = (frame.width + 8 * hmax - 1) // (8 * hmax)
    mcu_rows = (frame.height + 8 * vmax - 1) // (8 * vmax)
    records: list[ComponentCoefficients] = []
    mutable: list[_MutableComponent] = []
    for component in frame.components:
        padded_columns = mcu_columns * component.horizontal_sampling
        padded_rows = mcu_rows * component.vertical_sampling
        actual_columns = (frame.width * component.horizontal_sampling + 8 * hmax - 1) // (8 * hmax)
        actual_rows = (frame.height * component.vertical_sampling + 8 * vmax - 1) // (8 * vmax)
        block_count = padded_columns * padded_rows
        record = ComponentCoefficients(
            component.component_id,
            component.horizontal_sampling,
            component.vertical_sampling,
            padded_columns,
            padded_rows,
            actual_columns,
            actual_rows,
            b"\x00" * (block_count * 128),
            b"\xff" * 64,
            (0,) * block_count,
        )
        records.append(record)
        mutable.append(_MutableComponent(record, [0] * (block_count * 64), [0xFF] * 64, [0] * block_count))
    return (
        CoefficientGrid(
            frame.width,
            frame.height,
            frame.precision,
            hmax,
            vmax,
            mcu_columns,
            mcu_rows,
            tuple(records),
            (False,) * (mcu_columns * mcu_rows),
        ),
        mutable,
    )


def _thaw_grid(frame: JpegFrame, prior_grid: CoefficientGrid | None) -> tuple[CoefficientGrid, list[_MutableComponent]]:
    empty, empty_mutable = _new_grid(frame)
    if prior_grid is None:
        return empty, empty_mutable
    if (
        prior_grid.width != frame.width
        or prior_grid.height != frame.height
        or prior_grid.precision != frame.precision
        or tuple(component.component_id for component in prior_grid.components) != frame.component_ids
    ):
        raise ValueError("prior coefficient grid does not match frame")
    mutable: list[_MutableComponent] = []
    for record, expected in zip(prior_grid.components, empty.components):
        if (
            record.padded_block_columns != expected.padded_block_columns
            or record.padded_block_rows != expected.padded_block_rows
            or len(record.approximation_low) != 64
            or len(record.synthetic_masks) != record.padded_block_columns * record.padded_block_rows
        ):
            raise ValueError("prior coefficient grid geometry is invalid")
        block_count = record.padded_block_columns * record.padded_block_rows
        mutable.append(
            _MutableComponent(
                record,
                _unpack_coefficients(record.coefficients, block_count),
                list(record.approximation_low),
                list(record.synthetic_masks),
            )
        )
    return prior_grid, mutable


def _scan_mcus(grid: CoefficientGrid, frame: JpegFrame, scan: JpegScan) -> tuple[tuple[tuple[int, int], ...], ...]:
    component_indices = {component.component_id: index for index, component in enumerate(frame.components)}
    try:
        selected = tuple((component_indices[item.component_id], item) for item in scan.components)
    except KeyError as failure:
        raise ValueError("scan references unknown frame component") from failure
    mcus: list[tuple[tuple[int, int], ...]] = []
    if len(selected) > 1:
        for my in range(grid.mcu_rows):
            for mx in range(grid.mcu_columns):
                blocks: list[tuple[int, int]] = []
                for component_index, _ in selected:
                    component = grid.components[component_index]
                    for vertical in range(component.vertical_sampling):
                        for horizontal in range(component.horizontal_sampling):
                            block_x = mx * component.horizontal_sampling + horizontal
                            block_y = my * component.vertical_sampling + vertical
                            blocks.append((component_index, block_y * component.padded_block_columns + block_x))
                mcus.append(tuple(blocks))
    else:
        component_index, _ = selected[0]
        component = grid.components[component_index]
        for block_y in range(component.actual_block_rows):
            for block_x in range(component.actual_block_columns):
                mcus.append(((component_index, block_y * component.padded_block_columns + block_x),))
    return tuple(mcus)


def _validate_progressive_state(mutable: list[_MutableComponent], scan: JpegScan) -> None:
    selected_ids = {component.component_id for component in scan.components}
    for component in mutable:
        if component.record.component_id not in selected_ids:
            continue
        for spectral in range(scan.spectral_start, scan.spectral_end + 1):
            previous = component.approximation[spectral]
            if scan.successive_high == 0:
                if previous != 0xFF:
                    raise ValueError("progressive first scan repeats transmitted coefficients")
            elif previous != scan.successive_high:
                raise ValueError("progressive refinement does not match prior approximation")


def _tables_for_block(
    scan: JpegScan,
    frame: JpegFrame,
    component_index: int,
    tables: Mapping[tuple[int, int], HuffmanTable],
) -> tuple[HuffmanTable | None, HuffmanTable | None]:
    component_id = frame.components[component_index].component_id
    selector = next(item for item in scan.components if item.component_id == component_id)
    dc = tables.get((0, selector.dc_table_id))
    ac = tables.get((1, selector.ac_table_id))
    return dc, ac


def _decode_block(
    reader: _BitReader,
    values: list[int],
    block_index: int,
    scan: JpegScan,
    dc_table: HuffmanTable | None,
    ac_table: HuffmanTable | None,
    predictors: dict[int, int],
    component_id: int,
    eobrun: list[int],
) -> None:
    base = block_index * 64
    ss, se, ah, al = scan.spectral_start, scan.spectral_end, scan.successive_high, scan.successive_low
    sequential = ss == 0 and se == 63 and ah == al == 0
    if sequential or (ss == se == 0 and ah == 0):
        if dc_table is None:
            raise _CodecError("missing DC Huffman table")
        category = _decode_symbol(reader, dc_table)
        maximum = 11 if dc_table.table_class == 0 else 0
        if category > maximum:
            raise _CodecError("illegal DC category")
        predictors[component_id] += _receive_extend(reader, category)
        values[base] = predictors[component_id] << al
        if not sequential:
            return
    elif ss == se == 0:
        if reader.read_bit():
            values[base] |= 1 << al
        return

    if ac_table is None:
        raise _CodecError("missing AC Huffman table")
    if sequential or ah == 0:
        if not sequential and eobrun[0] > 0:
            eobrun[0] -= 1
            return
        spectral = 1 if sequential else ss
        end = 63 if sequential else se
        while spectral <= end:
            symbol = _decode_symbol(reader, ac_table)
            run, size = symbol >> 4, symbol & 0x0F
            if size == 0:
                if run == 15:
                    spectral += 16
                    if spectral > end + 1:
                        raise _CodecError("AC zero run exceeds spectral band")
                    continue
                if not sequential:
                    eobrun[0] = (1 << run) + reader.read_bits(run) - 1
                break
            if size > 10:
                raise _CodecError("illegal AC category")
            spectral += run
            if spectral > end:
                raise _CodecError("AC run exceeds spectral band")
            value = _receive_extend(reader, size)
            values[base + ZIGZAG_TO_NATURAL[spectral]] = value << al
            spectral += 1
        return

    p1 = 1 << al
    if eobrun[0] > 0:
        for spectral in range(ss, se + 1):
            natural = base + ZIGZAG_TO_NATURAL[spectral]
            coefficient = values[natural]
            if coefficient and reader.read_bit() and abs(coefficient) & p1 == 0:
                values[natural] += p1 if coefficient > 0 else -p1
        eobrun[0] -= 1
        return

    spectral = ss
    while spectral <= se:
        symbol = _decode_symbol(reader, ac_table)
        run, size = symbol >> 4, symbol & 0x0F
        if size not in (0, 1):
            raise _CodecError("illegal AC refinement symbol")
        if size == 0 and run < 15:
            eobrun[0] = (1 << run) + reader.read_bits(run)
            while spectral <= se:
                natural = base + ZIGZAG_TO_NATURAL[spectral]
                coefficient = values[natural]
                if coefficient and reader.read_bit() and abs(coefficient) & p1 == 0:
                    values[natural] += p1 if coefficient > 0 else -p1
                spectral += 1
            eobrun[0] -= 1
            return
        zeros = 16 if size == 0 else run
        new_value = 0
        if size == 1:
            new_value = p1 if reader.read_bit() else -p1
        while spectral <= se:
            natural = base + ZIGZAG_TO_NATURAL[spectral]
            coefficient = values[natural]
            if coefficient:
                if reader.read_bit() and abs(coefficient) & p1 == 0:
                    values[natural] += p1 if coefficient > 0 else -p1
            elif zeros:
                zeros -= 1
                if size == 0 and zeros == 0:
                    spectral += 1
                    break
            else:
                values[natural] = new_value
                spectral += 1
                break
            spectral += 1
        if zeros:
            raise _CodecError("AC refinement run exceeds spectral band")


def _encode_block(
    writer: _BitWriter,
    values: list[int],
    block_index: int,
    scan: JpegScan,
    dc_table: HuffmanTable | None,
    ac_table: HuffmanTable | None,
    predictors: dict[int, int],
    component_id: int,
) -> None:
    base = block_index * 64
    ss, se, ah, al = scan.spectral_start, scan.spectral_end, scan.successive_high, scan.successive_low
    sequential = ss == 0 and se == 63 and ah == al == 0
    if sequential or (ss == se == 0 and ah == 0):
        if dc_table is None:
            raise _CodecError("missing DC Huffman table")
        transmitted = values[base] >> al
        difference = transmitted - predictors[component_id]
        predictors[component_id] = transmitted
        size, amplitude = _amplitude(difference)
        _write_symbol(writer, dc_table, size)
        writer.write(amplitude, size)
        if not sequential:
            return
    elif ss == se == 0:
        writer.write((values[base] >> al) & 1, 1)
        return

    if ac_table is None:
        raise _CodecError("missing AC Huffman table")
    if sequential or ah == 0:
        start = 1 if sequential else ss
        end = 63 if sequential else se
        run = 0
        for spectral in range(start, end + 1):
            coefficient = values[base + ZIGZAG_TO_NATURAL[spectral]]
            transmitted = coefficient if sequential else (abs(coefficient) >> al) * (1 if coefficient >= 0 else -1)
            if transmitted == 0:
                run += 1
                continue
            while run >= 16:
                _write_symbol(writer, ac_table, 0xF0)
                run -= 16
            size, amplitude = _amplitude(transmitted)
            _write_symbol(writer, ac_table, (run << 4) | size)
            writer.write(amplitude, size)
            run = 0
        if run:
            _write_symbol(writer, ac_table, 0x00)
        return

    p1 = 1 << al
    spectral = ss
    while spectral <= se:
        zero_count = 0
        existing_bits: list[int] = []
        next_new: tuple[int, int] | None = None
        probe = spectral
        while probe <= se:
            coefficient = values[base + ZIGZAG_TO_NATURAL[probe]]
            if abs(coefficient) >> ah:
                existing_bits.append(1 if abs(coefficient) & p1 else 0)
            elif abs(coefficient) & p1:
                next_new = (probe, 1 if coefficient > 0 else 0)
                break
            else:
                zero_count += 1
            if zero_count == 16:
                break
            probe += 1
        if next_new is None and probe > se:
            _write_symbol(writer, ac_table, 0x00)
            for correction in existing_bits:
                writer.write(correction, 1)
            return
        if zero_count == 16:
            _write_symbol(writer, ac_table, 0xF0)
            for correction in existing_bits:
                writer.write(correction, 1)
            consumed_zeros = 0
            while spectral <= se and consumed_zeros < 16:
                coefficient = values[base + ZIGZAG_TO_NATURAL[spectral]]
                if not (abs(coefficient) >> ah):
                    consumed_zeros += 1
                spectral += 1
            continue
        assert next_new is not None
        _write_symbol(writer, ac_table, (zero_count << 4) | 1)
        for correction in existing_bits:
            writer.write(correction, 1)
        writer.write(next_new[1], 1)
        spectral = next_new[0] + 1


def _emit_eobrun(writer: _BitWriter, table: HuffmanTable, available_blocks: int) -> int:
    choices: list[tuple[int, int, int]] = []
    for symbol in table.symbols:
        run = symbol >> 4
        size = symbol & 0x0F
        if size != 0 or run == 15:
            continue
        minimum = 1 << run
        maximum = (1 << (run + 1)) - 1
        if available_blocks >= minimum:
            represented = min(available_blocks, maximum)
            choices.append((represented, run, symbol))
    if not choices:
        raise _CodecError("Huffman table cannot encode required EOB run")
    represented, run, symbol = max(choices)
    _write_symbol(writer, table, symbol)
    writer.write(represented - (1 << run), run)
    return represented


def _encode_progressive_ac_scan(
    writer: _BitWriter,
    mutable: list[_MutableComponent],
    blocks: tuple[tuple[int, int], ...],
    frame: JpegFrame,
    scan: JpegScan,
    huffman_tables: Mapping[tuple[int, int], HuffmanTable],
) -> None:
    component_index = blocks[0][0]
    _, table = _tables_for_block(scan, frame, component_index, huffman_tables)
    if table is None:
        raise _CodecError("missing AC Huffman table")
    ss, se, ah, al = scan.spectral_start, scan.spectral_end, scan.successive_high, scan.successive_low

    def coefficient(block_index: int, spectral: int) -> int:
        return mutable[component_index].values[block_index * 64 + ZIGZAG_TO_NATURAL[spectral]]

    if ah == 0:
        def transmitted(block_index: int, spectral: int) -> int:
            value = coefficient(block_index, spectral)
            return (abs(value) >> al) * (1 if value >= 0 else -1)

        def empty(block_index: int) -> bool:
            return all(transmitted(block_index, spectral) == 0 for spectral in range(ss, se + 1))

        block_cursor = 0
        while block_cursor < len(blocks):
            block_index = blocks[block_cursor][1]
            last_nonzero = next(
                (
                    spectral
                    for spectral in range(se, ss - 1, -1)
                    if transmitted(block_index, spectral) != 0
                ),
                None,
            )
            run = 0
            if last_nonzero is not None:
                for spectral in range(ss, last_nonzero + 1):
                    value = transmitted(block_index, spectral)
                    if value == 0:
                        run += 1
                        continue
                    while run >= 16:
                        _write_symbol(writer, table, 0xF0)
                        run -= 16
                    size, amplitude = _amplitude(value)
                    _write_symbol(writer, table, (run << 4) | size)
                    writer.write(amplitude, size)
                    run = 0
            if last_nonzero == se:
                block_cursor += 1
                continue
            available = 1
            while block_cursor + available < len(blocks) and empty(blocks[block_cursor + available][1]):
                available += 1
            represented = _emit_eobrun(writer, table, available)
            block_cursor += represented
        return

    p1 = 1 << al

    def is_existing(block_index: int, spectral: int) -> bool:
        return abs(coefficient(block_index, spectral)) >> ah != 0

    def is_new(block_index: int, spectral: int) -> bool:
        value = coefficient(block_index, spectral)
        return not is_existing(block_index, spectral) and bool(abs(value) & p1)

    def has_new(block_index: int) -> bool:
        return any(is_new(block_index, spectral) for spectral in range(ss, se + 1))

    block_cursor = 0
    while block_cursor < len(blocks):
        block_index = blocks[block_cursor][1]
        spectral = ss
        while spectral <= se:
            next_new = next((position for position in range(spectral, se + 1) if is_new(block_index, position)), None)
            if next_new is None:
                break
            zero_count = 0
            correction_bits: list[int] = []
            position = spectral
            while position < next_new:
                if is_existing(block_index, position):
                    correction_bits.append(1 if abs(coefficient(block_index, position)) & p1 else 0)
                else:
                    zero_count += 1
                    if zero_count == 16:
                        break
                position += 1
            if zero_count == 16:
                _write_symbol(writer, table, 0xF0)
                for bit in correction_bits:
                    writer.write(bit, 1)
                consumed_zeros = 0
                while spectral <= se and consumed_zeros < 16:
                    if not is_existing(block_index, spectral):
                        consumed_zeros += 1
                    spectral += 1
                continue
            _write_symbol(writer, table, (zero_count << 4) | 1)
            writer.write(1 if coefficient(block_index, next_new) > 0 else 0, 1)
            for bit in correction_bits:
                writer.write(bit, 1)
            spectral = next_new + 1

        if spectral > se:
            block_cursor += 1
            continue
        available = 1
        while block_cursor + available < len(blocks) and not has_new(blocks[block_cursor + available][1]):
            available += 1
        represented = _emit_eobrun(writer, table, available)
        for relative in range(represented):
            correction_block = blocks[block_cursor + relative][1]
            start = spectral if relative == 0 else ss
            for position in range(start, se + 1):
                if is_existing(correction_block, position):
                    writer.write(1 if abs(coefficient(correction_block, position)) & p1 else 0, 1)
        block_cursor += represented


def _freeze(
    base_grid: CoefficientGrid,
    mutable: list[_MutableComponent],
    outcome: ScanOutcome,
    mcu_availability: list[bool],
) -> CoefficientGrid:
    components = tuple(
        replace(
            item.record,
            coefficients=_pack_coefficients(item.values),
            approximation_low=bytes(item.approximation),
            synthetic_masks=tuple(item.synthetic_masks),
        )
        for item in mutable
    )
    return replace(
        base_grid,
        components=components,
        mcu_availability=tuple(mcu_availability),
        scan_outcomes=base_grid.scan_outcomes + (outcome,),
    )


def _split_restart_chunks(scan_bytes: bytes) -> tuple[tuple[bytes, ...], tuple[int, ...]]:
    chunks: list[bytes] = []
    markers: list[int] = []
    start = 0
    index = 0
    while index < len(scan_bytes):
        if scan_bytes[index] != 0xFF:
            index += 1
            continue
        code_index = index + 1
        while code_index < len(scan_bytes) and scan_bytes[code_index] == 0xFF:
            code_index += 1
        if code_index >= len(scan_bytes):
            break
        marker = scan_bytes[code_index]
        if marker == 0x00:
            index = code_index + 1
            continue
        if 0xD0 <= marker <= 0xD7:
            chunks.append(scan_bytes[start:index])
            markers.append(marker)
            start = code_index + 1
            index = start
            continue
        break
    chunks.append(scan_bytes[start:])
    return tuple(chunks), tuple(markers)


def _restart_boundary_alignment(markers: tuple[int, ...], interval_count: int) -> tuple[int, ...] | None:
    """Map observed RST markers to bounded boundary ordinals."""
    if not markers:
        return ()
    alignments: list[tuple[int, ...]] = [()]
    for marker in markers:
        if not 0xD0 <= marker <= 0xD7:
            return None
        candidates: list[tuple[int, ...]] = []
        for alignment in alignments:
            start = alignment[-1] + 1 if alignment else 0
            for ordinal in range(start, max(start, interval_count - 1)):
                if 0xD0 + (ordinal & 7) == marker:
                    candidates.append(alignment + (ordinal,))
        if not candidates:
            return None
        # Retain only a small deterministic frontier; missing intervals are the cost.
        unique_candidates = set(candidates)
        candidates = sorted(
            unique_candidates,
            key=lambda item: (
                item[0] + sum((item[index] - item[index - 1] - 1) for index in range(1, len(item))),
                item,
            ),
        )[:8]
        alignments = candidates
    if len(alignments) > 1:
        def alignment_cost(item: tuple[int, ...]) -> int:
            return item[0] + sum((item[index] - item[index - 1] - 1) for index in range(1, len(item)))

        if alignment_cost(alignments[0]) == alignment_cost(alignments[1]):
            return None
    return alignments[0]


def decode_scan_coefficients(
    scan_bytes: bytes,
    frame: JpegFrame,
    scan: JpegScan,
    huffman_tables: Mapping[tuple[int, int], HuffmanTable],
    restart_interval: int | None,
    *,
    prior_grid: CoefficientGrid | None = None,
) -> CoefficientGrid:
    mcu_count, blocks_per_mcu = _scan_geometry(frame, scan)
    work_budget = _decode_work_budget(scan_bytes, restart_interval)
    estimated_work = mcu_count * blocks_per_mcu * 64
    if estimated_work > work_budget:
        raise ValueError("coefficient decode work budget exceeded")
    base_grid, mutable = _thaw_grid(frame, prior_grid)
    if frame.marker == 0xC2:
        _validate_progressive_state(mutable, scan)
    mcus = _scan_mcus(base_grid, frame, scan)
    availability = list(base_grid.mcu_availability)
    if len(availability) != len(mcus):
        availability = [False] * len(mcus)
    chunks, markers = _split_restart_chunks(scan_bytes)
    interval_size = restart_interval if restart_interval and restart_interval > 0 else len(mcus)
    interval_count = (len(mcus) + interval_size - 1) // interval_size if mcus else 0
    work_items: list[tuple[int, bytes | None, int | None, bool]] = []
    if restart_interval and restart_interval > 0:
        alignment = _restart_boundary_alignment(markers, interval_count)
        previous_boundary = -1
        if alignment is not None:
            for chunk_index, boundary in enumerate(alignment):
                if boundary < previous_boundary or boundary >= interval_count - 1:
                    alignment = None
                    break
                if boundary == previous_boundary + 1:
                    work_items.append((boundary, chunks[chunk_index], markers[chunk_index], False))
                else:
                    for interval_index in range(previous_boundary + 1, boundary + 1):
                        work_items.append((interval_index, None, markers[chunk_index] if interval_index == boundary else None, True))
                previous_boundary = boundary
            if alignment is not None:
                final_interval = interval_count - 1
                if final_interval == previous_boundary + 1 and len(chunks) > len(alignment):
                    work_items.append((final_interval, chunks[len(alignment)], None, False))
                else:
                    for interval_index in range(previous_boundary + 1, final_interval + 1):
                        work_items.append((interval_index, None, None, True))
        if alignment is None:
            work_items = [(interval_index, None, None, True) for interval_index in range(interval_count)]
    else:
        work_items = [(0, chunks[0] if chunks else scan_bytes, None, False)] if mcus else []

    preserved = 0
    work_used = 0
    interval_outcomes: list[IntervalOutcome] = []
    first_failure: DecodeFailure | None = None

    for interval_index, chunk, marker, forced_synthetic in work_items:
        mcu_start = interval_index * interval_size
        expected = min(interval_size, len(mcus) - mcu_start)
        if expected <= 0:
            continue
        if forced_synthetic or chunk is None:
            failure = DecodeFailure(
                "missing_restart_boundary",
                0,
                0,
                interval_index,
                mcu_start,
                None,
                None,
                None,
                "restart boundary does not isolate this interval",
            )
            if first_failure is None:
                first_failure = failure
            interval_outcomes.append(
                IntervalOutcome(interval_index, 0, 0, expected, 0, marker, "absent", failure)
            )
            continue
        reader: _BitReader | None = None
        decoded = 0
        interval_blocks = tuple(
            block
            for mcu in mcus[mcu_start : mcu_start + expected]
            for block in mcu
        )
        interval_snapshot = _snapshot_blocks(mutable, interval_blocks)
        availability_snapshot = availability[mcu_start : mcu_start + expected]
        predictors = {component.component_id: 0 for component in frame.components}
        eobrun = [0]
        failure: DecodeFailure | None = None
        try:
            reader = _BitReader(chunk)
            for local_mcu in range(expected):
                current_mcu = mcus[mcu_start + local_mcu]
                work_used += len(current_mcu) * 64
                if work_used > work_budget:
                    raise _CodecError("coefficient decode work budget exceeded")
                mcu_snapshot = _snapshot_blocks(mutable, current_mcu)
                predictor_snapshot = predictors.copy()
                eob_snapshot = eobrun[0]
                try:
                    for component_index, block_index in current_mcu:
                        dc_table, ac_table = _tables_for_block(scan, frame, component_index, huffman_tables)
                        _decode_block(
                            reader,
                            mutable[component_index].values,
                            block_index,
                            scan,
                            dc_table,
                            ac_table,
                            predictors,
                            frame.components[component_index].component_id,
                            eobrun,
                        )
                except _CodecError:
                    _restore_blocks(mutable, mcu_snapshot)
                    predictors = predictor_snapshot
                    eobrun[0] = eob_snapshot
                    raise
                decoded += 1
                availability[mcu_start + local_mcu] = True
            if not reader.clean_end():
                raise _CodecError("entropy padding is not all ones")
        except _CodecError as error:
            raw_offset = reader.raw_offset if reader is not None else 0
            bit_offset = reader.bit_offset if reader is not None else 0
            failure = DecodeFailure(
                "decode_failure",
                raw_offset,
                bit_offset,
                interval_index,
                mcu_start + decoded,
                None,
                None,
                None,
                str(error),
            )
            if first_failure is None:
                first_failure = failure
            if restart_interval:
                _restore_blocks(mutable, interval_snapshot)
                availability[mcu_start : mcu_start + expected] = availability_snapshot
                decoded = 0
        preserved += decoded
        interval_outcomes.append(
            IntervalOutcome(
                interval_index,
                0,
                len(chunk),
                expected,
                decoded,
                marker,
                "preserved" if decoded == expected else "absent" if decoded == 0 else "partial",
                failure,
            )
        )
        if failure is not None and not restart_interval:
            break
    for component in mutable:
        if component.record.component_id in scan.component_ids:
            for spectral in range(scan.spectral_start, scan.spectral_end + 1):
                component.approximation[spectral] = scan.successive_low
    outcome = ScanOutcome(
        expected_mcus=len(mcus),
        decoded_mcus=preserved,
        preserved_mcus=preserved,
        synthetic_mcus=0,
        raw_bytes_consumed=len(scan_bytes),
        clean_end=first_failure is None,
        complete=first_failure is None and preserved == len(mcus),
        first_error_offset=None if first_failure is None else first_failure.raw_byte_offset,
        intervals=tuple(interval_outcomes),
        failure=first_failure,
    )
    return _freeze(base_grid, mutable, outcome, availability)


def recover_entropy_intervals(
    scan_bytes: bytes,
    frame: JpegFrame,
    scan: JpegScan,
    huffman_tables: Mapping[tuple[int, int], HuffmanTable],
    restart_interval: int | None,
    *,
    prior_grid: CoefficientGrid | None = None,
) -> CoefficientGrid:
    """Decode only source-verifiable MCU data, leaving unavailable MCUs absent.

    The decoder leaves incomplete intervals absent.  This explicit entry point
    normalizes their provenance for publishable recovery so unavailable data is
    never counted as decoded or allowed to authorize a full-size re-encode.
    """
    grid = decode_scan_coefficients(
        scan_bytes,
        frame,
        scan,
        huffman_tables,
        restart_interval,
        prior_grid=prior_grid,
    )
    outcome = grid.scan_outcomes[-1]
    intervals = tuple(
        replace(
            interval,
            disposition="absent"
            if interval.disposition in {"synthetic", "partial"}
            else interval.disposition,
        )
        for interval in outcome.intervals
    )
    strict_outcome = replace(
        outcome,
        decoded_mcus=outcome.preserved_mcus,
        synthetic_mcus=0,
        complete=outcome.failure is None and outcome.preserved_mcus == outcome.expected_mcus,
        intervals=intervals,
    )
    return replace(grid, scan_outcomes=grid.scan_outcomes[:-1] + (strict_outcome,))


def encode_scan_coefficients(
    grid: CoefficientGrid,
    frame: JpegFrame,
    scan: JpegScan,
    huffman_tables: Mapping[tuple[int, int], HuffmanTable],
    restart_interval: int | None,
) -> bytes:
    _, mutable = _thaw_grid(frame, grid)
    mcus = _scan_mcus(grid, frame, scan)
    if frame.marker == 0xC0 and grid.mcu_availability and (
        len(grid.mcu_availability) != len(mcus) or not all(grid.mcu_availability)
    ):
        raise ValueError("cannot encode a grid with unavailable MCU coefficients")
    interval_size = restart_interval if restart_interval and restart_interval > 0 else len(mcus)
    output = bytearray()
    for interval_index, start in enumerate(range(0, len(mcus), interval_size)):
        writer = _BitWriter()
        predictors = {component.component_id: 0 for component in frame.components}
        interval_mcus = mcus[start : start + interval_size]
        if scan.spectral_start > 0:
            flat_blocks = tuple(block for mcu in interval_mcus for block in mcu)
            _encode_progressive_ac_scan(writer, mutable, flat_blocks, frame, scan, huffman_tables)
        else:
            for mcu in interval_mcus:
                for component_index, block_index in mcu:
                    dc_table, ac_table = _tables_for_block(scan, frame, component_index, huffman_tables)
                    _encode_block(
                        writer,
                        mutable[component_index].values,
                        block_index,
                        scan,
                        dc_table,
                        ac_table,
                        predictors,
                        frame.components[component_index].component_id,
                    )
        output.extend(writer.finish())
        if start + interval_size < len(mcus):
            output.extend((0xFF, 0xD0 + (interval_index & 7)))
    return bytes(output)
