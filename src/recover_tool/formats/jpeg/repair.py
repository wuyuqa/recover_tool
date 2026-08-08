from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from hashlib import sha256
from itertools import islice, product
from math import gcd, isqrt

from recover_tool.core.model import DamageIssue, DamagePrecision, Evidence, FileType, PatchOp, PatchOpKind, PatchPlan
from recover_tool.formats.jpeg.coefficients import CoefficientGrid, HuffmanTable
from recover_tool.formats.jpeg.model import (
    JpegDimensionEvidence,
    JpegEntropyRegion,
    JpegFrame,
    JpegFrameComponent,
    JpegHeaderTopology,
    JpegScan,
    JpegScanComponent,
    JpegStructure,
)
from recover_tool.formats.jpeg.parse import find_entropy_regions, parse_jpeg

_SOF_MARKERS = {
    0xC0,
    0xC1,
    0xC2,
    0xC3,
    0xC5,
    0xC6,
    0xC7,
    0xC9,
    0xCA,
    0xCB,
    0xCD,
    0xCE,
    0xCF,
}
_LEGAL_MARKERS = {0xD8, 0xD9, 0x01, *range(0xD0, 0xD8), *range(0xE0, 0xF0), 0xDB, 0xC4, 0xCC, 0xDC, 0xDD, 0xDE, 0xDF, 0xDA, 0xFE, *_SOF_MARKERS}
_GRAMMAR_MARKERS = {0xDB, 0xC4, 0xDD, 0xDA, *_SOF_MARKERS}
_STANDALONE_MARKERS = {0xD8, 0xD9, 0x01, *range(0xD0, 0xD8)}
_PASSTHROUGH_LENGTH_MARKERS = {*range(0xE0, 0xF0), 0xCC, 0xDC, 0xDE, 0xDF, 0xFE}
_MAX_SUSPECT_SEGMENTS = 32
_MAX_SEARCH_BYTES = 1 << 20
_MAX_RESYNC_FORWARD_BYTES = 256 << 10
_MAX_MARKER_HITS = 256
_MAX_DIAGNOSTIC_ISSUES = 64
_MAX_EXIF_IFD_ENTRIES = 64
_MAX_ENTROPY_DIAGNOSTIC_SCAN_BYTES = 16 << 10
_MAX_ENTROPY_DIAGNOSTIC_MCUS = 1024
_MAX_DIMENSION_TRIALS = 512
_MAX_SYNTHETIC_DIMENSION = 8192
_MAX_HARD_PLAN_CANDIDATES = 32

# Annex K baseline definitions are the final provenance tier and must still
# pass complete coefficient checks.
_ANNEX_K_TABLE_DEFINITIONS = {
    (0, 0): bytes.fromhex("0000010501010101010100000000000000000102030405060708090a0b"),
    (1, 0): bytes.fromhex(
        "100002010303020403050504040000017d"
        "01020300041105122131410613516107227114328191a1082342b1c11552d1f02433627282090a"
        "161718191a25262728292a3435363738393a434445464748494a535455565758595a636465666768696a"
        "737475767778797a838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9ba"
        "c2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae1e2e3e4e5e6e7e8e9eaf1f2f3f4f5f6f7f8f9fa"
    ),
    (0, 1): bytes.fromhex("0100030101010101010101010000000000000102030405060708090a0b"),
    (1, 1): bytes.fromhex(
        "1100020102040403040705040400010277"
        "000102031104052131061241510761711322328108144291a1b1c109233352f0156272d10a"
        "162434e125f11718191a262728292a35363738393a434445464748494a535455565758595a636465666768696a"
        "737475767778797a82838485868788898a92939495969798999aa2a3a4a5a6a7a8a9aab2b3b4b5b6b7b8b9ba"
        "c2c3c4c5c6c7c8c9cad2d3d4d5d6d7d8d9dae2e3e4e5e6e7e8e9eaf2f3f4f5f6f7f8f9fa"
    ),
}


@dataclass(frozen=True, slots=True)
class _App1Metadata:
    exact_pairs: tuple[tuple[int, int], ...]
    thumbnail_ratio: tuple[int, int] | None
    thumbnail: bytes | None


@dataclass(frozen=True, slots=True)
class _TiffField:
    field_type: int
    count: int
    value: bytes


@dataclass(frozen=True, slots=True)
class _SourceHuffmanDefinition:
    order: int
    offset: int
    table: HuffmanTable


@dataclass(frozen=True, slots=True)
class _HuffmanCandidate:
    provenance_tier: int
    rank: tuple[object, ...]
    source_offset: int
    source_table_id: int
    table: HuffmanTable


@dataclass(frozen=True, slots=True)
class _HuffmanConfiguration:
    tables: dict[tuple[int, int], HuffmanTable]
    selections: tuple[tuple[tuple[int, int], _HuffmanCandidate], ...]


def _parse_exif_app1(payload: bytes) -> _App1Metadata | None:
    """Parse bounded classic Exif TIFF metadata without decoding image pixels."""
    if not payload.startswith(b"Exif\x00\x00"):
        return None
    tiff = payload[6:]
    if len(tiff) < 8 or tiff[:2] not in {b"II", b"MM"}:
        return None
    byte_order = "little" if tiff[:2] == b"II" else "big"

    def read_u16(offset: int) -> int | None:
        if offset < 0 or offset + 2 > len(tiff):
            return None
        return int.from_bytes(tiff[offset : offset + 2], byte_order)

    def read_u32(offset: int) -> int | None:
        if offset < 0 or offset + 4 > len(tiff):
            return None
        return int.from_bytes(tiff[offset : offset + 4], byte_order)

    if read_u16(2) != 42:
        return None
    ifd0_offset = read_u32(4)
    if ifd0_offset is None or ifd0_offset < 8:
        return None

    type_widths = {
        1: 1,
        2: 1,
        3: 2,
        4: 4,
        5: 8,
        6: 1,
        7: 1,
        8: 2,
        9: 4,
        10: 8,
        11: 4,
        12: 8,
        13: 4,
    }
    visited: set[int] = set()

    def parse_ifd(offset: int) -> tuple[dict[int, _TiffField], int] | None:
        if offset in visited or len(visited) >= 3:
            return None
        visited.add(offset)
        count = read_u16(offset)
        if count is None or count > _MAX_EXIF_IFD_ENTRIES:
            return None
        end = offset + 2 + count * 12 + 4
        if end > len(tiff):
            return None
        fields: dict[int, _TiffField] = {}
        for index in range(count):
            entry = offset + 2 + index * 12
            tag = read_u16(entry)
            field_type = read_u16(entry + 2)
            item_count = read_u32(entry + 4)
            if tag is None or field_type is None or item_count is None or item_count == 0:
                continue
            width = type_widths.get(field_type)
            if width is None:
                continue
            size = item_count * width
            if size > 65536:
                continue
            if size <= 4:
                value = tiff[entry + 8 : entry + 8 + size]
            else:
                value_offset = read_u32(entry + 8)
                if value_offset is None or value_offset + size > len(tiff):
                    continue
                value = tiff[value_offset : value_offset + size]
            fields.setdefault(tag, _TiffField(field_type, item_count, value))
        next_offset = read_u32(offset + 2 + count * 12)
        return fields, next_offset or 0

    def scalar(field: _TiffField | None, *, pointer: bool = False) -> int | None:
        accepted = {4, 13} if pointer else {3, 4}
        if field is None or field.count != 1 or field.field_type not in accepted:
            return None
        width = 2 if field.field_type == 3 else 4
        if len(field.value) != width:
            return None
        value = int.from_bytes(field.value, byte_order)
        if pointer:
            return value if value > 0 else None
        return value if 1 <= value <= 65535 else None

    parsed_ifd0 = parse_ifd(ifd0_offset)
    if parsed_ifd0 is None:
        return None
    ifd0, ifd1_offset = parsed_ifd0
    orientation = scalar(ifd0.get(0x0112))
    if orientation not in range(1, 9):
        orientation = 1
    swap = orientation in {5, 6, 7, 8}

    exact_pairs: list[tuple[int, int]] = []
    exif_pointer = scalar(ifd0.get(0x8769), pointer=True)
    if exif_pointer is not None:
        parsed_exif = parse_ifd(exif_pointer)
        if parsed_exif is not None:
            exif_fields, _ = parsed_exif
            width = scalar(exif_fields.get(0xA002))
            height = scalar(exif_fields.get(0xA003))
            if width is not None and height is not None:
                exact_pairs.append((height, width) if swap else (width, height))
    width = scalar(ifd0.get(0x0100))
    height = scalar(ifd0.get(0x0101))
    if width is not None and height is not None:
        pair = (height, width) if swap else (width, height)
        if pair not in exact_pairs:
            exact_pairs.append(pair)

    thumbnail_ratio: tuple[int, int] | None = None
    thumbnail_bytes: bytes | None = None
    if ifd1_offset:
        parsed_ifd1 = parse_ifd(ifd1_offset)
        if parsed_ifd1 is not None:
            ifd1, _ = parsed_ifd1
            offset = scalar(ifd1.get(0x0201), pointer=True)
            length = scalar(ifd1.get(0x0202), pointer=True)
            if offset is not None and length is not None and length <= 65536 and offset + length <= len(tiff):
                thumbnail = tiff[offset : offset + length]
                thumbnail_structure = parse_jpeg(thumbnail)
                thumbnail_frame = next((frame for frame in thumbnail_structure.frames if frame.valid), None)
                if thumbnail_frame is not None:
                    thumbnail_bytes = thumbnail
                    ratio_width, ratio_height = thumbnail_frame.width, thumbnail_frame.height
                    if swap:
                        ratio_width, ratio_height = ratio_height, ratio_width
                    divisor = gcd(ratio_width, ratio_height)
                    thumbnail_ratio = (ratio_width // divisor, ratio_height // divisor)
    return _App1Metadata(tuple(exact_pairs), thumbnail_ratio, thumbnail_bytes)


@dataclass(slots=True)
class _DiscoveryBudget:
    suspect_segments: int = 0
    search_bytes: int = 0
    marker_hits: int = 0

    def claim_suspect(self) -> bool:
        if self.suspect_segments >= _MAX_SUSPECT_SEGMENTS:
            return False
        self.suspect_segments += 1
        return True

    def bounded_search_end(self, start: int, end: int) -> int:
        remaining = _MAX_SEARCH_BYTES - self.search_bytes
        if remaining <= 0 or end <= start:
            return start
        bounded_end = min(end, start + remaining)
        self.search_bytes += bounded_end - start
        return bounded_end

    def consume_span(self, length: int) -> bool:
        if length < 0 or self.search_bytes + length > _MAX_SEARCH_BYTES:
            return False
        self.search_bytes += length
        return True

    def remaining_search_bytes(self) -> int:
        return max(0, _MAX_SEARCH_BYTES - self.search_bytes)

    def claim_marker_hit(self) -> bool:
        if self.marker_hits >= _MAX_MARKER_HITS:
            return False
        self.marker_hits += 1
        return True


def _issue(
    offset: int,
    end_offset: int,
    precision: DamagePrecision,
    category: str,
    detail: str,
    strategies: tuple[str, ...],
) -> DamageIssue:
    return DamageIssue(
        file_type=FileType.JPEG,
        offset=offset,
        end_offset=end_offset,
        precision=precision,
        category=category,
        severity=2,
        evidence=(Evidence(category, -0.15, offset, detail),),
        strategies=strategies,
    )


def _valid_dqt(payload: bytes) -> bool:
    offset = 0
    tables = 0
    while offset < len(payload):
        selector = payload[offset]
        precision = selector >> 4
        table_id = selector & 0x0F
        if precision not in (0, 1) or table_id > 3:
            return False
        table_end = offset + 1 + 64 * (precision + 1)
        if table_end > len(payload):
            return False
        value_width = 2 if precision else 1
        for value_offset in range(offset + 1, table_end, value_width):
            if int.from_bytes(payload[value_offset : value_offset + value_width], "big") == 0:
                return False
        offset = table_end
        tables += 1
    return tables > 0 and offset == len(payload)


def _dqt_table_ids(payload: bytes) -> tuple[int, ...]:
    if not _valid_dqt(payload):
        return ()
    table_ids: list[int] = []
    offset = 0
    while offset < len(payload):
        selector = payload[offset]
        table_ids.append(selector & 0x0F)
        offset += 1 + 64 * ((selector >> 4) + 1)
    return tuple(table_ids)


def _valid_dht(payload: bytes) -> bool:
    offset = 0
    tables = 0
    while offset < len(payload):
        if offset + 17 > len(payload):
            return False
        selector = payload[offset]
        if selector >> 4 > 1 or selector & 0x0F > 3:
            return False
        table_class = selector >> 4
        counts = payload[offset + 1 : offset + 17]
        symbol_count = sum(counts)
        table_end = offset + 17 + symbol_count
        if symbol_count == 0 or table_end > len(payload):
            return False
        slots = 1
        for count in counts:
            slots = (slots << 1) - count
            if slots <= 0:
                return False
        symbols = payload[offset + 17 : table_end]
        if len(set(symbols)) != len(symbols):
            return False
        for symbol in symbols:
            if table_class == 0 and symbol > 15:
                return False
        offset = table_end
        tables += 1
    return tables > 0 and offset == len(payload)


def _dht_table_ids(payload: bytes) -> tuple[tuple[int, int], ...]:
    if not _valid_dht(payload):
        return ()
    table_ids: list[tuple[int, int]] = []
    offset = 0
    while offset < len(payload):
        selector = payload[offset]
        table_ids.append((selector >> 4, selector & 0x0F))
        offset += 17 + sum(payload[offset + 1 : offset + 17])
    return tuple(table_ids)


def _valid_sof(marker: int, payload: bytes) -> bool:
    if len(payload) < 6:
        return False
    precision = payload[0]
    height = int.from_bytes(payload[1:3], "big")
    width = int.from_bytes(payload[3:5], "big")
    count = payload[5]
    if len(payload) != 6 + 3 * count or not (1 <= count <= 4) or not width or not height:
        return False
    if marker == 0xC0 and precision != 8:
        return False
    if marker in {0xC1, 0xC2} and precision not in (8, 12):
        return False
    if marker not in {0xC0, 0xC1, 0xC2} and not (2 <= precision <= 16):
        return False
    components = payload[6:]
    component_ids = components[::3]
    return len(set(component_ids)) == count and all(
        1 <= components[index + 1] >> 4 <= 4
        and 1 <= (components[index + 1] & 0x0F) <= 4
        and components[index + 2] <= 3
        for index in range(0, len(components), 3)
    )


def _valid_sos(payload: bytes) -> bool:
    if not payload:
        return False
    count = payload[0]
    if not (1 <= count <= 4) or len(payload) != 1 + 2 * count + 3:
        return False
    components = payload[1 : 1 + 2 * count]
    component_ids = components[::2]
    if len(set(component_ids)) != count or any(selector >> 4 > 3 or selector & 0x0F > 3 for selector in components[1::2]):
        return False
    spectral_start, spectral_end, approximation = payload[-3:]
    successive_high = approximation >> 4
    successive_low = approximation & 0x0F
    if successive_high > 13 or successive_low > 13:
        return False
    sequential = spectral_start == 0 and spectral_end == 63 and approximation == 0
    progressive = (
        (spectral_start == 0 and spectral_end == 0)
        or (1 <= spectral_start <= spectral_end <= 63 and count == 1)
    ) and (successive_high == 0 or successive_high == successive_low + 1)
    return sequential or progressive


def _valid_payload(marker: int, payload: bytes) -> bool:
    if marker == 0xDB:
        return _valid_dqt(payload)
    if marker == 0xC4:
        return _valid_dht(payload)
    if marker in _SOF_MARKERS:
        return _valid_sof(marker, payload)
    if marker == 0xDA:
        return _valid_sos(payload)
    if marker == 0xDD:
        return len(payload) == 2
    return False


def _marker_layout(source: bytes, marker_offset: int) -> tuple[int, int] | None:
    if marker_offset < 0 or marker_offset >= len(source) or source[marker_offset] != 0xFF:
        return None
    code_offset = marker_offset
    while code_offset < len(source) and source[code_offset] == 0xFF:
        code_offset += 1
    if code_offset >= len(source) or source[code_offset] not in _LEGAL_MARKERS:
        return None
    return code_offset, source[code_offset]


def _segment_fields(source: bytes, marker_offset: int) -> tuple[int, int, int] | None:
    layout = _marker_layout(source, marker_offset)
    if layout is None:
        return None
    code_offset, marker = layout
    length_offset = code_offset + 1
    payload_start = length_offset + 2
    return marker, length_offset, payload_start


def _future_marker_is_plausible(
    source: bytes,
    marker_offset: int,
    code_offset: int | None = None,
) -> bool:
    if code_offset is None:
        fields = _segment_fields(source, marker_offset)
        if fields is None:
            return False
        marker, length_offset, payload_start = fields
    else:
        if (
            marker_offset < 0
            or marker_offset >= len(source)
            or source[marker_offset] != 0xFF
            or code_offset <= marker_offset
            or code_offset >= len(source)
            or source[code_offset] not in _LEGAL_MARKERS
        ):
            return False
        marker = source[code_offset]
        length_offset = code_offset + 1
        payload_start = length_offset + 2
    if marker in _STANDALONE_MARKERS:
        return True
    if payload_start > len(source):
        return False
    length = int.from_bytes(source[length_offset:payload_start], "big")
    end_offset = length_offset + length
    if length < 2 or end_offset > len(source):
        return False
    payload = source[payload_start:end_offset]
    return _valid_payload(marker, payload) or marker in _PASSTHROUGH_LENGTH_MARKERS


def _candidate_marker_offsets(
    source: bytes,
    start: int,
    end: int,
    budget: _DiscoveryBudget,
) -> Iterator[int]:
    bounded_end = budget.bounded_search_end(start, end)
    offset = source.find(b"\xff", start, bounded_end)
    while offset >= 0:
        code_offset = offset
        # The first fill byte identifies the marker boundary even when the
        # declared segment end falls within the FF fill run.
        extension_limit = min(
            len(source),
            bounded_end + budget.remaining_search_bytes(),
        )
        while code_offset < extension_limit and source[code_offset] == 0xFF:
            code_offset += 1
        if code_offset >= extension_limit:
            budget.consume_span(max(0, extension_limit - bounded_end))
            return
        if not budget.consume_span(max(0, code_offset + 1 - bounded_end)):
            return
        if not budget.claim_marker_hit():
            return
        if _future_marker_is_plausible(source, offset, code_offset):
            yield offset
        offset = source.find(b"\xff", code_offset + 1, bounded_end)


def _declared_length(source: bytes, marker_offset: int) -> tuple[int, int] | None:
    fields = _segment_fields(source, marker_offset)
    if fields is None:
        return None
    _, length_offset, payload_start = fields
    if payload_start > len(source):
        return None
    return length_offset, int.from_bytes(source[length_offset:payload_start], "big")


def _length_mismatch_candidates(
    source: bytes,
    structure: JpegStructure,
    limit: int | None = None,
) -> tuple[tuple[int, int], ...]:
    if limit is not None and limit <= 0:
        return ()
    candidate_limit = _MAX_SUSPECT_SEGMENTS if limit is None else min(limit, _MAX_SUSPECT_SEGMENTS)
    candidates: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    budget = _DiscoveryBudget()

    for segment in structure.segments:
        if len(candidates) >= candidate_limit:
            break
        if segment.length is None or segment.marker not in _GRAMMAR_MARKERS:
            continue
        if _valid_payload(segment.marker, segment.payload):
            continue
        if not budget.claim_suspect():
            break
        fields = _segment_fields(source, segment.offset)
        if fields is None:
            continue
        marker, _, payload_start = fields
        # A corrupt declared length can end before the actual next header.
        # Search a bounded forward window, while retaining grammar validation
        # for every marker candidate and the global discovery budget.
        search_end = min(len(source), segment.end_offset + _MAX_RESYNC_FORWARD_BYTES)
        for next_offset in _candidate_marker_offsets(source, payload_start, search_end, budget):
            candidate = (segment.offset, next_offset)
            if candidate in seen or not _valid_payload(marker, source[payload_start:next_offset]):
                continue
            seen.add(candidate)
            candidates.append(candidate)
            break

    # A deleted marker and length can leave a complete table payload directly
    # after an otherwise valid segment.  The parser skips that raw interval to
    # the next marker, so consider it only when extending the original payload
    # through the interval remains valid for the same marker grammar.
    ordered_segments = tuple(sorted(structure.segments, key=lambda item: item.offset))
    for segment, following in zip(ordered_segments, ordered_segments[1:]):
        if len(candidates) >= candidate_limit:
            break
        if (
            segment.length is None
            or segment.marker not in _GRAMMAR_MARKERS
            or following.offset <= segment.end_offset
            or following.offset - segment.end_offset > _MAX_RESYNC_FORWARD_BYTES
            or not _valid_payload(segment.marker, segment.payload)
            or not budget.claim_suspect()
        ):
            continue
        fields = _segment_fields(source, segment.offset)
        if fields is None:
            continue
        marker, _, payload_start = fields
        if not budget.consume_span(following.offset - payload_start):
            break
        candidate = (segment.offset, following.offset)
        if candidate in seen or not _valid_payload(marker, source[payload_start:following.offset]):
            continue
        seen.add(candidate)
        candidates.append(candidate)

    for parser_issue in structure.issues:
        if len(candidates) >= candidate_limit:
            break
        if parser_issue.category != "invalid_segment_length" or not budget.claim_suspect():
            continue
        fields = _segment_fields(source, parser_issue.offset)
        if fields is None:
            continue
        marker, _, payload_start = fields
        next_offset = parser_issue.end_offset
        candidate = (parser_issue.offset, next_offset)
        span_length = next_offset - payload_start
        if marker not in _GRAMMAR_MARKERS or candidate in seen:
            continue
        if not budget.consume_span(span_length):
            continue
        resolved_offset = next(
            _candidate_marker_offsets(
                source,
                next_offset,
                min(len(source), next_offset + 1),
                budget,
            ),
            None,
        )
        if (
            resolved_offset == next_offset
            and _valid_payload(marker, source[payload_start:next_offset])
        ):
            seen.add(candidate)
            candidates.append(candidate)
    return tuple(candidates)


def _raw_legal_marker_offsets(
    source: bytes,
    start: int,
    end: int,
    budget: _DiscoveryBudget,
) -> Iterator[int]:
    bounded_end = budget.bounded_search_end(start, end)
    offset = source.find(b"\xff", start, bounded_end)
    while offset >= 0:
        code_offset = offset
        while code_offset < len(source) and source[code_offset] == 0xFF:
            code_offset += 1
        if code_offset >= len(source):
            return
        if not budget.claim_marker_hit():
            return
        if source[code_offset] in _LEGAL_MARKERS:
            yield offset
        offset = source.find(b"\xff", code_offset + 1, bounded_end)


def _payload_prefix_candidates(marker: int) -> tuple[int, ...]:
    if marker == 0xDB:
        return (0, 1, 2, 3, 0x10, 0x11, 0x12, 0x13)
    if marker == 0xC4:
        return (0, 1, 2, 3, 0x10, 0x11, 0x12, 0x13)
    if marker in _SOF_MARKERS:
        return tuple(range(2, 17))
    if marker == 0xDA:
        return (1, 2, 3, 4)
    return ()


def _segment_payload_end_candidates(
    source: bytes,
    marker: int,
    length_offset: int,
    budget: _DiscoveryBudget,
) -> tuple[int, ...]:
    if marker == 0xDA:
        return tuple(
            length_offset + payload_length
            for payload_length in (6, 8, 10, 12)
            if length_offset + payload_length <= len(source)
        )
    if marker == 0xDD:
        end_offset = length_offset + 2
        return (end_offset,) if end_offset <= len(source) else ()
    if marker in _SOF_MARKERS:
        return tuple(
            length_offset + payload_length
            for payload_length in (9, 12, 15, 18)
            if length_offset + payload_length <= len(source)
        )
    search_end = min(len(source), length_offset + 0xFFFF)
    return tuple(_raw_legal_marker_offsets(source, length_offset + 1, search_end, budget))


def _valid_inserted_segment_payload(
    source: bytes,
    marker: int,
    length_offset: int,
    payload_end: int,
    insert_offset: int,
    inserted: bytes,
) -> bool:
    if not inserted or insert_offset < length_offset or payload_end < insert_offset:
        return False
    prefix = source[length_offset:insert_offset] + inserted + source[insert_offset:payload_end]
    if len(prefix) < 2:
        return False
    declared_length = int.from_bytes(prefix[:2], "big")
    if declared_length != len(prefix) or not (2 <= declared_length <= 0xFFFF):
        return False
    return _valid_payload(marker, prefix[2:])


def _missing_segment_insertion_candidates(
    source: bytes,
    marker_offset: int,
    budget: _DiscoveryBudget,
) -> tuple[PatchOp, ...]:
    fields = _segment_fields(source, marker_offset)
    if fields is None:
        return ()
    marker, length_offset, payload_start = fields
    if marker not in _GRAMMAR_MARKERS or payload_start > len(source):
        return ()

    candidates: list[PatchOp] = []
    seen: set[tuple[int, bytes]] = set()

    def add(insert_offset: int, inserted: bytes, payload_end: int, reason: str) -> None:
        key = (insert_offset, inserted)
        if key in seen:
            return
        if _valid_inserted_segment_payload(
            source,
            marker,
            length_offset,
            payload_end,
            insert_offset,
            inserted,
        ):
            seen.add(key)
            candidates.append(PatchOp(PatchOpKind.INSERT, insert_offset, 0, inserted, reason))

    for payload_end in _segment_payload_end_candidates(source, marker, length_offset, budget):
        if payload_end <= length_offset or payload_end > len(source):
            continue

        length_with_two_inserted = payload_end - length_offset + 2
        if 2 <= length_with_two_inserted <= 0xFFFF:
            add(
                length_offset,
                length_with_two_inserted.to_bytes(2, "big"),
                payload_end,
                "insert missing segment length bytes inferred from marker payload grammar",
            )
            if length_offset < len(source) and source[length_offset] == (length_with_two_inserted >> 8):
                low_byte = length_with_two_inserted & 0xFF
                for prefix in _payload_prefix_candidates(marker):
                    add(
                        length_offset + 1,
                        bytes([low_byte, prefix]),
                        payload_end,
                        "insert missing segment length low byte and payload prefix inferred from marker grammar",
                    )
            if length_offset < len(source) and source[length_offset] == (length_with_two_inserted & 0xFF):
                high_byte = length_with_two_inserted >> 8
                for prefix in _payload_prefix_candidates(marker):
                    add(
                        length_offset,
                        bytes([high_byte, prefix]),
                        payload_end,
                        "insert missing segment length high byte and payload prefix inferred from marker grammar",
                    )

        length_with_one_inserted = payload_end - length_offset + 1
        if 2 <= length_with_one_inserted <= 0xFFFF and length_offset < len(source):
            high_byte = length_with_one_inserted >> 8
            low_byte = length_with_one_inserted & 0xFF
            if source[length_offset] == low_byte:
                add(
                    length_offset,
                    bytes([high_byte]),
                    payload_end,
                    "insert missing segment length high byte inferred from marker payload grammar",
                )
            if source[length_offset] == high_byte:
                add(
                    length_offset + 1,
                    bytes([low_byte]),
                    payload_end,
                    "insert missing segment length low byte inferred from marker payload grammar",
                )

    return tuple(candidates[:8])


def _missing_segment_insertion_groups(
    source: bytes,
    structure: JpegStructure,
    limit: int,
) -> tuple[tuple[PatchOp, ...], ...]:
    if limit <= 0:
        return ()
    marker_offsets: list[int] = []
    seen_offsets: set[int] = set()

    def add_offset(offset: int) -> None:
        if offset not in seen_offsets:
            seen_offsets.add(offset)
            marker_offsets.append(offset)

    for parser_issue in structure.issues:
        if parser_issue.category == "invalid_segment_length":
            add_offset(parser_issue.offset)
    for segment in structure.segments:
        if segment.marker not in _GRAMMAR_MARKERS or segment.length is None:
            continue
        if not _valid_payload(segment.marker, segment.payload):
            add_offset(segment.offset)

    budget = _DiscoveryBudget()
    groups: list[tuple[PatchOp, ...]] = []
    for marker_offset in sorted(marker_offsets):
        if len(groups) >= _MAX_SUSPECT_SEGMENTS or not budget.claim_suspect():
            break
        candidates = _missing_segment_insertion_candidates(source, marker_offset, budget)
        if candidates:
            groups.append(candidates)
    return tuple(groups[:limit])


def _missing_segment_insertion_plans(
    source: bytes,
    exact: tuple[PatchOp, ...],
    structure: JpegStructure,
    max_candidates: int,
) -> tuple[PatchPlan, ...]:
    if max_candidates <= 0:
        return ()

    from recover_tool.core.patches import apply_patch_plan
    from recover_tool.formats.jpeg.validate import validate_jpeg_bytes

    def translate_insert_offset(patched_offset: int, operations: tuple[PatchOp, ...]) -> int:
        inserted_before = 0
        for operation in sorted(operations, key=lambda item: item.offset):
            if operation.kind is not PatchOpKind.INSERT:
                continue
            operation_patched_offset = operation.offset + inserted_before
            if operation_patched_offset <= patched_offset:
                inserted_before += len(operation.data)
        return patched_offset - inserted_before

    try:
        base_source = apply_patch_plan(
            source,
            _plan(exact, (), "jpeg.exact_marker_repair", len(source)),
        )
    except ValueError:
        return ()

    plans: list[PatchPlan] = []
    states: list[tuple[bytes, tuple[PatchOp, ...], int]] = [(base_source, exact, 0)]
    seen_states: set[bytes] = {base_source}
    seen_outputs: set[bytes] = set()
    for _ in range(_MAX_SUSPECT_SEGMENTS):
        next_states: list[tuple[bytes, tuple[PatchOp, ...], int]] = []
        for current, operations, missing_count in states:
            if missing_count and current not in seen_outputs and validate_jpeg_bytes(current).loadable:
                seen_outputs.add(current)
                plans.append(
                    _plan(
                        operations,
                        ("missing segment bytes inferred from JPEG marker payload grammar and strict validation",),
                        "jpeg.inferred_missing_segment_bytes_repair",
                        len(source),
                    )
                )
                if len(plans) >= max_candidates:
                    return tuple(plans)
                continue

            current_structure = structure if not exact and current == source else parse_jpeg(current)
            groups = _missing_segment_insertion_groups(current, current_structure, 1)
            if not groups:
                continue
            for candidate in groups[0]:
                translated = PatchOp(
                    candidate.kind,
                    translate_insert_offset(candidate.offset, operations),
                    candidate.delete_length,
                    candidate.data,
                    candidate.reason,
                )
                next_operations = operations + (translated,)
                try:
                    repaired = apply_patch_plan(
                        source,
                        _plan(next_operations, (), "jpeg.inferred_missing_segment_bytes_repair", len(source)),
                    )
                except ValueError:
                    continue
                if repaired in seen_states:
                    continue
                seen_states.add(repaired)
                next_states.append((repaired, next_operations, missing_count + 1))
                if len(next_states) >= 64:
                    break
            if len(next_states) >= 64:
                break
        if not next_states:
            break
        states = next_states[:64]
    for current, operations, missing_count in states:
        if not missing_count or current in seen_outputs or not validate_jpeg_bytes(current).loadable:
            continue
        seen_outputs.add(current)
        plans.append(
            _plan(
                operations,
                ("missing segment bytes inferred from JPEG marker payload grammar and strict validation",),
                "jpeg.inferred_missing_segment_bytes_repair",
                len(source),
            )
        )
        if len(plans) >= max_candidates:
            break
    return tuple(plans)


def _bounded_length_issues(
    source: bytes,
    structure: JpegStructure,
    limit: int,
) -> list[DamageIssue]:
    if limit <= 0:
        return []
    issues: list[DamageIssue] = []
    candidate_ends = dict(
        _length_mismatch_candidates(
            source,
            structure,
            limit=min(limit, _MAX_SUSPECT_SEGMENTS),
        )
    )
    ordered_segments = sorted(structure.segments, key=lambda segment: segment.offset)
    unparsed_header_ends = {
        segment.offset: following.offset
        for segment, following in zip(ordered_segments, ordered_segments[1:])
        if segment.marker in _GRAMMAR_MARKERS - {0xDA}
        and segment.length is not None
        and _valid_payload(segment.marker, segment.payload)
        and segment.end_offset < following.offset
    }
    suspect_count = 0
    for parser_issue in structure.issues:
        if len(issues) >= limit or suspect_count >= _MAX_SUSPECT_SEGMENTS:
            break
        if parser_issue.category != "invalid_segment_length":
            continue
        suspect_count += 1
        declared = _declared_length(source, parser_issue.offset)
        if declared is not None and declared[1] < 2:
            length_offset = declared[0]
            issues.append(
                _issue(
                    length_offset,
                    length_offset + 2,
                    DamagePrecision.EXACT,
                    "jpeg.invalid_marker_length",
                    "declared marker length is smaller than its mandatory length field",
                    ("replace_determined_length",),
                )
            )
        else:
            issues.append(
                _issue(
                    parser_issue.offset,
                    parser_issue.end_offset,
                    DamagePrecision.BOUNDED,
                    "jpeg.segment_length_mismatch",
                    "declared marker length cannot be reconciled with the resynchronized marker stream",
                    ("resynchronize_at_next_marker",),
                )
            )

    for segment in structure.segments:
        if len(issues) >= limit or suspect_count >= _MAX_SUSPECT_SEGMENTS:
            break
        if segment.length is None or segment.marker not in _GRAMMAR_MARKERS:
            continue
        payload_valid = _valid_payload(segment.marker, segment.payload)
        unparsed_end = unparsed_header_ends.get(segment.offset)
        if payload_valid and unparsed_end is None:
            continue
        suspect_count += 1
        next_offset = candidate_ends.get(segment.offset)
        issues.append(
            _issue(
                segment.offset,
                next_offset if next_offset is not None else unparsed_end or segment.end_offset,
                DamagePrecision.BOUNDED,
                "jpeg.segment_length_mismatch",
                (
                    "declared marker length overlaps the next grammar-valid marker"
                    if next_offset is not None
                    else "locally valid payload is followed by unparsed header bytes"
                    if unparsed_end is not None
                    else "parsed segment payload does not satisfy the marker's internal grammar"
                ),
                (("replace_inferred_length",) if next_offset is not None else ("inspect_segment_payload",)),
            )
        )
    return issues


def _scans_with_latest_frame(structure: JpegStructure) -> Iterator[tuple[JpegScan, JpegFrame | None]]:
    frames = sorted(structure.frames, key=lambda frame: frame.offset)
    frame_index = 0
    latest_frame: JpegFrame | None = None
    for scan in sorted(structure.scans, key=lambda item: item.offset):
        while frame_index < len(frames) and frames[frame_index].offset < scan.offset:
            frame = frames[frame_index]
            latest_frame = frame if frame.valid else None
            frame_index += 1
        yield scan, latest_frame


def _required_huffman_classes(scan: JpegScan, frame: JpegFrame | None) -> tuple[int, ...] | None:
    if not (1 <= len(scan.components) <= 4) or len(set(scan.component_ids)) != len(scan.components):
        return None
    if any(component.dc_table_id > 3 or component.ac_table_id > 3 for component in scan.components):
        return None
    approximation_valid = (
        scan.successive_high <= 13
        and scan.successive_low <= 13
        and (scan.successive_high == 0 or scan.successive_high == scan.successive_low + 1)
    )
    sequential = (
        scan.spectral_start == 0
        and scan.spectral_end == 63
        and scan.successive_high == scan.successive_low == 0
    )
    progressive_dc = scan.spectral_start == scan.spectral_end == 0 and approximation_valid
    progressive_ac = (
        1 <= scan.spectral_start <= scan.spectral_end <= 63
        and len(scan.components) == 1
        and approximation_valid
    )
    if frame is None:
        if sequential:
            return (0, 1)
        if progressive_dc:
            return () if scan.successive_high else (0,)
        if progressive_ac:
            return (1,)
        return None
    if frame.marker in {0xC0, 0xC1}:
        return (0, 1) if sequential else None
    if frame.marker == 0xC2:
        if progressive_dc:
            return () if scan.successive_high else (0,)
        if progressive_ac:
            return (1,)
    return None


def _payload_start(source: bytes, marker_offset: int) -> int | None:
    fields = _segment_fields(source, marker_offset)
    return fields[2] if fields is not None else None


def _table_reference_issues(
    source: bytes,
    structure: JpegStructure,
    limit: int,
) -> list[DamageIssue]:
    if limit <= 0:
        return []
    issues: list[DamageIssue] = []
    quantization_segments = sorted(structure.quantization_segments, key=lambda segment: segment.offset)
    huffman_segments = sorted(structure.huffman_segments, key=lambda segment: segment.offset)
    quantization_ids: set[int] = set()
    huffman_ids: set[tuple[int, int]] = set()
    quantization_index = 0
    huffman_index = 0

    for scan, frame in _scans_with_latest_frame(structure):
        if len(issues) >= limit:
            break
        while (
            quantization_index < len(quantization_segments)
            and quantization_segments[quantization_index].offset < scan.offset
        ):
            quantization_ids.update(_dqt_table_ids(quantization_segments[quantization_index].payload))
            quantization_index += 1
        while (
            huffman_index < len(huffman_segments)
            and huffman_segments[huffman_index].offset < scan.offset
        ):
            huffman_ids.update(_dht_table_ids(huffman_segments[huffman_index].payload))
            huffman_index += 1

        required_classes = _required_huffman_classes(scan, frame)
        if required_classes is None:
            continue
        if frame is not None:
            frame_payload_start = _payload_start(source, frame.offset)
            frame_components = {
                component.component_id: (index, component)
                for index, component in enumerate(frame.components)
            }
            for scan_component in scan.components:
                frame_entry = frame_components.get(scan_component.component_id)
                if frame_entry is None:
                    continue
                index, frame_component = frame_entry
                if frame_component.quantization_table_id in quantization_ids:
                    continue
                offset = (
                    frame.offset
                    if frame_payload_start is None
                    else frame_payload_start + 8 + index * 3
                )
                issues.append(
                    _issue(
                        offset,
                        offset + 1,
                        DamagePrecision.EXACT,
                        "jpeg.missing_quantization_table_reference",
                        "frame component references a quantization table not defined before this scan",
                        ("supply_existing_table_only",),
                    )
                )
                if len(issues) >= limit:
                    return issues

        scan_payload_start = _payload_start(source, scan.offset)
        for index, component in enumerate(scan.components):
            selector_offset = scan.offset if scan_payload_start is None else scan_payload_start + 2 + index * 2
            references = {
                0: (component.dc_table_id, "dc"),
                1: (component.ac_table_id, "ac"),
            }
            for table_class in required_classes:
                table_id, label = references[table_class]
                if (table_class, table_id) in huffman_ids:
                    continue
                issues.append(
                    _issue(
                        selector_offset,
                        selector_offset + 1,
                        DamagePrecision.EXACT,
                        "jpeg.missing_huffman_table_reference",
                        f"scan component references a missing preceding {label} Huffman table",
                        ("supply_existing_table_only",),
                    )
                )
                if len(issues) >= limit:
                    return issues
    return issues


def _scan_selector_issues(
    source: bytes,
    structure: JpegStructure,
    limit: int,
) -> list[DamageIssue]:
    if limit <= 0:
        return []
    issues: list[DamageIssue] = []
    for scan, frame in _scans_with_latest_frame(structure):
        if frame is None:
            continue
        scan_payload_start = _payload_start(source, scan.offset)
        for index, component in enumerate(scan.components):
            if component.component_id in frame.component_ids:
                continue
            offset = scan.offset if scan_payload_start is None else scan_payload_start + 1 + index * 2
            issues.append(
                _issue(
                    offset,
                    offset + 1,
                    DamagePrecision.EXACT,
                    "jpeg.invalid_sos_component_selector",
                    "scan references a component absent from the latest preceding valid frame",
                    ("retain_original_component_selectors",),
                )
            )
            if len(issues) >= limit:
                return issues
    return issues


def _estimated_scan_mcus(frame: JpegFrame, scan: JpegScan) -> int | None:
    hmax = max((component.horizontal_sampling for component in frame.components), default=0)
    vmax = max((component.vertical_sampling for component in frame.components), default=0)
    if hmax <= 0 or vmax <= 0:
        return None
    mcu_columns = (frame.width + 8 * hmax - 1) // (8 * hmax)
    mcu_rows = (frame.height + 8 * vmax - 1) // (8 * vmax)
    if len(scan.components) > 1:
        return mcu_columns * mcu_rows
    selected = next(
        (component for component in frame.components if component.component_id == scan.components[0].component_id),
        None,
    )
    if selected is None:
        return None
    actual_columns = (frame.width * selected.horizontal_sampling + 8 * hmax - 1) // (8 * hmax)
    actual_rows = (frame.height * selected.vertical_sampling + 8 * vmax - 1) // (8 * vmax)
    return actual_columns * actual_rows


def _entropy_decode_issues(
    source: bytes,
    structure: JpegStructure,
    limit: int,
) -> list[DamageIssue]:
    if limit <= 0:
        return []
    from recover_tool.formats.jpeg.coefficients import decode_scan_coefficients, parse_huffman_tables

    issues: list[DamageIssue] = []
    frames = sorted((frame for frame in structure.frames if frame.valid), key=lambda frame: frame.offset)
    scans = sorted((scan for scan in structure.scans if scan.valid), key=lambda scan: scan.offset)
    if not frames or not scans:
        return issues

    frame_index = 0
    active_frame: JpegFrame | None = None
    coefficient_grid = None
    for scan in scans:
        while frame_index < len(frames) and frames[frame_index].offset < scan.offset:
            active_frame = frames[frame_index]
            frame_index += 1
        if active_frame is None or active_frame.marker not in {0xC0, 0xC1, 0xC2}:
            continue
        if scan.entropy_end - scan.entropy_start > _MAX_ENTROPY_DIAGNOSTIC_SCAN_BYTES:
            continue
        estimated_mcus = _estimated_scan_mcus(active_frame, scan)
        if estimated_mcus is None or estimated_mcus > _MAX_ENTROPY_DIAGNOSTIC_MCUS:
            continue
        required_classes = _required_huffman_classes(scan, active_frame)
        if required_classes is None:
            continue

        tables: dict[tuple[int, int], object] = {}
        valid_tables = True
        for segment in structure.huffman_segments:
            if segment.offset >= scan.offset:
                break
            try:
                parsed_tables = parse_huffman_tables(segment.payload)
            except ValueError:
                valid_tables = False
                break
            for table in parsed_tables:
                tables[(table.table_class, table.table_id)] = table
        if not valid_tables:
            continue

        missing_required = False
        for component in scan.components:
            if 0 in required_classes and (0, component.dc_table_id) not in tables:
                missing_required = True
                break
            if 1 in required_classes and (1, component.ac_table_id) not in tables:
                missing_required = True
                break
        if missing_required:
            continue

        try:
            trial_grid = decode_scan_coefficients(
                source[scan.entropy_start : scan.entropy_end],
                active_frame,
                scan,
                tables,
                structure.restart_interval,
                prior_grid=coefficient_grid,
            )
        except ValueError as error:
            # Work-budget exhaustion means coefficient evidence is unavailable;
            # retain structural diagnostics and let independent marker repairs proceed.
            if str(error) != "coefficient decode work budget exceeded":
                raise
            issues.append(
                _issue(
                    scan.entropy_start,
                    scan.entropy_end,
                    DamagePrecision.BOUNDED,
                    "jpeg.coefficient_decode_budget_exceeded",
                    "coefficient evidence unavailable: coefficient decode work budget exceeded",
                    ("retain_source_entropy",),
                )
            )
            if len(issues) >= limit:
                break
            continue
        outcome = trial_grid.scan_outcomes[-1]
        if outcome.failure is not None or not outcome.clean_end or not outcome.complete:
            failure = outcome.failure
            issue_end = scan.entropy_end if failure is None else min(
                scan.entropy_end,
                scan.entropy_start + max(8, failure.raw_byte_offset),
            )
            issues.append(
                _issue(
                    scan.entropy_start,
                    issue_end,
                    DamagePrecision.BOUNDED,
                    "jpeg.entropy_decode_failure",
                    failure.detail if failure is not None else "decoded entropy payload is incomplete",
                    ("preserve_decodable_prefix", "synthesize_missing_mcus"),
                )
            )
            if len(issues) >= limit:
                break
        coefficient_grid = trial_grid
    return issues


def _headerless_topology_issue(data: bytes, structure: JpegStructure) -> DamageIssue | None:
    """Describe a headerless entropy stream instead of hiding it as a length error."""
    if (
        structure.frames
        or structure.scans
        or not structure.quantization_segments
        or not structure.huffman_segments
        or not data.startswith(b"\xff\xd8")
        or not data.endswith(b"\xff\xd9")
    ):
        return None
    entropy_start = max(segment.end_offset for segment in structure.huffman_segments)
    if entropy_start >= len(data) - 2:
        return None
    return _issue(
        entropy_start,
        entropy_start,
        DamagePrecision.BOUNDED,
        "jpeg.headerless_missing_topology",
        "entropy bytes remain after DQT/DHT, but SOF0, SOS, DC tables, and chroma tables are absent",
        ("infer_baseline_header", "publish_partial_grayscale", "preserve_source_entropy"),
    )


def diagnose_jpeg(data: bytes, structure: JpegStructure) -> tuple[DamageIssue, ...]:
    """Diagnose JPEG damage from immutable parser records without mutating source bytes."""
    source = data
    issues: list[DamageIssue] = list(structure.issues[:_MAX_DIAGNOSTIC_ISSUES])

    def remaining() -> int:
        return _MAX_DIAGNOSTIC_ISSUES - len(issues)

    if remaining() and not source.startswith(b"\xff\xd8"):
        issues.append(
            _issue(0, 0, DamagePrecision.EXACT, "jpeg.missing_soi", "SOI marker is absent at the source start", ("insert_soi",))
        )
    if remaining() and not source.endswith(b"\xff\xd9"):
        issues.append(
            _issue(len(source), len(source), DamagePrecision.EXACT, "jpeg.missing_eoi", "EOI marker is absent", ("append_eoi",))
        )
    issues.extend(_bounded_length_issues(source, structure, remaining()))
    topology_issue = _headerless_topology_issue(source, structure)
    if topology_issue is not None and remaining():
        issues.append(topology_issue)
    issues.extend(_table_reference_issues(source, structure, remaining()))
    issues.extend(_scan_selector_issues(source, structure, remaining()))
    issues.extend(_entropy_decode_issues(source, structure, remaining()))
    unique = {
        (
            issue.offset,
            issue.end_offset,
            issue.precision,
            issue.category,
            tuple(evidence.detail for evidence in issue.evidence),
        ): issue
        for issue in issues[:_MAX_DIAGNOSTIC_ISSUES]
    }
    ordered = sorted(
        unique.values(),
        key=lambda issue: (
            issue.offset,
            issue.end_offset,
            issue.category,
            issue.precision.value,
            tuple(evidence.detail for evidence in issue.evidence),
        ),
    )
    return tuple(ordered[:_MAX_DIAGNOSTIC_ISSUES])


def _plan(
    operations: tuple[PatchOp, ...],
    assumptions: tuple[str, ...],
    name: str,
    source_length: int,
) -> PatchPlan:
    operations = tuple(sorted(operations, key=lambda operation: (operation.offset, operation.delete_length)))
    changed = sum(operation.delete_length for operation in operations)
    inserted = sum(len(operation.data) for operation in operations)
    return PatchPlan(
        name=name,
        operations=operations,
        assumptions=assumptions,
        estimated_cost=float(changed + inserted),
        source_preservation=max(0.0, 1.0 - changed / max(1, source_length)),
    )


def generate_jpeg_plans(
    data: bytes,
    structure: JpegStructure,
    max_candidates: int = 3,
    *,
    allow_pixel_validation: bool = True,
) -> tuple[PatchPlan, ...]:
    """Return bounded offset patches, ordered with exact marker repairs before inference."""
    if max_candidates <= 0:
        return ()
    source = data
    exact_operations: list[PatchOp] = []
    if not source.startswith(b"\xff\xd8"):
        exact_operations.append(PatchOp(PatchOpKind.INSERT, 0, 0, b"\xff\xd8", "restore missing SOI marker"))
    if not source.endswith(b"\xff\xd9"):
        exact_operations.append(PatchOp(PatchOpKind.INSERT, len(source), 0, b"\xff\xd9", "restore missing EOI marker"))

    plans: list[PatchPlan] = []
    exact = tuple(exact_operations)
    if exact:
        plans.append(_plan(exact, (), "jpeg.exact_marker_repair", len(source)))
    remaining_candidates = max_candidates - len(plans)
    if remaining_candidates <= 0:
        return tuple(plans)
    if allow_pixel_validation:
        plans.extend(
            _missing_segment_insertion_plans(
                source,
                exact,
                structure,
                remaining_candidates,
            )
        )
    remaining_candidates = max_candidates - len(plans)
    if remaining_candidates <= 0:
        return tuple(plans)
    for marker_offset, next_offset in _length_mismatch_candidates(
        source,
        structure,
        limit=remaining_candidates,
    ):
        declared = _declared_length(source, marker_offset)
        if declared is None:
            continue
        length_offset, _ = declared
        corrected_length = next_offset - length_offset
        if not (2 <= corrected_length <= 0xFFFF):
            continue
        operation = PatchOp(
            PatchOpKind.REPLACE,
            length_offset,
            2,
            corrected_length.to_bytes(2, "big"),
            "replace length determined by the next grammar-valid marker",
        )
        plans.append(
            _plan(
                exact + (operation,),
                ("segment length inferred from a subsequent grammar-valid marker",),
                "jpeg.inferred_segment_length_repair",
                len(source),
            )
        )
        if len(plans) >= max_candidates:
            break
    return tuple(plans[:max_candidates])


def _valid_dimension_pair(value: object, *, maximum: int = 65535) -> tuple[int, int] | None:
    if not isinstance(value, tuple) or len(value) != 2:
        return None
    first, second = value
    if (
        isinstance(first, bool)
        or isinstance(second, bool)
        or not isinstance(first, int)
        or not isinstance(second, int)
        or not 1 <= first <= maximum
        or not 1 <= second <= maximum
    ):
        return None
    return first, second


def _dimension_candidate_better(
    left: tuple[int, int, int, int, int, int, int, int, int],
    right: tuple[int, int, int, int, int, int, int, int, int],
) -> bool:
    left_numerator, left_denominator, left_ratio_index = left[6:]
    right_numerator, right_denominator, right_ratio_index = right[6:]
    cross_left = left_numerator * right_denominator
    cross_right = right_numerator * left_denominator
    if cross_left != cross_right:
        return cross_left < cross_right
    if left_ratio_index != right_ratio_index:
        return left_ratio_index < right_ratio_index
    return left[:6] < right[:6]


def recover_dimension_candidates(
    exact_metadata: tuple[int, int] | None,
    thumbnail_ratio: tuple[int, int] | None,
    mcu_count: int,
    sampling: tuple[int, int],
    limit: int = 3,
) -> tuple[tuple[int, int], ...]:
    """Return deterministic dimensions consistent with an exact MCU geometry."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        return ()
    effective_limit = min(limit, 3)
    if isinstance(mcu_count, bool) or not isinstance(mcu_count, int) or mcu_count < 1:
        return ()
    valid_sampling = _valid_dimension_pair(sampling, maximum=4)
    if valid_sampling is None:
        return ()
    hmax, vmax = valid_sampling
    mcu_width = 8 * hmax
    mcu_height = 8 * vmax
    maximum_mcus = ((65535 + mcu_width - 1) // mcu_width) * ((65535 + mcu_height - 1) // mcu_height)
    if mcu_count > maximum_mcus:
        return ()

    exact = _valid_dimension_pair(exact_metadata)
    if exact is not None:
        width, height = exact
        if (
            (width + mcu_width - 1) // mcu_width
            * ((height + mcu_height - 1) // mcu_height)
            == mcu_count
        ):
            return (exact,)

    ratio = _valid_dimension_pair(thumbnail_ratio, maximum=2**31 - 1)
    if ratio is not None:
        divisor = gcd(*ratio)
        ratios = ((ratio[0] // divisor, ratio[1] // divisor),)
    else:
        ratios = ((4, 3), (3, 2), (2, 3), (16, 9), (1, 1))

    best: list[tuple[int, int, int, int, int, int, int, int, int]] = []

    def consider(width: int, height: int, columns: int, rows: int, wx: int, hy: int) -> None:
        ratio_score: tuple[int, int, int] | None = None
        for ratio_index, (ratio_width, ratio_height) in enumerate(ratios):
            numerator = abs(width * ratio_height - height * ratio_width)
            denominator = height * ratio_width
            candidate_score = (numerator, denominator, ratio_index)
            if ratio_score is None:
                ratio_score = candidate_score
                continue
            current = (width, height, columns, rows, wx, hy, *candidate_score)
            selected = (width, height, columns, rows, wx, hy, *ratio_score)
            if _dimension_candidate_better(current, selected):
                ratio_score = candidate_score
        assert ratio_score is not None
        candidate = (width, height, columns, rows, wx, hy, *ratio_score)
        for index, existing in enumerate(best):
            if existing[:2] == candidate[:2]:
                if _dimension_candidate_better(candidate, existing):
                    best[index] = candidate
                break
        else:
            best.append(candidate)
        for index in range(1, len(best)):
            cursor = index
            while cursor > 0 and _dimension_candidate_better(best[cursor], best[cursor - 1]):
                best[cursor - 1], best[cursor] = best[cursor], best[cursor - 1]
                cursor -= 1
        if len(best) > effective_limit:
            best.pop()

    for columns in range(1, isqrt(mcu_count) + 1):
        if mcu_count % columns:
            continue
        rows = mcu_count // columns
        grids = ((columns, rows),) if columns == rows else ((columns, rows), (rows, columns))
        for grid_columns, grid_rows in grids:
            minimum_width = (grid_columns - 1) * mcu_width + 1
            minimum_height = (grid_rows - 1) * mcu_height + 1
            if minimum_width > 65535 or minimum_height > 65535:
                continue
            for wx in range(1, min(mcu_width, 65535 - minimum_width + 1) + 1):
                width = minimum_width + wx - 1
                for hy in range(1, min(mcu_height, 65535 - minimum_height + 1) + 1):
                    height = minimum_height + hy - 1
                    consider(width, height, grid_columns, grid_rows, wx, hy)

    return tuple((candidate[0], candidate[1]) for candidate in best)


def _valid_app1_metadata(
    structure: JpegStructure,
    *,
    before_offset: int | None = None,
) -> tuple[_App1Metadata, ...]:
    metadata: list[_App1Metadata] = []
    for segment in sorted(structure.segments, key=lambda item: item.offset):
        if before_offset is not None and segment.offset >= before_offset:
            break
        if segment.marker != 0xE1:
            continue
        parsed = _parse_exif_app1(segment.payload)
        if parsed is not None:
            metadata.append(parsed)
    return tuple(metadata)


def _surviving_huffman_tables(
    structure: JpegStructure,
    *,
    before_offset: int | None = None,
) -> dict[tuple[int, int], HuffmanTable]:
    from recover_tool.formats.jpeg.coefficients import parse_huffman_tables

    tables: dict[tuple[int, int], HuffmanTable] = {}
    for segment in sorted(structure.huffman_segments, key=lambda item: item.offset):
        if before_offset is not None and segment.offset >= before_offset:
            break
        try:
            parsed = parse_huffman_tables(segment.payload)
        except ValueError:
            return {}
        for table in parsed:
            tables[(table.table_class, table.table_id)] = table
    return tables


def _is_baseline_sequential_scan(scan: JpegScan, frame: JpegFrame) -> bool:
    return (
        scan.valid
        and scan.spectral_start == 0
        and scan.spectral_end == 63
        and scan.successive_high == 0
        and scan.successive_low == 0
        and scan.frame_marker in {None, frame.marker}
        and scan.frame_component_ids in {(), frame.component_ids}
        and scan.component_ids == frame.component_ids
    )


def _has_baseline_frame_layout(frame: JpegFrame) -> bool:
    return (
        frame.marker == 0xC0
        and frame.precision == 8
        and 1 <= len(frame.components) <= 4
        and len({component.component_id for component in frame.components})
        == len(frame.components)
        and all(
            1 <= component.horizontal_sampling <= 4
            and 1 <= component.vertical_sampling <= 4
            and 0 <= component.quantization_table_id <= 3
            for component in frame.components
        )
    )


def _assigned_scan_template(
    frame: JpegFrame,
    tables: Mapping[tuple[int, int], HuffmanTable],
) -> JpegScan | None:
    selector_pairs = tuple(
        table_id
        for table_id in range(4)
        if (0, table_id) in tables and (1, table_id) in tables
    )
    if not selector_pairs:
        return None
    primary = max(
        frame.components,
        key=lambda component: (
            component.horizontal_sampling * component.vertical_sampling,
            -component.component_id,
        ),
    )
    secondary_selector = selector_pairs[1] if len(selector_pairs) > 1 else selector_pairs[0]
    components = tuple(
        JpegScanComponent(
            component.component_id,
            selector_pairs[0]
            if component.component_id == primary.component_id
            else secondary_selector,
            selector_pairs[0]
            if component.component_id == primary.component_id
            else secondary_selector,
        )
        for component in frame.components
    )
    return JpegScan(
        0,
        0,
        0,
        0,
        components,
        0,
        63,
        0,
        0,
        frame.marker,
        frame.component_ids,
        True,
    )


def _is_standard_thumbnail_template(frame: JpegFrame, scan: JpegScan) -> bool:
    if (
        not frame.valid
        or frame.marker != 0xC0
        or frame.precision != 8
        or len(frame.components) != 3
        or not _is_baseline_sequential_scan(scan, frame)
    ):
        return False
    sampling = sorted(
        (component.horizontal_sampling, component.vertical_sampling)
        for component in frame.components
    )
    return sampling == [(1, 1), (1, 1), (2, 2)]


def _thumbnail_templates(
    metadata: tuple[_App1Metadata, ...],
) -> tuple[tuple[JpegFrame, JpegScan], ...]:
    templates: list[tuple[JpegFrame, JpegScan]] = []
    seen: set[tuple[object, ...]] = set()
    for item in metadata:
        if item.thumbnail is None:
            continue
        thumbnail = parse_jpeg(item.thumbnail)
        frame = next(
            (
                candidate
                for candidate in thumbnail.frames
                if candidate.valid and candidate.marker == 0xC0
            ),
            None,
        )
        if frame is None:
            continue
        scan = next(
            (
                candidate
                for candidate in thumbnail.scans
                if _is_baseline_sequential_scan(candidate, frame)
            ),
            None,
        )
        if scan is None or not _is_standard_thumbnail_template(frame, scan):
            continue
        key = (
            frame.precision,
            tuple(
                (
                    component.component_id,
                    component.horizontal_sampling,
                    component.vertical_sampling,
                    component.quantization_table_id,
                )
                for component in frame.components
            ),
            tuple(
                (component.component_id, component.dc_table_id, component.ac_table_id)
                for component in scan.components
            ),
        )
        if key not in seen:
            seen.add(key)
            templates.append((frame, scan))
    return tuple(templates)


def _dimension_hypotheses(
    structure: JpegStructure,
    entropy: JpegEntropyRegion,
    metadata: tuple[_App1Metadata, ...],
) -> tuple[tuple[JpegFrame, JpegScan, str], ...]:
    hypotheses: list[tuple[JpegFrame, JpegScan, str]] = []
    tables = _surviving_huffman_tables(structure, before_offset=entropy.start)
    preceding_frames = tuple(
        frame
        for frame in sorted(structure.frames, key=lambda item: item.offset)
        if frame.offset < entropy.start
    )
    valid_frames = (
        (preceding_frames[-1],)
        if preceding_frames and _has_baseline_frame_layout(preceding_frames[-1])
        else ()
    )
    for frame in valid_frames:
        found_scan = False
        for scan in sorted(structure.scans, key=lambda item: item.offset):
            if (
                frame.offset < scan.offset < entropy.start
                and scan.entropy_start == entropy.start
                and scan.entropy_end == entropy.end
                and _is_baseline_sequential_scan(
                    scan,
                    replace(frame, width=max(1, frame.width), height=max(1, frame.height), valid=True),
                )
            ):
                source = "sof_exact" if frame.valid else "sof_layout"
                hypotheses.append((frame, scan, source))
                found_scan = True
        if not found_scan:
            assigned = _assigned_scan_template(frame, tables)
            if assigned is not None:
                source = "sof_exact" if frame.valid else "sof_layout"
                hypotheses.append((frame, assigned, source))
    hypotheses.extend((frame, scan, "thumbnail") for frame, scan in _thumbnail_templates(metadata))
    if not hypotheses and structure.scans and tables and structure.quantization_segments:
        scans = tuple(sorted((item for item in structure.scans if item.valid), key=lambda item: item.offset))
        component_ids = tuple(sorted({component.component_id for item in scans for component in item.components}))
        if component_ids and len(component_ids) in {1, 3}:
            components = tuple(
                JpegFrameComponent(
                    component_id,
                    2 if len(component_ids) == 3 and index == 0 else 1,
                    2 if len(component_ids) == 3 and index == 0 else 1,
                    0 if index == 0 else 1,
                )
                for index, component_id in enumerate(component_ids)
            )
            frame = JpegFrame(0xC2, scans[0].offset, 8, 1, 1, components, True)
            for scan in scans:
                if scan.entropy_start == entropy.start and scan.entropy_end == entropy.end:
                    hypotheses.append(
                        (
                            frame,
                            replace(scan, frame_marker=0xC2, frame_component_ids=component_ids),
                            "sos_derived_progressive_layout",
                        )
                    )
                    break
    if not hypotheses and tables and structure.quantization_segments:
        # Use this bounded template only when surviving JPEG tables support a
        # complete coefficient check; no pixel data or missing symbols are guessed.
        components = (
            JpegFrameComponent(1, 2, 2, 0),
            JpegFrameComponent(2, 1, 1, 1),
            JpegFrameComponent(3, 1, 1, 1),
        )
        frame = JpegFrame(0xC0, entropy.start, 8, 1, 1, components, True)
        scan = JpegScan(
            entropy.start,
            entropy.start,
            entropy.start,
            entropy.end,
            tuple(JpegScanComponent(component.component_id, 0, 0) for component in components),
            0,
            63,
            0,
            0,
            0xC0,
            frame.component_ids,
            True,
        )
        hypotheses.append((frame, scan, "bounded_standard_baseline_layout"))
    return tuple(hypotheses)


def _all_source_huffman_tables(
    structure: JpegStructure,
) -> tuple[HuffmanTable, ...]:
    """Return every independently parsed source DHT table.

    A damaged file can leave a table physically after the scan that references
    it (for example when a preceding segment was deleted).  Such a table is
    still usable evidence, but it must be copied only after a complete decode
    proves that it is the right table.
    """
    from recover_tool.formats.jpeg.coefficients import parse_huffman_tables

    tables: list[HuffmanTable] = []
    for segment in sorted(structure.huffman_segments, key=lambda item: item.offset):
        try:
            tables.extend(parse_huffman_tables(segment.payload))
        except ValueError:
            continue
    return tuple(tables)


def _progressive_component_templates(
    scans: tuple[JpegScan, ...],
) -> tuple[tuple[JpegFrameComponent, ...], ...]:
    """Build a bounded set of SOF2 layouts from surviving SOS selectors."""
    component_ids = tuple(sorted({component.component_id for scan in scans for component in scan.components}))
    if len(component_ids) == 3:
        return (
            (
                JpegFrameComponent(component_ids[0], 2, 2, 0),
                JpegFrameComponent(component_ids[1], 1, 1, 1),
                JpegFrameComponent(component_ids[2], 1, 1, 1),
            ),
            tuple(JpegFrameComponent(component_id, 1, 1, index) for index, component_id in enumerate(component_ids)),
        )
    if len(component_ids) == 1:
        return ((JpegFrameComponent(component_ids[0], 1, 1, 0),),)
    return ()


def _progressive_scan_table_candidates(
    structure: JpegStructure,
    scan: JpegScan,
    frame: JpegFrame,
    *,
    require_complete: bool = True,
) -> tuple[dict[tuple[int, int], HuffmanTable], ...]:
    """Find source-proven Huffman maps that fully decode one first-progression scan."""
    from recover_tool.formats.jpeg.coefficients import decode_scan_coefficients

    required_classes = _required_huffman_classes(scan, frame)
    if required_classes is None:
        return ()
    targets = tuple(
        (table_class, selector)
        for component in scan.components
        for table_class, selector in (
            (0, component.dc_table_id),
            (1, component.ac_table_id),
        )
        if table_class in required_classes
    )
    targets = tuple(dict.fromkeys(targets))
    if not targets:
        return ({},)
    source_tables = _all_source_huffman_tables(structure)
    choices: list[tuple[tuple[int, int], tuple[HuffmanTable, ...]]] = []
    for target in targets:
        candidates: list[HuffmanTable] = []
        for table in source_tables:
            if table.table_class != target[0]:
                continue
            remapped = _remap_huffman_table(table, target)
            if (remapped.counts, remapped.symbols) not in {
                (item.counts, item.symbols) for item in candidates
            }:
                candidates.append(remapped)
        if not candidates:
            return ()
        choices.append((target, tuple(candidates[:16])))
    verified: list[dict[tuple[int, int], HuffmanTable]] = []
    seen: set[tuple[tuple[tuple[int, ...], tuple[int, ...]], ...]] = set()
    for combination in islice(product(*(items for _, items in choices)), 64):
        tables = {target: table for (target, _), table in zip(choices, combination)}
        fingerprint = tuple((tables[target].counts, tables[target].symbols) for target, _ in choices)
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        try:
            grid = decode_scan_coefficients(
                structure.source[scan.entropy_start : scan.entropy_end],
                frame,
                scan,
                tables,
                structure.restart_interval,
            )
        except (KeyError, ValueError):
            continue
        outcome = grid.scan_outcomes[-1]
        valid = outcome.synthetic_mcus == 0 and outcome.decoded_mcus > 0
        if require_complete:
            valid = valid and outcome.complete and outcome.clean_end and outcome.decoded_mcus == outcome.expected_mcus
        if valid:
            verified.append(tables)
            if len(verified) >= 8:
                break
    return tuple(verified)


def _full_mcu_canvas_dimensions(
    mcu_count: int,
    sampling: tuple[int, int],
) -> tuple[int, int] | None:
    """Return the least-assumptive full-MCU canvas for a decoded scan count."""
    if mcu_count <= 0:
        return None
    hmax, vmax = sampling
    if not 1 <= hmax <= 4 or not 1 <= vmax <= 4:
        return None
    ratios = ((4, 3), (3, 2), (2, 3), (16, 9), (1, 1))
    best: tuple[int, int, int, int, int] | None = None
    for columns in range(1, isqrt(mcu_count) + 1):
        if mcu_count % columns:
            continue
        rows = mcu_count // columns
        for grid_columns, grid_rows in ((columns, rows), (rows, columns)):
            width = grid_columns * 8 * hmax
            height = grid_rows * 8 * vmax
            if width > 65535 or height > 65535:
                continue
            numerator, denominator, ratio_index = min(
                (abs(width * ratio_height - height * ratio_width), height * ratio_width, index)
                for index, (ratio_width, ratio_height) in enumerate(ratios)
            )
            candidate = (numerator, denominator, ratio_index, width, height)
            if best is None or candidate[0] * best[1] < best[0] * candidate[1] or (
                candidate[0] * best[1] == best[0] * candidate[1] and candidate[2:] < best[2:]
            ):
                best = candidate
    return None if best is None else best[3:]


def _progressive_dimension_evidence_chain(
    data: bytes,
    structure: JpegStructure,
    *,
    limit: int = 3,
) -> tuple[tuple[JpegFrame, JpegScan, JpegDimensionEvidence, dict[tuple[int, int], HuffmanTable]], ...]:
    """Infer SOF2 dimensions from a complete first-progression scan.

    The scan's decoded block count determines the MCU grid.  Dimensions are
    then bounded to that grid and re-decoded; no pixel/reference data is used.
    """
    if limit <= 0:
        return ()
    scans = tuple(sorted((scan for scan in structure.scans if scan.valid), key=lambda item: item.offset))
    if not scans or not structure.quantization_segments:
        return ()
    from recover_tool.formats.jpeg.coefficients import decode_scan_coefficients

    results: list[tuple[JpegFrame, JpegScan, JpegDimensionEvidence, dict[tuple[int, int], HuffmanTable]]] = []
    probe_sizes = ((960, 704), (512, 512), (256, 256), (128, 128), (64, 64))
    for components in _progressive_component_templates(scans):
        for probe_width, probe_height in probe_sizes:
            probe = JpegFrame(0xC2, scans[0].offset, 8, probe_width, probe_height, components, True)
            for scan in scans:
                table_maps = _progressive_scan_table_candidates(
                    structure,
                    scan,
                    probe,
                    require_complete=False,
                )
                if not table_maps:
                    continue
                for table_map in table_maps:
                    try:
                        grid = decode_scan_coefficients(
                            data[scan.entropy_start : scan.entropy_end],
                            probe,
                            scan,
                            table_map,
                            structure.restart_interval,
                        )
                    except (KeyError, ValueError):
                        continue
                    outcome = grid.scan_outcomes[-1]
                    if outcome.decoded_mcus <= 0:
                        continue
                    selected = next(
                        (item for item in components if item.component_id == scan.components[0].component_id),
                        None,
                    )
                    if selected is None:
                        continue
                    blocks_per_mcu = selected.horizontal_sampling * selected.vertical_sampling
                    mcu_count = outcome.decoded_mcus // blocks_per_mcu if len(scan.components) == 1 else outcome.decoded_mcus
                    if mcu_count <= 0:
                        continue
                    sampling = (
                        max(item.horizontal_sampling for item in components),
                        max(item.vertical_sampling for item in components),
                    )
                    candidates = list(recover_dimension_candidates(
                        None,
                        None,
                        mcu_count,
                        sampling,
                        limit=_MAX_HARD_PLAN_CANDIDATES,
                    ))
                    full_canvas = _full_mcu_canvas_dimensions(mcu_count, sampling)
                    if full_canvas is not None:
                        candidates = [full_canvas] + [candidate for candidate in candidates if candidate != full_canvas]
                    for width, height in candidates:
                        frame = replace(probe, width=width, height=height, valid=True)
                        try:
                            verified = decode_scan_coefficients(
                                data[scan.entropy_start : scan.entropy_end],
                                frame,
                                scan,
                                table_map,
                                structure.restart_interval,
                            ).scan_outcomes[-1]
                        except (KeyError, ValueError):
                            continue
                        if not (
                            verified.complete
                            and verified.clean_end
                            and verified.decoded_mcus == verified.expected_mcus
                            and verified.synthetic_mcus == 0
                        ):
                            continue
                        results.append(
                            (
                                frame,
                                scan,
                                JpegDimensionEvidence(
                                    width,
                                    height,
                                    "progressive_mcu_canvas" if (width, height) == full_canvas else "progressive_scan_chain",
                                    mcu_count,
                                ),
                                table_map,
                            )
                        )
                        if len(results) >= min(limit, 3):
                            return tuple(results)
    return tuple(results)


def _decode_dimension_mcu_count(
    data: bytes,
    entropy: JpegEntropyRegion,
    frame: JpegFrame,
    scan: JpegScan,
    tables: Mapping[tuple[int, int], HuffmanTable],
    restart_interval: int | None,
) -> int | None:
    from recover_tool.formats.jpeg.coefficients import decode_scan_coefficients

    if not (
        _is_baseline_sequential_scan(scan, frame)
        or (
            frame.marker == 0xC2
            and scan.valid
            and scan.component_ids
            and set(scan.component_ids).issubset(frame.component_ids)
        )
    ):
        return None
    required = {
        (table_class, table_id)
        for component in scan.components
        for table_class, table_id in ((0, component.dc_table_id), (1, component.ac_table_id))
    }
    if not required.issubset(tables):
        return None
    try:
        grid = decode_scan_coefficients(
            data[entropy.start : entropy.end],
            frame,
            scan,
            tables,
            restart_interval,
        )
    except (KeyError, ValueError):
        return None
    outcome = grid.scan_outcomes[-1]
    if (
        outcome.failure is not None
        or not outcome.clean_end
        or not outcome.complete
        or outcome.preserved_mcus != outcome.expected_mcus
        or outcome.synthetic_mcus
    ):
        return None
    return outcome.expected_mcus


def recover_dimension_evidence(
    data: bytes,
    structure: JpegStructure,
    entropy: JpegEntropyRegion,
    *,
    limit: int = 3,
) -> tuple[JpegDimensionEvidence, ...]:
    """Return at most three source-evidenced dimensions in fixed priority order."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        return ()
    maximum = min(limit, 3)
    if (
        structure.source != data
        or not 0 <= entropy.start < entropy.end <= len(data)
    ):
        return ()
    metadata = _valid_app1_metadata(structure, before_offset=entropy.start)
    hypotheses = _dimension_hypotheses(structure, entropy, metadata)
    tables = _surviving_huffman_tables(structure, before_offset=entropy.start)
    if not hypotheses or not tables:
        return ()
    if any(
        source in {"bounded_standard_baseline_layout", "sos_derived_progressive_layout"}
        for _, _, source in hypotheses
    ):
        from recover_tool.formats.jpeg.coefficients import build_huffman_table

        # Annex-K tables are only completion candidates when at least one
        # source DHT survived; a fully missing DHT remains fail-closed.
        for key, payload in _ANNEX_K_TABLE_DEFINITIONS.items():
            tables.setdefault(key, build_huffman_table(payload))

    for template_frame, template_scan, source in hypotheses:
        if source != "sof_exact":
            continue
        mcu_count = _decode_dimension_mcu_count(
            data,
            entropy,
            template_frame,
            template_scan,
            tables,
            structure.restart_interval,
        )
        if mcu_count is not None:
            return (
                JpegDimensionEvidence(
                    template_frame.width,
                    template_frame.height,
                    "sof_exact",
                    mcu_count,
                ),
            )

    exact_pairs: list[tuple[int, int]] = []
    for item in metadata:
        for pair in item.exact_pairs:
            if pair not in exact_pairs:
                exact_pairs.append(pair)
    if exact_pairs:
        for width, height in exact_pairs:
            for template_frame, template_scan, _ in hypotheses:
                frame = replace(template_frame, width=width, height=height, valid=True)
                mcu_count = _decode_dimension_mcu_count(
                    data,
                    entropy,
                    frame,
                    template_scan,
                    tables,
                    structure.restart_interval,
                )
                if mcu_count is not None:
                    return (JpegDimensionEvidence(width, height, "exif_exact", mcu_count),)
        # Exact metadata is stronger than a ratio and cannot be silently ignored.
        return ()

    ratio = next((item.thumbnail_ratio for item in metadata if item.thumbnail_ratio), None)
    ratios = (ratio,) if ratio is not None else ((4, 3), (3, 2), (16, 9))
    source = "thumbnail_ratio" if ratio is not None else "bounded_mcu"
    trials = 0
    for template_frame, template_scan, _ in hypotheses:
        hmax = max(component.horizontal_sampling for component in template_frame.components)
        vmax = max(component.vertical_sampling for component in template_frame.components)
        for ratio_width, ratio_height in ratios:
            divisor = gcd(ratio_width, ratio_height)
            reduced_ratio = (ratio_width // divisor, ratio_height // divisor)
            maximum_scale = min(
                _MAX_SYNTHETIC_DIMENSION // reduced_ratio[0],
                _MAX_SYNTHETIC_DIMENSION // reduced_ratio[1],
            )
            for scale in range(1, maximum_scale + 1):
                if trials >= _MAX_DIMENSION_TRIALS:
                    return ()
                trials += 1
                trial_width = reduced_ratio[0] * scale
                trial_height = reduced_ratio[1] * scale
                trial_frame = replace(
                    template_frame,
                    width=trial_width,
                    height=trial_height,
                    valid=True,
                )
                mcu_count = _decode_dimension_mcu_count(
                    data,
                    entropy,
                    trial_frame,
                    template_scan,
                    tables,
                    structure.restart_interval,
                )
                if mcu_count is None:
                    continue
                candidates = recover_dimension_candidates(
                    None,
                    reduced_ratio if ratio is not None else None,
                    mcu_count,
                    (hmax, vmax),
                    limit=maximum,
                )
                evidence: list[JpegDimensionEvidence] = []
                for width, height in candidates:
                    if width > _MAX_SYNTHETIC_DIMENSION or height > _MAX_SYNTHETIC_DIMENSION:
                        continue
                    if ratio is not None and width * reduced_ratio[1] != height * reduced_ratio[0]:
                        continue
                    candidate_frame = replace(
                        template_frame,
                        width=width,
                        height=height,
                        valid=True,
                    )
                    verified_count = _decode_dimension_mcu_count(
                        data,
                        entropy,
                        candidate_frame,
                        template_scan,
                        tables,
                        structure.restart_interval,
                    )
                    if verified_count == mcu_count:
                        evidence.append(JpegDimensionEvidence(width, height, source, mcu_count))
                if evidence:
                    return tuple(evidence[:maximum])
    return ()


def _serialize_segment(marker: int, payload: bytes) -> bytes | None:
    length = len(payload) + 2
    if length > 0xFFFF:
        return None
    return bytes((0xFF, marker)) + length.to_bytes(2, "big") + payload


def _pack_logical_entropy_prefix(bits: str) -> bytes:
    """Re-stuff a source logical-bit prefix with mandatory JPEG fill bits."""
    output = bytearray()
    for offset in range(0, len(bits), 8):
        chunk = bits[offset : offset + 8]
        if len(chunk) < 8:
            chunk += "1" * (8 - len(chunk))
        value = int(chunk, 2)
        output.append(value)
        if value == 0xFF:
            output.append(0x00)
    return bytes(output)


def _headerless_state_indices(states: tuple[object, ...], limit: int) -> tuple[int, ...]:
    """Return the leading, already-ranked beam states for publication."""
    if limit <= 0 or not states:
        return ()
    return tuple(range(min(limit, len(states))))


def _headerless_block_canvas(block_count: int) -> tuple[int, int]:
    """Choose a compact block grid for a source-only grayscale preview."""
    if block_count <= 0:
        return (0, 0)
    candidates = [
        (columns, block_count // columns)
        for columns in range(1, block_count + 1)
        if block_count % columns == 0
    ]
    return min(candidates, key=lambda pair: (abs(pair[0] - pair[1]), -pair[0]))


def _headerless_partial_grayscale_plans(
    data: bytes,
    structure: JpegStructure,
    *,
    limit: int = 3,
) -> tuple[PatchPlan, ...]:
    """Publish strictly validated first-MCU grayscale previews for headerless JPEGs."""
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or limit <= 0
        or structure.source != data
        or structure.frames
        or structure.scans
        or not structure.quantization_segments
        or not structure.huffman_segments
        or not data.startswith(b"\xff\xd8")
        or not data.endswith(b"\xff\xd9")
    ):
        return ()
    entropy_start = max(segment.end_offset for segment in structure.huffman_segments)
    if entropy_start >= len(data) - 2:
        return ()
    from recover_tool.formats.jpeg.coefficients import decode_scan_coefficients
    from recover_tool.formats.jpeg.huffman_inference import _entropy_bits, infer_canonical_dc_tables, infer_dc_anchored_prefixes

    surviving = _surviving_huffman_tables(structure, before_offset=entropy_start)
    ac_table = surviving.get((1, 0))
    if ac_table is None:
        return ()
    raw_entropy = data[entropy_start : len(data) - 2]
    logical_bits = _entropy_bits(raw_entropy)
    if logical_bits is None:
        return ()
    # Grow the verified Y prefix until the source evidence stops supporting
    # another complete block.  A small beam keeps this bounded while allowing
    # materially larger previews than the original one-MCU fallback.
    states: tuple[object, ...] = ()
    recovered_blocks = 0
    for block_count in range(4, 33, 4):
        trial = infer_dc_anchored_prefixes(
            raw_entropy,
            ac_table,
            block_count=block_count,
            max_states=128,
            minimum_code_length=2,
            dc_symbol_count=10,
        )
        if not trial:
            break
        states = trial
        recovered_blocks = block_count
    if not states:
        states = infer_dc_anchored_prefixes(
            raw_entropy,
            ac_table,
            block_count=4,
            max_states=128,
            minimum_code_length=2,
        )
        recovered_blocks = 4 if states else 0
    if not states:
        return ()
    block_columns, block_rows = _headerless_block_canvas(recovered_blocks)
    frame = JpegFrame(
        0xC0,
        entropy_start,
        8,
        block_columns * 8,
        block_rows * 8,
        (JpegFrameComponent(1, 1, 1, 0),),
        True,
    )
    scan = JpegScan(
        0,
        0,
        0,
        0,
        (JpegScanComponent(1, 0, 0),),
        0,
        63,
        0,
        0,
        0xC0,
        (1,),
        True,
    )
    # ``infer_dc_anchored_prefixes`` returns states in deterministic beam
    # order (lowest source-derived variation cost first).  Publishing a
    # middle or tail state as one of the first candidates lets the generic
    # ranker prefer a longer but noisier entropy prefix.  Keep the bounded
    # candidate set focused on the best proven states instead.
    prefix_indices = _headerless_state_indices(states, limit)
    plans: list[PatchPlan] = []
    seen_outputs: set[bytes] = set()
    for index in prefix_indices:
        state = states[index]
        for dc_table in infer_canonical_dc_tables(
            state.code_to_category,
            symbol_count=10,
            max_tables=4,
        ):
            cutoff = state.next_bit
            if cutoff <= 0 or cutoff > len(logical_bits):
                continue
            packed = _pack_logical_entropy_prefix(logical_bits[:cutoff])
            tables = {(0, 0): dc_table, (1, 0): ac_table}
            try:
                grid = decode_scan_coefficients(packed, frame, scan, tables, None)
            except (KeyError, ValueError):
                continue
            outcome = grid.scan_outcomes[-1]
            if not (
                outcome.complete
                and outcome.clean_end
                and outcome.decoded_mcus == recovered_blocks
                and outcome.synthetic_mcus == 0
            ):
                continue
            frame_payload = (
                b"\x08"
                + frame.height.to_bytes(2, "big")
                + frame.width.to_bytes(2, "big")
                + b"\x01\x01\x11\x00"
            )
            scan_payload = b"\x01\x01\x00\x00\x3f\x00"
            dht_payload = b"\x00" + bytes(dc_table.counts) + bytes(dc_table.symbols)
            dht = _serialize_segment(0xC4, dht_payload)
            sof = _serialize_segment(0xC0, frame_payload)
            sos = _serialize_segment(0xDA, scan_payload)
            if dht is None or sof is None or sos is None:
                continue
            tail = dht + sof + sos + packed + b"\xff\xd9"
            preview = data[:entropy_start] + tail
            reparsed = parse_jpeg(preview)
            if not (
                len(tuple(item for item in reparsed.frames if item.valid)) == 1
                and len(tuple(item for item in reparsed.scans if item.valid)) == 1
            ):
                continue
            plan = _plan(
                (
                    PatchOp(
                        PatchOpKind.REPLACE,
                        entropy_start,
                        len(data) - entropy_start,
                        tail,
                        "publish a source-bit-preserving first-MCU grayscale preview",
                    ),
                ),
                (
                    "headerless baseline preview; missing chroma and later MCU data discarded",
                    f"{recovered_blocks} complete Y blocks decoded with an inferred DC table",
                    "AC0 Huffman table copied from the damaged source",
                    f"logical_entropy_cutoff_bits={cutoff}",
                ),
                "jpeg.headerless_partial_grayscale_recovery",
                len(data),
            )
            if preview in seen_outputs:
                continue
            seen_outputs.add(preview)
            plans.append(plan)
            if len(plans) >= limit:
                return tuple(plans)
    return tuple(plans)


def build_topology_operations(
    topology: JpegHeaderTopology,
    tables: Mapping[tuple[int, int], HuffmanTable],
) -> tuple[PatchOp, ...]:
    """Serialize an executable SOF/DHT/SOS prefix for untouched entropy bytes."""
    frame = topology.frame
    scan = topology.scan
    if frame.marker == 0xC2:
        if topology.insertion_offset > scan.offset or not frame.valid or frame.precision != 8:
            return ()
        frame_payload = (
            bytes((frame.precision,))
            + frame.height.to_bytes(2, "big")
            + frame.width.to_bytes(2, "big")
            + bytes((len(frame.components),))
            + b"".join(
                bytes((component.component_id, (component.horizontal_sampling << 4) | component.vertical_sampling, component.quantization_table_id))
                for component in frame.components
            )
        )
        segment = _serialize_segment(0xC2, frame_payload)
        if segment is None or not _valid_sof(0xC2, frame_payload):
            return ()
        operations = [
            PatchOp(PatchOpKind.INSERT, topology.insertion_offset, 0, segment, "insert SOS-derived progressive SOF2")
        ]
        if topology.entropy.start < scan.offset:
            primary = max(
                frame.components,
                key=lambda component: component.horizontal_sampling * component.vertical_sampling,
            )
            dc_selector = next((table_id for table_id in range(4) if (0, table_id) in tables), None)
            if dc_selector is None:
                return ()
            payload = bytes((1, primary.component_id, dc_selector << 4, 0, 0, 0))
            sos = _serialize_segment(0xDA, payload)
            if sos is None or not _valid_sos(payload):
                return ()
            operations.append(
                PatchOp(
                    PatchOpKind.INSERT,
                    topology.entropy.start,
                    0,
                    sos,
                    "insert SOS for bounded leading progressive DC entropy region",
                )
            )
        return tuple(operations)
    if (
        topology.insertion_offset != topology.entropy.start
        or not frame.valid
        or frame.marker != 0xC0
        or frame.precision != 8
        or (frame.width, frame.height)
        != (topology.dimensions.width, topology.dimensions.height)
        or not _is_baseline_sequential_scan(scan, frame)
        or scan.component_ids != frame.component_ids
    ):
        return ()
    required_keys = {
        (table_class, table_id)
        for component in scan.components
        for table_class, table_id in ((0, component.dc_table_id), (1, component.ac_table_id))
    }
    definitions: list[bytes] = []
    for key in sorted(required_keys):
        table = tables.get(key)
        if (
            table is None
            or (table.table_class, table.table_id) != key
            or len(table.counts) != 16
            or sum(table.counts) != len(table.symbols)
        ):
            return ()
        definitions.append(
            bytes(((key[0] << 4) | key[1],))
            + bytes(table.counts)
            + bytes(table.symbols)
        )
    frame_payload = (
        bytes((frame.precision,))
        + frame.height.to_bytes(2, "big")
        + frame.width.to_bytes(2, "big")
        + bytes((len(frame.components),))
        + b"".join(
            bytes(
                (
                    component.component_id,
                    (component.horizontal_sampling << 4) | component.vertical_sampling,
                    component.quantization_table_id,
                )
            )
            for component in frame.components
        )
    )
    scan_payload = (
        bytes((len(scan.components),))
        + b"".join(
            bytes(
                (
                    component.component_id,
                    (component.dc_table_id << 4) | component.ac_table_id,
                )
            )
            for component in scan.components
        )
        + b"\x00\x3f\x00"
    )
    dht_payload = b"".join(definitions)
    if (
        not _valid_sof(0xC0, frame_payload)
        or not _valid_dht(dht_payload)
        or not _valid_sos(scan_payload)
        or not 0 <= topology.entropy.start < topology.entropy.end
    ):
        return ()
    segments = (
        _serialize_segment(0xC0, frame_payload),
        _serialize_segment(0xC4, dht_payload),
        _serialize_segment(0xDA, scan_payload),
    )
    if any(segment is None for segment in segments):
        return ()
    inserted = b"".join(segment for segment in segments if segment is not None)
    return (
        PatchOp(
            PatchOpKind.INSERT,
            topology.insertion_offset,
            0,
            inserted,
            "insert source-evidenced baseline SOF, DHT, and sequential SOS",
        ),
    )


def recover_header_topologies(
    data: bytes,
    structure: JpegStructure,
    *,
    limit: int = 3,
) -> tuple[JpegHeaderTopology, ...]:
    """Return bounded, reparsable header topologies over verbatim source entropy."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        return ()
    maximum = min(limit, 3)
    if structure.source != data:
        return ()
    if any(frame.valid for frame in structure.frames) and any(
        scan.valid for scan in structure.scans
    ):
        return ()
    if not _surviving_huffman_tables(structure):
        return ()
    quantization_ids = {
        table_id
        for segment in structure.quantization_segments
        for table_id in _dqt_table_ids(segment.payload)
    }
    if not quantization_ids:
        return ()

    from recover_tool.core.patches import apply_patch_plan
    topologies: list[JpegHeaderTopology] = []
    seen: set[tuple[object, ...]] = set()

    # A deleted SOF2 leaves a coherent sequence of SOS segments, but no
    # single entropy region contains enough geometry evidence. Recover the
    # frame from a complete first-progression scan and insert one SOF2 before
    # the first surviving SOS. Every original entropy slice is retained.
    if len(structure.scans) >= 2:
        progressive_evidence = _progressive_dimension_evidence_chain(data, structure, limit=maximum)
        if progressive_evidence:
            source_scans = tuple(sorted((scan for scan in structure.scans if scan.valid), key=lambda item: item.offset))
            first_scan = source_scans[0]
            leading_regions = tuple(
                region
                for region in find_entropy_regions(data, limit=maximum)
                if region.end <= first_scan.offset and region.terminal_marker == 0xC4
            )
            leading_entropy = leading_regions[-1] if leading_regions else None
            preceding_dht = (
                max(
                    (segment for segment in structure.huffman_segments if leading_entropy and segment.end_offset == leading_entropy.start),
                    key=lambda item: item.offset,
                    default=None,
                )
                if leading_entropy is not None
                else None
            )
            for evidence_frame, _, dimensions, _ in progressive_evidence:
                frame_offset = preceding_dht.offset if preceding_dht is not None else first_scan.offset
                frame = replace(evidence_frame, offset=frame_offset, valid=True)
                scan = replace(first_scan, frame_marker=0xC2, frame_component_ids=frame.component_ids, valid=True)
                topology = JpegHeaderTopology(
                    frame_offset,
                    frame,
                    scan,
                    (
                        leading_entropy
                        if leading_entropy is not None and preceding_dht is not None
                        else JpegEntropyRegion(first_scan.entropy_start, first_scan.entropy_end, (), None)
                    ),
                    dimensions,
                    (
                        "SOF2 inferred from surviving progressive SOS chain",
                        f"dimension source: {dimensions.source}",
                        "all source entropy slices retained byte-for-byte",
                    ),
                )
                topology_tables = _surviving_huffman_tables(structure, before_offset=topology.entropy.start)
                operations = build_topology_operations(topology, topology_tables)
                inserted_scan = leading_entropy is not None and preceding_dht is not None
                if not operations:
                    continue
                try:
                    candidate = apply_patch_plan(
                        data,
                        _plan(tuple(operations), topology.assumptions, "jpeg.header_topology_recovery", len(data)),
                    )
                except ValueError:
                    continue
                reparsed = parse_jpeg(candidate)
                frames = tuple(item for item in reparsed.frames if item.valid)
                reparsed_scans = tuple(sorted((item for item in reparsed.scans if item.valid), key=lambda item: item.offset))
                expected_scan_count = len(source_scans) + (1 if inserted_scan else 0)
                if len(frames) != 1 or frames[0].marker != 0xC2 or len(reparsed_scans) < expected_scan_count:
                    continue
                if inserted_scan:
                    restored_leading = reparsed_scans[0]
                    if candidate[restored_leading.entropy_start : restored_leading.entropy_end] != data[leading_entropy.start : leading_entropy.end]:
                        continue
                    reparsed_scans = reparsed_scans[1:]
                if any(
                    candidate[restored.entropy_start : restored.entropy_end]
                    != data[original.entropy_start : original.entropy_end]
                    for original, restored in zip(source_scans, reparsed_scans)
                ):
                    continue
                key = (dimensions.width, dimensions.height, first_scan.offset, "progressive_chain")
                if key not in seen:
                    seen.add(key)
                    topologies.append(topology)
                    if len(topologies) >= maximum:
                        return tuple(topologies)

    source_templates: list[tuple[JpegFrame, JpegScan | None, tuple[str, ...]]] = []
    for frame in sorted(structure.frames, key=lambda item: item.offset):
        if not _has_baseline_frame_layout(frame):
            continue
        found_scan = False
        for scan in sorted(structure.scans, key=lambda item: item.offset):
            normalized_frame = replace(
                frame,
                width=max(1, frame.width),
                height=max(1, frame.height),
                valid=True,
            )
            if frame.offset < scan.offset and _is_baseline_sequential_scan(scan, normalized_frame):
                source_templates.append(
                    (frame, scan, ("surviving baseline frame and scan layout",))
                )
                found_scan = True
                break
        if not found_scan:
            source_templates.append(
                (
                    frame,
                    None,
                    ("sequential scan selectors assigned from surviving DHT pairs",),
                )
            )

    entropy_regions = list(find_entropy_regions(data, limit=maximum))
    if (
        not any(frame.valid for frame in structure.frames)
        and not any(scan.valid for scan in structure.scans)
        and data.endswith(b"\xff\xd9")
        and structure.huffman_segments
    ):
        last_header_segment = max(structure.huffman_segments, key=lambda segment: segment.offset)
        last_header = last_header_segment.offset + 2 + (last_header_segment.length or 0)
        if last_header < len(data) - 2:
            entropy_regions = [JpegEntropyRegion(last_header, len(data) - 2, (), 0xD9)]
    for entropy in entropy_regions:
        tables = _surviving_huffman_tables(structure, before_offset=entropy.start)
        if not tables:
            continue
        preceding_quantization_ids = {
            table_id
            for segment in structure.quantization_segments
            if segment.offset < entropy.start
            for table_id in _dqt_table_ids(segment.payload)
        }
        templates: list[tuple[JpegFrame, JpegScan, tuple[str, ...]]] = []
        preceding_source_templates = tuple(
            template for template in source_templates if template[0].offset < entropy.start
        )
        if preceding_source_templates:
            latest_frame_offset = max(template[0].offset for template in preceding_source_templates)
            preceding_source_templates = tuple(
                template
                for template in preceding_source_templates
                if template[0].offset == latest_frame_offset
            )
        for source_frame, source_scan, assumptions in preceding_source_templates:
            scan = source_scan
            if scan is None or scan.offset >= entropy.start:
                scan = _assigned_scan_template(source_frame, tables)
            if scan is not None:
                templates.append((source_frame, scan, assumptions))
        if not templates:
            metadata = _valid_app1_metadata(structure, before_offset=entropy.start)
            templates.extend(
                (
                    frame,
                    scan,
                    ("standard baseline 4:2:0 layout derived from Exif thumbnail",),
                )
                for frame, scan in _thumbnail_templates(metadata)
            )
        if not templates and structure.scans:
            scans = tuple(sorted((item for item in structure.scans if item.valid), key=lambda item: item.offset))
            component_ids = tuple(sorted({component.component_id for item in scans for component in item.components}))
            matching_scan = next(
                (item for item in scans if item.entropy_start == entropy.start and item.entropy_end == entropy.end),
                None,
            )
            if matching_scan is not None and len(component_ids) in {1, 3}:
                components = tuple(
                    JpegFrameComponent(component_id, 2 if len(component_ids) == 3 and index == 0 else 1, 2 if len(component_ids) == 3 and index == 0 else 1, 0 if index == 0 else 1)
                    for index, component_id in enumerate(component_ids)
                )
                frame = JpegFrame(0xC2, matching_scan.offset, 8, 1, 1, components, True)
                templates.append((frame, replace(matching_scan, frame_marker=0xC2, frame_component_ids=component_ids), ("SOS-derived progressive component layout",)))
        if not templates:
            continue
        dimensions = recover_dimension_evidence(data, structure, entropy, limit=maximum)
        for template_frame, template_scan, assumptions in templates:
            if any(
                component.quantization_table_id not in preceding_quantization_ids
                for component in template_frame.components
            ):
                continue
            for evidence in dimensions:
                frame = replace(
                    template_frame,
                    offset=entropy.start,
                    width=evidence.width,
                    height=evidence.height,
                    valid=True,
                )
                scan = replace(
                    template_scan,
                    offset=entropy.start,
                    end_offset=entropy.start,
                    entropy_start=entropy.start,
                    entropy_end=entropy.end,
                    frame_marker=frame.marker,
                    frame_component_ids=frame.component_ids,
                    valid=True,
                )
                insertion_offset = entropy.start
                if frame.marker == 0xC2 and structure.scans:
                    insertion_offset = min(scan_item.offset for scan_item in structure.scans if scan_item.valid)
                topology = JpegHeaderTopology(
                    insertion_offset,
                    frame,
                    scan,
                    entropy,
                    evidence,
                    assumptions
                    + (
                        f"dimension source: {evidence.source}",
                        f"entropy region: {entropy.start}:{entropy.end}",
                    ),
                )
                operations = build_topology_operations(topology, tables)
                if not operations:
                    continue
                candidate = apply_patch_plan(
                    data,
                    _plan(operations, topology.assumptions, "jpeg.header_topology_recovery", len(data)),
                )
                reparsed = parse_jpeg(candidate)
                frames = tuple(item for item in reparsed.frames if item.valid)
                scans = tuple(item for item in reparsed.scans if item.valid)
                shift = len(operations[0].data)
                if (
                    len(frames) != 1
                    or len(scans) != 1
                    or scans[0].entropy_start != entropy.start + shift
                    or scans[0].entropy_end != entropy.end + shift
                    or candidate[scans[0].entropy_start : scans[0].entropy_end]
                    != data[entropy.start : entropy.end]
                ):
                    continue
                key = (
                    evidence.source,
                    evidence.width,
                    evidence.height,
                    tuple(
                        (item.component_id, item.dc_table_id, item.ac_table_id)
                        for item in scan.components
                    ),
                    entropy.start,
                    entropy.end,
                )
                if key in seen:
                    continue
                seen.add(key)
                topologies.append(topology)
                if len(topologies) >= maximum:
                    return tuple(topologies)
    return tuple(topologies)


def _recoverable_exif_frame(
    data: bytes,
    structure: JpegStructure,
    frame: JpegFrame,
) -> tuple[JpegFrame, tuple[PatchOp, ...], tuple[str, ...]] | None:
    if frame.valid:
        return frame, (), ()
    if frame.marker not in {0xC0, 0xC1, 0xC2} or (frame.width > 0 and frame.height > 0):
        return None
    if (
        not 1 <= len(frame.components) <= 4
        or len(set(component.component_id for component in frame.components)) != len(frame.components)
        or any(
            not 1 <= component.horizontal_sampling <= 4
            or not 1 <= component.vertical_sampling <= 4
            or component.quantization_table_id > 3
            for component in frame.components
        )
    ):
        return None
    if (frame.marker == 0xC0 and frame.precision != 8) or (
        frame.marker in {0xC1, 0xC2} and frame.precision not in {8, 12}
    ):
        return None
    payload_start = _payload_start(data, frame.offset)
    if payload_start is None or payload_start + 5 > len(data):
        return None
    for segment in structure.segments:
        if segment.offset >= frame.offset or segment.marker != 0xE1:
            continue
        metadata = _parse_exif_app1(segment.payload)
        if metadata is None:
            continue
        for width, height in metadata.exact_pairs:
            operations = (
                PatchOp(
                    PatchOpKind.REPLACE,
                    payload_start + 1,
                    2,
                    height.to_bytes(2, "big"),
                    "restore SOF height from exact Exif dimensions",
                ),
                PatchOp(
                    PatchOpKind.REPLACE,
                    payload_start + 3,
                    2,
                    width.to_bytes(2, "big"),
                    "restore SOF width from exact Exif dimensions",
                ),
            )
            return (
                replace(frame, width=width, height=height, valid=True),
                operations,
                ("exact Exif dimensions used to restore invalid SOF",),
            )
    return None


def _source_huffman_definitions(structure: JpegStructure) -> tuple[_SourceHuffmanDefinition, ...]:
    from recover_tool.formats.jpeg.coefficients import parse_huffman_tables

    definitions: list[_SourceHuffmanDefinition] = []
    for segment in sorted(structure.huffman_segments, key=lambda item: item.offset):
        try:
            tables = parse_huffman_tables(segment.payload)
        except ValueError:
            continue
        for table in tables:
            definitions.append(_SourceHuffmanDefinition(len(definitions), segment.offset, table))
    return tuple(definitions)


def _remap_huffman_table(
    table: HuffmanTable,
    target: tuple[int, int],
) -> HuffmanTable:
    from recover_tool.formats.jpeg.coefficients import build_huffman_table

    if (table.table_class, table.table_id) == target:
        return table
    payload = (
        bytes(((target[0] << 4) | target[1],))
        + bytes(table.counts)
        + bytes(table.symbols)
    )
    return build_huffman_table(payload)


def _select_huffman_configuration_candidates(
    structure: JpegStructure,
    scan: JpegScan,
    frame: JpegFrame,
    *,
    limit: int,
    prior_grid: CoefficientGrid | None = None,
    seed_tables: Mapping[tuple[int, int], HuffmanTable] | None = None,
) -> tuple[_HuffmanConfiguration, ...]:
    from recover_tool.formats.jpeg.coefficients import (
        build_huffman_table,
        decode_scan_coefficients,
    )

    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or limit <= 0
        or not frame.valid
        or not scan.valid
        or not 0 <= scan.entropy_start <= scan.entropy_end <= len(structure.source)
    ):
        return ()
    maximum = min(limit, 64)
    required_classes = _required_huffman_classes(scan, frame)
    if required_classes is None:
        return ()

    target_components: dict[tuple[int, int], set[int]] = {}
    target_primary: dict[tuple[int, int], bool] = {}
    primary_component = max(
        frame.components,
        key=lambda component: component.horizontal_sampling * component.vertical_sampling,
        default=None,
    )
    frame_components = {component.component_id: component for component in frame.components}
    for component in scan.components:
        frame_component = frame_components.get(component.component_id)
        if frame_component is None:
            return ()
        selectors = {0: component.dc_table_id, 1: component.ac_table_id}
        for table_class in sorted(required_classes):
            target = (table_class, selectors[table_class])
            target_components.setdefault(target, set()).add(component.component_id)
            target_primary[target] = target_primary.get(target, False) or (
                primary_component is not None
                and frame_component.component_id == primary_component.component_id
            )
    targets = tuple(target_components)
    if not targets:
        return ()

    definitions = _source_huffman_definitions(structure)
    definition_uses: dict[int, set[tuple[int, int | None, int]]] = {}
    for source_scan in sorted(
        (item for item in structure.scans if item.valid),
        key=lambda item: item.offset,
    ):
        source_classes = _required_huffman_classes(source_scan, None)
        if source_classes is None:
            continue
        active: dict[tuple[int, int], _SourceHuffmanDefinition] = {}
        for definition in definitions:
            if definition.offset >= source_scan.offset:
                break
            key = (definition.table.table_class, definition.table.table_id)
            active[key] = definition
        for component in source_scan.components:
            selectors = {0: component.dc_table_id, 1: component.ac_table_id}
            for table_class in source_classes:
                definition = active.get((table_class, selectors[table_class]))
                if definition is not None:
                    definition_uses.setdefault(definition.order, set()).add(
                        (source_scan.offset, source_scan.frame_marker, component.component_id)
                    )

    annex_allowed = (
        frame.marker == 0xC0
        and frame.precision == 8
        and _is_baseline_sequential_scan(scan, frame)
    )
    choices: list[tuple[tuple[int, int], tuple[_HuffmanCandidate, ...]]] = []
    active_definitions: dict[tuple[int, int], _SourceHuffmanDefinition] = {}
    for definition in definitions:
        if definition.offset >= scan.offset:
            break
        table = definition.table
        active_definitions[(table.table_class, table.table_id)] = definition
    for target in targets:
        candidates: list[_HuffmanCandidate] = []
        if seed_tables is not None and target in seed_tables:
            seeded = _remap_huffman_table(seed_tables[target], target)
            candidates.append(
                _HuffmanCandidate(-1, (-1,), -1, seeded.table_id, seeded)
            )

        active_definition = active_definitions.get(target)
        if active_definition is not None:
            definition = active_definition
            fingerprint = bytes(definition.table.counts) + bytes(definition.table.symbols)
            candidates.append(
                _HuffmanCandidate(
                    0,
                    (0, definition.offset, fingerprint),
                    definition.offset,
                    definition.table.table_id,
                    definition.table,
                )
            )

        compatible_definitions = []
        for definition in definitions:
            table = definition.table
            if (
                definition.offset >= scan.offset
                or table.table_class != target[0]
                or table.table_id == target[1]
            ):
                continue
            uses = definition_uses.get(definition.order, ())
            if not any(
                source_scan_offset < scan.offset
                and source_marker == scan.frame_marker
                and component_id in target_components[target]
                for source_scan_offset, source_marker, component_id in uses
            ):
                continue
            compatible_definitions.append(definition)
        compatible_definitions.sort(
            key=lambda definition: (
                -definition.offset,
                definition.table.table_id,
            )
        )
        for compatible_rank, definition in enumerate(compatible_definitions):
            remapped = _remap_huffman_table(definition.table, target)
            fingerprint = bytes(remapped.counts) + bytes(remapped.symbols)
            candidates.append(
                _HuffmanCandidate(
                    1,
                    (1, compatible_rank, definition.offset, definition.table.table_id, fingerprint),
                    definition.offset,
                    definition.table.table_id,
                    remapped,
                )
            )

        if annex_allowed:
            annex_ids = (0, 1) if target_primary[target] else (1, 0)
            for annex_rank, annex_id in enumerate(annex_ids):
                payload = _ANNEX_K_TABLE_DEFINITIONS.get((target[0], annex_id))
                if payload is None:
                    continue
                remapped_payload = bytes(((target[0] << 4) | target[1],)) + payload[1:]
                annex_table = build_huffman_table(remapped_payload)
                fingerprint = bytes(annex_table.counts) + bytes(annex_table.symbols)
                candidates.append(
                    _HuffmanCandidate(
                        2,
                        (2, annex_rank, annex_id, fingerprint),
                        -1,
                        annex_id,
                        annex_table,
                    )
                )

        deduplicated: dict[tuple[tuple[int, ...], tuple[int, ...]], _HuffmanCandidate] = {}
        for candidate in sorted(candidates, key=lambda item: item.rank):
            fingerprint = (candidate.table.counts, candidate.table.symbols)
            deduplicated.setdefault(fingerprint, candidate)
        ranked = tuple(sorted(deduplicated.values(), key=lambda item: item.rank))
        if not ranked:
            return ()
        choices.append((target, ranked))

    verified: list[_HuffmanConfiguration] = []
    seen_maps: set[tuple[tuple[tuple[int, ...], tuple[int, ...]], ...]] = set()
    for combination in islice(product(*(items for _, items in choices)), 64):
        selections = tuple(
            (target, candidate)
            for (target, _), candidate in zip(choices, combination)
        )
        tables = {target: candidate.table for target, candidate in selections}
        fingerprint = tuple(
            (tables[target].counts, tables[target].symbols)
            for target in targets
        )
        if fingerprint in seen_maps:
            continue
        seen_maps.add(fingerprint)
        try:
            grid = decode_scan_coefficients(
                structure.source[scan.entropy_start : scan.entropy_end],
                frame,
                scan,
                tables,
                structure.restart_interval,
                prior_grid=prior_grid,
            )
        except (KeyError, ValueError):
            continue
        outcome = grid.scan_outcomes[-1]
        if (
            not outcome.complete
            or not outcome.clean_end
            or outcome.first_error_offset is not None
            or outcome.decoded_mcus != outcome.expected_mcus
            or outcome.synthetic_mcus != 0
        ):
            continue
        verified.append(_HuffmanConfiguration(tables, selections))
        if len(verified) >= maximum:
            break
    return tuple(verified)


def select_huffman_configurations(
    structure: JpegStructure,
    scan: JpegScan,
    frame: JpegFrame,
    *,
    limit: int = 64,
) -> tuple[dict[tuple[int, int], HuffmanTable], ...]:
    """Return full-decode Huffman maps in deterministic source-provenance order."""
    configurations = _select_huffman_configuration_candidates(
        structure,
        scan,
        frame,
        limit=limit,
    )
    return tuple(dict(configuration.tables) for configuration in configurations)


def _crop_verified_mcu_rows(
    grid: CoefficientGrid,
    frame: JpegFrame,
    start_mcu_row: int,
    mcu_rows: int,
) -> CoefficientGrid | None:
    """Return a whole-MCU-row crop without materializing absent coefficients."""
    if not 0 <= start_mcu_row < grid.mcu_rows or not 0 < mcu_rows <= grid.mcu_rows - start_mcu_row:
        return None
    height = mcu_rows * 8 * grid.max_vertical_sampling
    if height <= 0 or height > frame.height:
        return None
    components = []
    for component in grid.components:
        start_block = start_mcu_row * component.vertical_sampling * component.padded_block_columns
        block_rows = mcu_rows * component.vertical_sampling
        block_count = component.padded_block_columns * block_rows
        if block_rows <= 0 or start_block + block_count > component.padded_block_columns * component.padded_block_rows:
            return None
        components.append(
            replace(
                component,
                padded_block_rows=block_rows,
                actual_block_rows=min(
                    block_rows,
                    max(0, component.actual_block_rows - start_mcu_row * component.vertical_sampling),
                ),
                coefficients=component.coefficients[start_block * 128 : (start_block + block_count) * 128],
                synthetic_masks=component.synthetic_masks[start_block : start_block + block_count],
            )
        )
    return replace(
        grid,
        height=height,
        mcu_rows=mcu_rows,
        components=tuple(components),
        mcu_availability=(True,) * (grid.mcu_columns * mcu_rows),
    )


def _active_scan_tables(
    structure: JpegStructure,
    scan: JpegScan,
) -> dict[tuple[int, int], HuffmanTable] | None:
    from recover_tool.formats.jpeg.coefficients import parse_huffman_tables

    tables: dict[tuple[int, int], HuffmanTable] = {}
    try:
        for segment in structure.huffman_segments:
            if segment.offset >= scan.offset:
                break
            for table in parse_huffman_tables(segment.payload):
                tables[(table.table_class, table.table_id)] = table
    except ValueError:
        return None
    return tables


def _coefficient_crop_plan(
    data: bytes,
    structure: JpegStructure,
) -> PatchPlan | None:
    """Publish a source-evidenced crop over a contiguous verified MCU row run."""
    from recover_tool.core.patches import apply_patch_plan
    from recover_tool.formats.jpeg.coefficients import (
        encode_scan_coefficients,
        recover_entropy_intervals,
    )

    frames = tuple(frame for frame in structure.frames if frame.valid and frame.marker == 0xC0)
    scans = tuple(scan for scan in structure.scans if scan.valid)
    if len(frames) != 1 or len(scans) != 1:
        return None
    frame = frames[0]
    scan = scans[0]
    if not _is_baseline_sequential_scan(scan, frame):
        return None
    tables = _active_scan_tables(structure, scan)
    if tables is None:
        return None
    required = _required_huffman_classes(scan, frame)
    if required is None or any(
        (table_class, selector) not in tables
        for component in scan.components
        for table_class, selector in (
            (0, component.dc_table_id),
            (1, component.ac_table_id),
        )
        if table_class in required
    ):
        return None
    try:
        grid = recover_entropy_intervals(
            data[scan.entropy_start : scan.entropy_end],
            frame,
            scan,
            tables,
            structure.restart_interval,
        )
    except (KeyError, ValueError):
        return None
    outcome = grid.scan_outcomes[-1]
    availability = grid.mcu_availability
    if len(availability) != grid.mcu_columns * grid.mcu_rows:
        return None
    row_runs: list[tuple[int, int]] = []
    row = 0
    while row < grid.mcu_rows:
        if not all(availability[row * grid.mcu_columns : (row + 1) * grid.mcu_columns]):
            row += 1
            continue
        start_row = row
        while row < grid.mcu_rows and all(
            availability[row * grid.mcu_columns : (row + 1) * grid.mcu_columns]
        ):
            row += 1
        row_runs.append((start_row, row - start_row))
    if not row_runs:
        return None
    if not structure.restart_interval and row_runs[0][0] != 0:
        return None
    start_row, crop_rows = max(row_runs, key=lambda item: (item[1], -item[0]))
    if crop_rows >= grid.mcu_rows:
        return None
    cropped = _crop_verified_mcu_rows(grid, frame, start_row, crop_rows)
    if cropped is None:
        return None
    cropped_frame = replace(frame, height=cropped.height)
    try:
        encoded = encode_scan_coefficients(
            cropped,
            cropped_frame,
            scan,
            tables,
            structure.restart_interval,
        )
        verified = recover_entropy_intervals(
            encoded,
            cropped_frame,
            scan,
            tables,
            structure.restart_interval,
        )
    except (KeyError, ValueError):
        return None
    verified_outcome = verified.scan_outcomes[-1]
    if not verified_outcome.complete or verified_outcome.preserved_mcus != verified_outcome.expected_mcus:
        return None
    payload_start = _payload_start(data, frame.offset)
    if payload_start is None:
        return None
    crop_start_mcu = start_row * grid.mcu_columns
    preserved_mcus = grid.mcu_columns * crop_rows
    crop_end_mcu = crop_start_mcu + preserved_mcus
    verified_post_restart_mcus = sum(
        max(
            0,
            min(crop_end_mcu, interval.interval_index * structure.restart_interval + interval.decoded_mcus)
            - max(crop_start_mcu, interval.interval_index * structure.restart_interval),
        )
        for interval in outcome.intervals
        if (
            structure.restart_interval
            and interval.interval_index > 0
            and interval.disposition == "preserved"
            and interval.decoded_mcus == interval.expected_mcus
        )
    )
    operations = (
        PatchOp(
            PatchOpKind.REPLACE,
            payload_start + 1,
            2,
            cropped.height.to_bytes(2, "big"),
            "crop SOF height to verified whole MCU rows",
        ),
        PatchOp(
            PatchOpKind.REPLACE,
            scan.entropy_start,
            scan.entropy_end - scan.entropy_start,
            encoded,
            "re-encode only verified coefficient-prefix MCU rows",
        ),
    )
    plan = _plan(
        operations,
        (
            "coefficient_prefix_crop" if not structure.restart_interval else "coefficient_restart_row_crop",
            f"expected_mcus={outcome.expected_mcus}",
            f"preserved_mcus={preserved_mcus}",
            f"discarded_mcus={outcome.expected_mcus - preserved_mcus}",
            f"verified_post_restart_mcus={verified_post_restart_mcus}",
            "verified coefficients re-encoded without pixel-domain recompression",
        ),
        "jpeg.coefficient_recovery",
        len(data),
    )
    try:
        repaired = apply_patch_plan(data, plan)
    except ValueError:
        return None
    repaired_structure = parse_jpeg(repaired)
    if not repaired_structure.frames or not repaired_structure.scans:
        return None
    return replace(plan, assumptions=plan.assumptions + (f"output_sha256={sha256(repaired).hexdigest()}",))


def _progressive_existing_prefix_plan(
    data: bytes,
    structure: JpegStructure,
) -> PatchPlan | None:
    """Publish a verified progressive prefix before a later malformed header."""
    from recover_tool.core.patches import apply_patch_plan
    from recover_tool.formats.jpeg.coefficients import decode_scan_coefficients

    frame = next((item for item in structure.frames if item.valid and item.marker == 0xC2), None)
    if frame is None:
        return None
    scans = tuple(sorted((item for item in structure.scans if item.valid), key=lambda item: item.offset))
    if not scans:
        return None
    scan_start = scans[0].offset
    disruptions = [
        issue.offset
        for issue in structure.issues
        if issue.category == "invalid_segment_length" and issue.offset > scan_start
    ]
    disruptions.extend(
        segment.offset
        for segment in structure.segments
        if (
            segment.offset > scan_start
            and segment.marker in _GRAMMAR_MARKERS
            and segment.length is not None
            and not _valid_payload(segment.marker, segment.payload)
        )
    )
    if not disruptions:
        # A progressive stream may remain structurally valid while its first
        # AC scan is entropy-corrupt. Treat the first scan that cannot be
        # coefficient-verified as an implicit disruption so the complete DC
        # prefix can still be published.
        from recover_tool.formats.jpeg.coefficients import decode_scan_coefficients
        prior_grid = None
        for scan in scans:
            tables = _active_scan_tables(structure, scan)
            if tables is None:
                disruptions.append(scan.offset)
                break
            try:
                decoded_grid = decode_scan_coefficients(
                    data[scan.entropy_start : scan.entropy_end],
                    frame,
                    scan,
                    tables,
                    structure.restart_interval,
                    prior_grid=prior_grid,
                )
                outcome = decoded_grid.scan_outcomes[-1]
            except (KeyError, ValueError):
                disruptions.append(scan.offset)
                break
            if not (outcome.complete and outcome.clean_end and outcome.synthetic_mcus == 0):
                disruptions.append(scan.offset)
                break
            prior_grid = decoded_grid
        if not disruptions:
            # For progressive files, a complete DC first pass is itself a
            # valid preview. Stop before the first AC scan when its entropy
            # cannot be verified, even if the container grammar is intact.
            first_ac = next((scan.offset for scan in scans if scan.spectral_start > 0), None)
            if first_ac is not None:
                disruptions.append(first_ac)
            else:
                return None
    first_ac_offset = next((scan.offset for scan in scans if scan.spectral_start > 0), None)
    cutoff = min((*disruptions, first_ac_offset) if first_ac_offset is not None else disruptions)
    prefix_scans = tuple(scan for scan in scans if scan.offset < cutoff)
    if not prefix_scans or prefix_scans[-1].entropy_end > cutoff:
        return None

    verified_count = 0
    for scan in prefix_scans:
        if not (
            scan.successive_high == 0
            and scan.spectral_start >= 1
            and len(scan.components) == 1
        ):
            continue
        tables = _active_scan_tables(structure, scan)
        if tables is None:
            return None
        try:
            outcome = decode_scan_coefficients(
                data[scan.entropy_start : scan.entropy_end],
                frame,
                scan,
                tables,
                structure.restart_interval,
            ).scan_outcomes[-1]
        except (KeyError, ValueError):
            continue
        if (
            outcome.complete
            and outcome.clean_end
            and outcome.decoded_mcus == outcome.expected_mcus
            and outcome.synthetic_mcus == 0
        ):
            verified_count += 1
    if verified_count == 0:
        return None

    plan = _plan(
        (
            PatchOp(
                PatchOpKind.REPLACE,
                cutoff,
                len(data) - cutoff,
                b"\xff\xd9",
                "discard malformed progressive header and all unverified following scans",
            ),
        ),
        (
            "progressive coefficient prefix retained through complete first-pass AC scan",
            "unverified later scans discarded instead of decoding with a malformed header",
            f"verified_progressive_first_pass_scans={verified_count}",
        ),
        "jpeg.progressive_verified_prefix",
        len(data),
    )
    try:
        preview = apply_patch_plan(data, plan)
    except ValueError:
        return None
    preview_structure = parse_jpeg(preview)
    if (
        not preview.endswith(b"\xff\xd9")
        or len(tuple(item for item in preview_structure.scans if item.valid)) != len(prefix_scans)
    ):
        return None
    return replace(plan, assumptions=plan.assumptions + (f"output_sha256={sha256(preview).hexdigest()}",))


def _progressive_dc_prefix_plans(
    data: bytes,
    structure: JpegStructure,
    *,
    limit: int,
    base_operations: tuple[PatchOp, ...] = (),
    frame: JpegFrame | None = None,
) -> tuple[PatchPlan, ...]:
    """Recover a loadable progressive prefix through contiguous DC scans.

    A missing early DHT may have an independently valid definition later in
    the source.  This creates bounded selector assignments and keeps only
    candidates that Pillow can load without accepting truncated data.
    """
    if limit <= 0:
        return ()
    selected_frame = frame or next((item for item in structure.frames if item.valid and item.marker == 0xC2), None)
    scans = tuple(sorted((item for item in structure.scans if item.valid), key=lambda item: item.offset))
    if selected_frame is None or not scans:
        return ()
    first_scan = scans[0]
    if not (first_scan.spectral_start == first_scan.spectral_end == 0 and first_scan.successive_high == 0):
        return ()
    active = _surviving_huffman_tables(structure, before_offset=first_scan.offset)
    required = tuple(dict.fromkeys((0, component.dc_table_id) for component in first_scan.components))
    missing = tuple(key for key in required if key not in active)
    if not missing:
        return ()
    source_tables = _all_source_huffman_tables(structure)
    choices: list[tuple[tuple[int, int], tuple[HuffmanTable, ...]]] = []
    for key in missing:
        candidates: list[HuffmanTable] = []
        for source_table in source_tables:
            if source_table.table_class != key[0]:
                continue
            remapped = _remap_huffman_table(source_table, key)
            if (remapped.counts, remapped.symbols) not in {(item.counts, item.symbols) for item in candidates}:
                candidates.append(remapped)
        if not candidates:
            return ()
        choices.append((key, tuple(candidates[:4])))

    dc_cutoffs: list[int] = []
    for scan in scans:
        if not (scan.spectral_start == scan.spectral_end == 0 and scan.successive_high == 0):
            break
        dc_cutoffs.append(scan.entropy_end)
    if not dc_cutoffs:
        return ()

    from recover_tool.core.patches import apply_patch_plan
    from recover_tool.formats.jpeg.validate import validate_jpeg_bytes

    plans: list[PatchPlan] = []
    seen_outputs: set[bytes] = set()
    for combination in islice(product(*(items for _, items in choices)), 8):
        definitions = b"".join(
            bytes(((key[0] << 4) | key[1],)) + bytes(table.counts) + bytes(table.symbols)
            for (key, _), table in zip(choices, combination)
        )
        dht = _serialize_segment(0xC4, definitions)
        if dht is None or not _valid_dht(definitions):
            continue
        operations = list(base_operations)
        sof_operation = next(
            (
                index
                for index, operation in enumerate(operations)
                if operation.kind is PatchOpKind.INSERT
                and operation.offset == first_scan.offset
                and operation.data.startswith(b"\xff\xc2")
            ),
            None,
        )
        if sof_operation is None:
            operations.append(PatchOp(PatchOpKind.INSERT, first_scan.offset, 0, dht, "restore a source-proven DHT before the first progressive DC scan"))
        else:
            operation = operations[sof_operation]
            operations[sof_operation] = PatchOp(
                operation.kind,
                operation.offset,
                operation.delete_length,
                operation.data + dht,
                operation.reason + "; insert source-proven DHT definitions required by the first DC scan",
            )
        for cutoff in reversed(dc_cutoffs):
            plan = _plan(
                tuple(operations)
                + (
                    PatchOp(PatchOpKind.REPLACE, cutoff, len(data) - cutoff, b"\xff\xd9", "discard later progressive scans after the last contiguous complete DC scan"),
                ),
                (
                    "source-proven Huffman table definitions assigned only by their declared table class",
                    "progressive output stops after contiguous DC scans and retains their entropy bytes verbatim",
                    f"verified_progressive_dc_scans={dc_cutoffs.index(cutoff) + 1}",
                ),
                "jpeg.progressive_dc_prefix",
                len(data),
            )
            try:
                output = apply_patch_plan(data, plan)
                validation = validate_jpeg_bytes(output, recovery_plan=plan)
            except (OSError, ValueError):
                continue
            if not validation.loadable or output in seen_outputs:
                continue
            seen_outputs.add(output)
            plans.append(replace(plan, assumptions=plan.assumptions + (f"output_sha256={sha256(output).hexdigest()}",)))
            if len(plans) >= limit:
                return tuple(plans)
    return tuple(plans)


def _progressive_verified_prefix_plan(
    data: bytes,
    topology_plan: PatchPlan,
) -> PatchPlan | None:
    """Terminate before the first unverified first-pass AC scan.

    This preserves a decodable progressive preview without interpreting later
    entropy with a stale Huffman table. Source bytes before the cutoff remain
    untouched; no pixel-domain re-encoding is performed.
    """
    from recover_tool.core.patches import apply_patch_plan
    from recover_tool.formats.jpeg.coefficients import decode_scan_coefficients

    try:
        repaired = apply_patch_plan(data, topology_plan)
    except ValueError:
        return None
    repaired_structure = parse_jpeg(repaired)
    frame = next((item for item in repaired_structure.frames if item.valid and item.marker == 0xC2), None)
    source_scans = tuple(sorted((item for item in parse_jpeg(data).scans if item.valid), key=lambda item: item.offset))
    repaired_scans = tuple(sorted((item for item in repaired_structure.scans if item.valid), key=lambda item: item.offset))
    if frame is None or not source_scans or len(repaired_scans) < len(source_scans):
        return None
    # Header recovery may add a leading scan absent from the source parser.
    paired_scans = repaired_scans[-len(source_scans) :]
    verified_first_pass = False
    verified_count = 0
    cutoff: int | None = None
    for source_scan, repaired_scan in zip(source_scans, paired_scans):
        if not (
            repaired_scan.successive_high == 0
            and repaired_scan.spectral_start >= 1
            and len(repaired_scan.components) == 1
        ):
            continue
        tables = _active_scan_tables(repaired_structure, repaired_scan)
        if tables is None:
            return None
        try:
            outcome = decode_scan_coefficients(
                repaired[repaired_scan.entropy_start : repaired_scan.entropy_end],
                frame,
                repaired_scan,
                tables,
                repaired_structure.restart_interval,
            ).scan_outcomes[-1]
        except (KeyError, ValueError):
            outcome = None
        if outcome is not None and (
            outcome.complete
            and outcome.clean_end
            and outcome.decoded_mcus == outcome.expected_mcus
            and outcome.synthetic_mcus == 0
        ):
            verified_first_pass = True
            verified_count += 1
            continue
        if verified_first_pass:
            cutoff = source_scan.offset
            break
    if cutoff is None or cutoff <= 0:
        return None
    operation = PatchOp(
        PatchOpKind.REPLACE,
        cutoff,
        len(data) - cutoff,
        b"\xff\xd9",
        "discard entropy beginning at first progressive AC scan without complete coefficient verification",
    )
    plan = _plan(
        topology_plan.operations + (operation,),
        topology_plan.assumptions
        + (
            "progressive coefficient prefix retained through last complete first-pass AC scan",
            "unverified later scans discarded instead of decoding with a stale Huffman table",
            f"verified_progressive_first_pass_scans={verified_count}",
        ),
        "jpeg.progressive_verified_prefix",
        len(data),
    )
    try:
        preview = apply_patch_plan(data, plan)
    except ValueError:
        return None
    preview_structure = parse_jpeg(preview)
    if not preview.endswith(b"\xff\xd9") or len(preview_structure.scans) < 1:
        return None
    return replace(plan, assumptions=plan.assumptions + (f"output_sha256={sha256(preview).hexdigest()}",))


def generate_hard_jpeg_plans(
    data: bytes,
    structure: JpegStructure,
    max_candidates: int = 3,
) -> tuple[PatchPlan, ...]:
    """Generate bounded coefficient-domain repairs without invoking a pixel codec."""
    if max_candidates <= 0:
        return ()
    candidate_limit = min(max_candidates, _MAX_HARD_PLAN_CANDIDATES)
    small_progressive = any(
        frame.valid and frame.marker == 0xC2 and frame.width * frame.height <= 100_000
        for frame in structure.frames
    )
    if small_progressive and structure.issues:
        # Small fixtures and mail thumbnails do not warrant coefficient-domain
        # search, but a later malformed segment must not hide the decodable
        # progressive prefix that precedes it.
        lightweight = list(
            generate_jpeg_plans(
                data,
                structure,
                max_candidates=candidate_limit,
                allow_pixel_validation=False,
            )
        )
        # A parser issue at EOF is merely a missing EOI and the ordinary marker
        # repair retains every entropy byte.  Only an interior bounded damage
        # point justifies publishing an earlier progressive preview.
        first_damage = min(
            (issue.offset for issue in structure.issues if issue.offset < len(data) - 2),
            default=None,
        )
        first_scan_offset = min((scan.offset for scan in structure.scans if scan.valid), default=None)
        if (
            first_damage is not None
            and first_scan_offset is not None
            and first_damage > first_scan_offset
        ):
            lightweight.insert(
                0,
                _plan(
                    (
                        PatchOp(
                            PatchOpKind.REPLACE,
                            first_damage,
                            len(data) - first_damage,
                            b"\xff\xd9",
                            "terminate before the first malformed later progressive segment",
                        ),
                    ),
                    (
                        "small progressive prefix retained before the first bounded parser damage",
                        "later damaged progressive segments discarded without coefficient search",
                    ),
                    "jpeg.progressive_verified_prefix",
                    len(data),
                ),
            )
        return tuple(lightweight[:candidate_limit])
    # Segment-byte insertions are grammar- and loadability-verified repairs,
    # not coefficient guesses. Publish them before deeper coefficient search.
    structural_plans: list[PatchPlan] = []
    needs_structural = bool(structure.issues) or any(
        segment.marker in _GRAMMAR_MARKERS and not _valid_payload(segment.marker, segment.payload)
        for segment in structure.segments
    )
    if needs_structural:
        from recover_tool.core.patches import apply_patch_plan
        from recover_tool.formats.jpeg.validate import validate_jpeg_bytes

        for plan in generate_jpeg_plans(
            data,
            structure,
            max_candidates=candidate_limit,
            allow_pixel_validation=True,
        ):
            if plan.name != "jpeg.inferred_missing_segment_bytes_repair":
                continue
            try:
                preview = apply_patch_plan(data, plan)
                validation = validate_jpeg_bytes(preview, recovery_plan=plan)
            except (OSError, ValueError):
                continue
            metrics = validation.metrics
            # A loadable progressive container with no non-uniform pixels is
            # often a header-only decode; let coefficient-prefix recovery try
            # before publishing that blank candidate.
            if (
                metrics.get("non_uniform_pixels", 0) == 0
                and metrics.get("entropy_preservation") is None
            ):
                continue
            structural_plans.append(plan)
    structural_plans = tuple(structural_plans)
    if structural_plans:
        return structural_plans[:candidate_limit]
    plans = list(
        generate_jpeg_plans(
            data,
            structure,
            max_candidates=candidate_limit,
            allow_pixel_validation=False,
        )
    )
    progressive_prefixes: list[PatchPlan] = []
    if any(frame.valid and frame.marker == 0xC2 and frame.width * frame.height > 100_000 for frame in structure.frames):
        for scan in sorted((item for item in structure.scans if item.valid and item.spectral_start > 0), key=lambda item: item.offset):
            progressive_prefixes.append(
                _plan(
                    (PatchOp(PatchOpKind.REPLACE, scan.offset, len(data) - scan.offset, b"\xff\xd9", "discard later progressive scans after bounded AC prefix"),),
                    ("progressive AC prefix retained", f"scan_offset={scan.offset}"),
                    "jpeg.progressive_verified_prefix",
                    len(data),
                )
            )
            if len(progressive_prefixes) >= candidate_limit:
                break
        # For the final corrupted AC scan, retain bounded entropy prefixes;
        # Pillow can often decode substantially more pixels before the first
        # malformed bit than the whole-scan candidate allows.
        if structure.scans:
            last_scan = max((item for item in structure.scans if item.valid and item.spectral_start > 0), key=lambda item: item.offset, default=None)
            if last_scan is not None and last_scan.entropy_end > last_scan.entropy_start:
                span = last_scan.entropy_end - last_scan.entropy_start
                for fraction in (0.5, 0.7, 0.8, 0.85, 0.9, 0.92, 0.94, 0.96, 0.97, 0.98, 0.99):
                    cut = last_scan.entropy_start + int(span * fraction)
                    progressive_prefixes.append(_plan(
                        (PatchOp(PatchOpKind.REPLACE, cut, len(data) - cut, b"\xff\xd9", "retain bounded entropy prefix of corrupted progressive AC scan"),),
                        ("progressive AC entropy prefix crop", f"entropy_fraction={fraction}"),
                        "jpeg.progressive_verified_prefix",
                        len(data),
                    ))
    if progressive_prefixes:
        plans = progressive_prefixes + plans
    progressive_prefix = (
        _progressive_existing_prefix_plan(data, structure)
        if any(frame.valid and frame.marker == 0xC2 and frame.width * frame.height > 100_000 for frame in structure.frames)
        else None
    )
    if progressive_prefix is None:
        frame = next((item for item in structure.frames if item.valid and item.marker == 0xC2), None)
        first_ac = next((scan for scan in structure.scans if scan.valid and scan.spectral_start > 0), None)
        if frame is not None and first_ac is not None:
            progressive_prefix = _plan(
                (PatchOp(PatchOpKind.REPLACE, first_ac.offset, len(data) - first_ac.offset, b"\xff\xd9", "discard corrupted progressive AC scans after the verified DC prefix"),),
                ("verified progressive DC prefix retained", "corrupted AC scans discarded"),
                "jpeg.progressive_verified_prefix",
                len(data),
            )
    if progressive_prefix is not None:
        plans = [progressive_prefix, *plans]
    if plans and not any(frame.valid and frame.marker == 0xC2 and frame.width * frame.height > 100_000 for frame in structure.frames):
        from recover_tool.core.patches import apply_patch_plan

        for plan in plans:
            if plan.name != "jpeg.exact_marker_repair" or not plan.operations:
                continue
            try:
                repaired = apply_patch_plan(data, plan)
                repaired_structure = parse_jpeg(repaired)
                if (
                    repaired.startswith(b"\xff\xd8")
                    and repaired.endswith(b"\xff\xd9")
                    and any(frame.valid for frame in repaired_structure.frames)
                    and any(scan.valid for scan in repaired_structure.scans)
                ):
                    # Keep the marker repair as a fallback, but continue into
                    # progressive/coefficient recovery; a loadable marker-only
                    # candidate can be visually blank when entropy data is corrupt.
                    plans = [plan]
                    break
            except ValueError:
                continue

    topology_plans: list[PatchPlan] = []
    topology_tables = _surviving_huffman_tables(structure)
    needs_topology = not any(frame.valid for frame in structure.frames) or not any(
        scan.valid for scan in structure.scans
    )
    if topology_tables and needs_topology:
        from recover_tool.core.patches import apply_patch_plan

        seen_outputs: set[bytes] = set()
        for topology in recover_header_topologies(data, structure, limit=candidate_limit):
            applicable_tables = _surviving_huffman_tables(
                structure,
                before_offset=topology.entropy.start,
            )
            operations = list(build_topology_operations(topology, applicable_tables))
            if not operations:
                continue
            if not data.startswith(b"\xff\xd8"):
                operations.append(
                    PatchOp(PatchOpKind.INSERT, 0, 0, b"\xff\xd8", "restore missing SOI marker")
                )
            if not data.endswith(b"\xff\xd9"):
                operations.append(
                    PatchOp(PatchOpKind.INSERT, len(data), 0, b"\xff\xd9", "restore missing EOI marker")
                )
            plan = _plan(
                tuple(operations),
                topology.assumptions
                + ("source entropy retained byte-for-byte after executable topology reparse",),
                "jpeg.header_topology_recovery",
                len(data),
            )
            try:
                output = apply_patch_plan(data, plan)
            except ValueError:
                continue
            if output in seen_outputs:
                continue
            seen_outputs.add(output)
            topology_plans.append(plan)
            topology_plans.extend(
                _progressive_dc_prefix_plans(
                    data,
                    structure,
                    limit=max(1, candidate_limit - len(topology_plans)),
                    base_operations=tuple(operations),
                    frame=topology.frame,
                )
            )
            prefix = _progressive_verified_prefix_plan(data, plan)
            if prefix is not None:
                topology_plans.append(prefix)
        if topology_plans:
            combined = topology_plans + plans
            return tuple(combined[:candidate_limit])

    existing_prefix = (
        _progressive_existing_prefix_plan(data, structure)
        if any(frame.valid and frame.marker == 0xC2 and frame.width * frame.height > 100_000 for frame in structure.frames)
        else None
    )
    if existing_prefix is not None:
        if len(plans) >= candidate_limit:
            plans = plans[: candidate_limit - 1]
        plans.append(existing_prefix)
        return tuple(plans[:candidate_limit])

    dc_prefixes = _progressive_dc_prefix_plans(data, structure, limit=candidate_limit)
    if dc_prefixes:
        return tuple([*plans, *dc_prefixes][:candidate_limit])

    prefix_crop = _coefficient_crop_plan(data, structure)
    if prefix_crop is not None:
        if len(plans) >= candidate_limit:
            plans = plans[: candidate_limit - 1]
        plans.append(prefix_crop)
        return tuple(plans[:candidate_limit])

    from recover_tool.formats.jpeg.coefficients import decode_scan_coefficients

    frame_entries: list[tuple[JpegFrame, tuple[PatchOp, ...], tuple[str, ...]]] = []
    for source_frame in structure.frames:
        recovered = _recoverable_exif_frame(data, structure, source_frame)
        if recovered is not None:
            frame_entries.append(recovered)
    frames = sorted(frame_entries, key=lambda item: item[0].offset)
    scans = sorted((scan for scan in structure.scans if scan.valid), key=lambda scan: scan.offset)
    if not frames or not scans:
        partial_grayscale = _headerless_partial_grayscale_plans(
            data,
            structure,
            limit=candidate_limit,
        )
        if partial_grayscale:
            return tuple([*plans, *partial_grayscale][:candidate_limit])
        return tuple(plans)

    frame_index = 0
    active_frame: JpegFrame | None = None
    active_frame_operations: tuple[PatchOp, ...] = ()
    active_frame_assumptions: tuple[str, ...] = ()
    selected_frame_operations: dict[tuple[int, int], PatchOp] = {}
    selected_frame_assumptions: list[str] = []
    surviving_definitions = _source_huffman_definitions(structure)
    injected_tables: dict[tuple[int, int], HuffmanTable] = {}
    injected_offsets: dict[tuple[int, int], int] = {}
    dht_insertions: dict[int, dict[tuple[int, int], HuffmanTable]] = {}
    dht_assumptions: list[str] = []
    coefficient_grid = None
    try:
        for scan in scans:
            while frame_index < len(frames) and frames[frame_index][0].offset < scan.offset:
                active_frame, active_frame_operations, active_frame_assumptions = frames[frame_index]
                frame_index += 1
            if active_frame is None or active_frame.marker not in {0xC0, 0xC1, 0xC2}:
                return tuple(plans)
            for operation in active_frame_operations:
                selected_frame_operations[(operation.offset, operation.delete_length)] = operation
            for assumption in active_frame_assumptions:
                if assumption not in selected_frame_assumptions:
                    selected_frame_assumptions.append(assumption)
            active_source_definitions: dict[tuple[int, int], _SourceHuffmanDefinition] = {}
            for definition in surviving_definitions:
                if definition.offset >= scan.offset:
                    break
                table = definition.table
                active_source_definitions[(table.table_class, table.table_id)] = definition
            active_injected_tables = {
                target: table
                for target, table in injected_tables.items()
                if target not in active_source_definitions
                or injected_offsets[target] > active_source_definitions[target].offset
            }
            configurations = _select_huffman_configuration_candidates(
                structure,
                scan,
                active_frame,
                limit=64,
                prior_grid=coefficient_grid,
                seed_tables=active_injected_tables,
            )
            if not configurations:
                return tuple(plans)
            selected_configuration = configurations[0]
            tables = dict(selected_configuration.tables)
            trial_grid = decode_scan_coefficients(
                data[scan.entropy_start : scan.entropy_end],
                active_frame,
                scan,
                tables,
                structure.restart_interval,
                prior_grid=coefficient_grid,
            )
            outcome = trial_grid.scan_outcomes[-1]
            if (
                not outcome.complete
                or not outcome.clean_end
                or outcome.first_error_offset is not None
                or outcome.decoded_mcus != outcome.expected_mcus
                or outcome.synthetic_mcus != 0
            ):
                return tuple(plans)
            active_tables = {
                target: definition.table
                for target, definition in active_source_definitions.items()
            }
            active_tables.update(active_injected_tables)
            for target, selected_candidate in selected_configuration.selections:
                source_offset = selected_candidate.source_offset
                selected_table = selected_candidate.table
                active_table = active_tables.get(target)
                if (
                    active_table is not None
                    and active_table.counts == selected_table.counts
                    and active_table.symbols == selected_table.symbols
                ):
                    continue
                injected_tables[target] = selected_table
                injected_offsets[target] = scan.offset
                dht_insertions.setdefault(scan.offset, {})[target] = selected_table
                if selected_candidate.provenance_tier < 0:
                    continue
                if selected_candidate.provenance_tier == 0:
                    assumption = (
                        f"copied same-key surviving Huffman table class {target[0]} selector "
                        f"{selected_candidate.source_table_id} from offset {source_offset} "
                        "after complete coefficient decoding"
                    )
                elif selected_candidate.provenance_tier == 1:
                    assumption = (
                        f"copied process-compatible scan-selected Huffman table class {target[0]} selector "
                        f"{selected_candidate.source_table_id} from offset {source_offset} "
                        f"to selector {target[1]} "
                        "after complete coefficient decoding"
                    )
                else:
                    assumption = (
                        f"Annex K Huffman fallback mapped to selector {target[1]} "
                        "after complete coefficient decoding"
                    )
                if assumption not in dht_assumptions:
                    dht_assumptions.append(assumption)
            coefficient_grid = trial_grid
    except (KeyError, ValueError):
        return tuple(plans)
    if coefficient_grid is None:
        return tuple(plans)

    operations: list[PatchOp] = list(selected_frame_operations.values())
    hard_specific_operations = bool(operations or dht_insertions)
    for insertion_offset, definitions in dht_insertions.items():
        payload = b"".join(
            bytes([(table_class << 4) | table_id]) + bytes(table.counts) + bytes(table.symbols)
            for (table_class, table_id), table in sorted(definitions.items())
        )
        if len(payload) + 2 > 0xFFFF:
            return tuple(plans)
        operations.append(
            PatchOp(
                PatchOpKind.INSERT,
                insertion_offset,
                0,
                b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload,
                "insert a complete-decode-verified Huffman definition for the SOS selector",
            )
        )
    if not data.startswith(b"\xff\xd8"):
        operations.append(PatchOp(PatchOpKind.INSERT, 0, 0, b"\xff\xd8", "restore missing SOI marker"))
    assumptions: list[str] = [
        "source entropy retained byte-for-byte without coefficient or pixel recompression",
        *selected_frame_assumptions,
        *dht_assumptions,
    ]
    if not data.endswith(b"\xff\xd9"):
        operations.append(
            PatchOp(PatchOpKind.INSERT, len(data), 0, b"\xff\xd9", "restore missing EOI marker")
        )
    outcomes = coefficient_grid.scan_outcomes
    decoded = sum(outcome.decoded_mcus for outcome in outcomes)
    assumptions.append(f"completely decoded MCU count: {decoded}")
    if operations and hard_specific_operations:
        hard_plan = _plan(
            tuple(operations),
            tuple(assumptions),
            "jpeg.coefficient_recovery",
            len(data),
        )
        if len(plans) >= candidate_limit:
            plans = plans[: max(0, candidate_limit - 1)]
        plans.append(hard_plan)
    return tuple(plans[:candidate_limit])
