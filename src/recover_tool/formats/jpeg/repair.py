from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from recover_tool.core.model import DamageIssue, DamagePrecision, Evidence, FileType, PatchOp, PatchOpKind, PatchPlan
from recover_tool.formats.jpeg.model import JpegFrame, JpegScan, JpegStructure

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
_MAX_MARKER_HITS = 256
_MAX_DIAGNOSTIC_ISSUES = 64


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
            if table_class == 0:
                if symbol > 15:
                    return False
            elif symbol not in (0x00, 0xF0) and not (1 <= (symbol & 0x0F) <= 14):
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
        for next_offset in _candidate_marker_offsets(source, payload_start, segment.end_offset, budget):
            candidate = (segment.offset, next_offset)
            if candidate in seen or not _valid_payload(marker, source[payload_start:next_offset]):
                continue
            seen.add(candidate)
            candidates.append(candidate)
            break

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
            return (0,)
        if progressive_ac:
            return (1,)
        return None
    if frame.marker in {0xC0, 0xC1}:
        return (0, 1) if sequential else None
    if frame.marker == 0xC2:
        if progressive_dc:
            return (0,)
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
    issues.extend(_table_reference_issues(source, structure, remaining()))
    issues.extend(_scan_selector_issues(source, structure, remaining()))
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


def generate_jpeg_plans(data: bytes, structure: JpegStructure, max_candidates: int = 3) -> tuple[PatchPlan, ...]:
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
