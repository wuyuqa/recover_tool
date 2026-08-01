from __future__ import annotations

from collections.abc import Iterable

from recover_tool.core.model import DamageIssue, DamagePrecision, Evidence, FileType, PatchOp, PatchOpKind, PatchPlan
from recover_tool.formats.jpeg.model import JpegScan, JpegStructure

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
        offset += 1 + 64 * (precision + 1)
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
        symbol_count = sum(payload[offset + 1 : offset + 17])
        if symbol_count == 0 or offset + 17 + symbol_count > len(payload):
            return False
        offset += 17 + symbol_count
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
    return spectral_start <= spectral_end <= 63 and approximation >> 4 <= 13 and approximation & 0x0F <= 13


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


def _future_marker_is_plausible(source: bytes, marker_offset: int) -> bool:
    if marker_offset + 2 > len(source) or source[marker_offset] != 0xFF:
        return False
    marker = source[marker_offset + 1]
    if marker not in _LEGAL_MARKERS:
        return False
    if marker in {0xD8, 0xD9, 0x01, *range(0xD0, 0xD8)}:
        return True
    if marker_offset + 4 > len(source):
        return False
    length = int.from_bytes(source[marker_offset + 2 : marker_offset + 4], "big")
    end_offset = marker_offset + 2 + length
    if length < 2 or end_offset > len(source):
        return False
    payload = source[marker_offset + 4 : end_offset]
    return _valid_payload(marker, payload) or marker in {*range(0xE0, 0xF0), 0xCC, 0xDC, 0xDE, 0xDF, 0xFE}


def _candidate_marker_offsets(source: bytes, start: int, end: int) -> Iterable[int]:
    offset = source.find(b"\xff", start, end)
    while offset >= 0:
        if _future_marker_is_plausible(source, offset):
            yield offset
        offset = source.find(b"\xff", offset + 1, end)


def _declared_length(source: bytes, marker_offset: int) -> int | None:
    if marker_offset < 0 or marker_offset + 4 > len(source) or source[marker_offset] != 0xFF:
        return None
    return int.from_bytes(source[marker_offset + 2 : marker_offset + 4], "big")


def _length_mismatch_candidates(source: bytes, structure: JpegStructure) -> tuple[tuple[int, int], ...]:
    candidates: list[tuple[int, int]] = []
    for segment in structure.segments:
        if segment.length is None or segment.marker not in _GRAMMAR_MARKERS:
            continue
        payload_start = segment.offset + 4
        for next_offset in _candidate_marker_offsets(source, payload_start, segment.end_offset):
            payload = source[payload_start:next_offset]
            if _valid_payload(segment.marker, payload):
                candidates.append((segment.offset, next_offset))
    for parser_issue in structure.issues:
        if parser_issue.category != "invalid_segment_length":
            continue
        marker_offset = parser_issue.offset
        if marker_offset + 2 >= len(source):
            continue
        marker = source[marker_offset + 1]
        if marker not in _GRAMMAR_MARKERS:
            continue
        payload_start = marker_offset + 4
        if payload_start > len(source):
            continue
        next_offset = parser_issue.end_offset
        if _future_marker_is_plausible(source, next_offset) and _valid_payload(
            marker, source[payload_start:next_offset]
        ):
            candidates.append((marker_offset, next_offset))
    return tuple(sorted(set(candidates)))


def _bounded_length_issues(source: bytes, structure: JpegStructure) -> list[DamageIssue]:
    issues: list[DamageIssue] = []
    for parser_issue in structure.issues:
        if parser_issue.category != "invalid_segment_length":
            continue
        declared_length = _declared_length(source, parser_issue.offset)
        if declared_length is not None and declared_length < 2:
            issues.append(
                _issue(
                    parser_issue.offset + 2,
                    parser_issue.offset + 4,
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
    for marker_offset, next_offset in _length_mismatch_candidates(source, structure):
        issues.append(
            _issue(
                marker_offset,
                next_offset,
                DamagePrecision.BOUNDED,
                "jpeg.segment_length_mismatch",
                "declared marker length overlaps the next grammar-valid marker",
                ("replace_inferred_length",),
            )
        )
    for segment in structure.segments:
        if segment.marker not in _GRAMMAR_MARKERS or segment.length is None:
            continue
        payload_start = segment.offset + 4
        inner_markers = tuple(_candidate_marker_offsets(source, payload_start, segment.end_offset))
        if inner_markers:
            issues.append(
                _issue(
                    segment.offset,
                    inner_markers[0],
                    DamagePrecision.BOUNDED,
                    "jpeg.segment_length_mismatch",
                    "marker appears inside a malformed declared payload; the missing byte range is not knowable exactly",
                    ("inspect_segment_payload",),
                )
            )
    return issues


def _table_reference_issues(structure: JpegStructure) -> list[DamageIssue]:
    issues: list[DamageIssue] = []
    quantization_ids = {
        table_id for segment in structure.quantization_segments for table_id in _dqt_table_ids(segment.payload)
    }
    for frame in structure.frames:
        if not frame.valid:
            continue
        for index, component in enumerate(frame.components):
            if component.quantization_table_id not in quantization_ids:
                issues.append(
                    _issue(
                        frame.offset + 12 + index * 3,
                        frame.offset + 13 + index * 3,
                        DamagePrecision.EXACT,
                        "jpeg.missing_quantization_table_reference",
                        "frame component references a missing quantization table",
                        ("supply_existing_table_only",),
                    )
                )

    huffman_ids = {
        table_id for segment in structure.huffman_segments for table_id in _dht_table_ids(segment.payload)
    }
    for scan in structure.scans:
        if not scan.valid:
            continue
        if scan.frame_marker == 0xC2:
            required_classes = (0,) if scan.spectral_start == 0 else (1,)
        else:
            required_classes = (0, 1)
        for index, component in enumerate(scan.components):
            selector_offset = scan.offset + 6 + index * 2
            references = {
                0: (component.dc_table_id, "dc"),
                1: (component.ac_table_id, "ac"),
            }
            for table_class in required_classes:
                table_id, label = references[table_class]
                if (table_class, table_id) not in huffman_ids:
                    issues.append(
                        _issue(
                            selector_offset,
                            selector_offset + 1,
                            DamagePrecision.EXACT,
                            "jpeg.missing_huffman_table_reference",
                            f"scan component references a missing {label} Huffman table",
                            ("supply_existing_table_only",),
                        )
                    )
    return issues


def _scan_selector_issues(scans: tuple[JpegScan, ...]) -> list[DamageIssue]:
    issues: list[DamageIssue] = []
    for scan in scans:
        if not scan.frame_component_ids:
            continue
        for index, component in enumerate(scan.components):
            if component.component_id not in scan.frame_component_ids:
                offset = scan.offset + 5 + index * 2
                issues.append(
                    _issue(
                        offset,
                        offset + 1,
                        DamagePrecision.EXACT,
                        "jpeg.invalid_sos_component_selector",
                        "scan references a component absent from its active frame",
                        ("retain_original_component_selectors",),
                    )
                )
    return issues


def diagnose_jpeg(data: bytes, structure: JpegStructure) -> tuple[DamageIssue, ...]:
    """Diagnose JPEG damage from immutable parser records without mutating source bytes."""
    source = data
    issues: list[DamageIssue] = list(structure.issues)
    if not source.startswith(b"\xff\xd8"):
        issues.append(
            _issue(0, 0, DamagePrecision.EXACT, "jpeg.missing_soi", "SOI marker is absent at the source start", ("insert_soi",))
        )
    if not source.endswith(b"\xff\xd9"):
        issues.append(
            _issue(len(source), len(source), DamagePrecision.EXACT, "jpeg.missing_eoi", "EOI marker is absent", ("append_eoi",))
        )
    issues.extend(_bounded_length_issues(source, structure))
    issues.extend(_table_reference_issues(structure))
    issues.extend(_scan_selector_issues(structure.scans))
    unique = {(issue.offset, issue.end_offset, issue.precision, issue.category): issue for issue in issues}
    return tuple(sorted(unique.values(), key=lambda issue: (issue.offset, issue.end_offset, issue.category, issue.precision.value)))


def _plan(
    operations: tuple[PatchOp, ...],
    assumptions: tuple[str, ...],
    name: str,
    source_length: int,
) -> PatchPlan:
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
    for marker_offset, next_offset in _length_mismatch_candidates(source, structure):
        corrected_length = next_offset - (marker_offset + 2)
        if not (2 <= corrected_length <= 0xFFFF):
            continue
        operation = PatchOp(
            PatchOpKind.REPLACE,
            marker_offset + 2,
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
