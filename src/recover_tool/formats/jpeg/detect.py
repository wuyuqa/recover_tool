from __future__ import annotations

from recover_tool.core.model import Evidence, FileType, FormatEvidence, PatchPlan
from recover_tool.formats.jpeg.evidence import profile_jpeg_evidence
from recover_tool.formats.jpeg.model import JpegSegment, JpegStructure
from recover_tool.formats.jpeg.parse import parse_jpeg


def _valid_dqt(segment: JpegSegment) -> bool:
    offset = 0
    payload = segment.payload
    tables = 0
    while offset < len(payload):
        selector = payload[offset]
        precision = selector >> 4
        table_id = selector & 0x0F
        if precision not in (0, 1) or table_id > 3:
            return False
        table_length = 64 * (precision + 1)
        offset += 1 + table_length
        tables += 1
    return tables > 0 and offset == len(payload)


def _valid_dht(segment: JpegSegment) -> bool:
    offset = 0
    payload = segment.payload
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


def _has_app_identifier(segment: JpegSegment) -> bool:
    return segment.marker in range(0xE0, 0xF0) and segment.payload.startswith(
        (b"JFIF\x00", b"Exif\x00\x00", b"ICC_PROFILE\x00")
    )


def _ooxml_local_entry_names(data: bytes) -> tuple[bytes, ...]:
    """Return bounded OOXML ZIP local-entry names surviving in damaged bytes."""
    names: list[bytes] = []
    offset = 0
    while len(names) < 32:
        marker = data.find(b"PK\x03\x04", offset)
        if marker < 0 or marker + 30 > len(data):
            break
        name_length = int.from_bytes(data[marker + 26 : marker + 28], "little")
        extra_length = int.from_bytes(data[marker + 28 : marker + 30], "little")
        name_start = marker + 30
        name_end = name_start + name_length
        if 0 < name_length <= 512 and name_end + extra_length <= len(data):
            name = data[name_start:name_end]
            if name.startswith(b"xl/"):
                names.append(name)
        offset = marker + 4
    return tuple(names)


def _validated_deleted_length_field_repair(data: bytes, structure: JpegStructure) -> tuple[PatchPlan, int] | None:
    """Return one grammar- and codec-verified header-field insertion repair.

    A few deleted two-byte segment lengths desynchronise the lightweight
    parser, hiding intact SOF/SOS/DHT data.  This deliberately calls the
    bounded structural planner only for a JFIF/Exif source with SOI/EOI and
    multiple JPEG grammar markers in its header region.  No entropy byte or
    pixel is inferred: the candidate must be reconstructed solely by segment
    grammar and load strictly as a JPEG.
    """
    if (
        not data.startswith(b"\xff\xd8")
        or not data.endswith(b"\xff\xd9")
        or any(frame.valid for frame in structure.frames)
        and any(scan.valid for scan in structure.scans)
    ):
        return None
    header = data[: min(len(data), 64 * 1024)]
    marker_count = sum(
        header.count(b"\xff" + bytes([marker]))
        for marker in (0xDB, 0xC4, 0xC0, 0xC1, 0xC2, 0xDA)
    )
    if marker_count < 4:
        return None
    if not any(_has_app_identifier(segment) for segment in structure.segments):
        return None

    from recover_tool.core.patches import apply_patch_plan
    from recover_tool.formats.jpeg.repair import generate_jpeg_plans
    from recover_tool.formats.jpeg.validate import validate_jpeg_bytes

    for plan in generate_jpeg_plans(data, structure, max_candidates=1):
        if plan.name != "jpeg.inferred_missing_segment_bytes_repair" or not plan.operations:
            continue
        try:
            repaired = apply_patch_plan(data, plan)
        except ValueError:
            continue
        repaired_structure = parse_jpeg(repaired)
        if not (
            any(frame.valid for frame in repaired_structure.frames)
            and any(scan.valid for scan in repaired_structure.scans)
            and validate_jpeg_bytes(repaired).loadable
        ):
            continue
        return plan, len(plan.operations)
    return None


def detect_jpeg(data: bytes) -> FormatEvidence:
    """Score JPEG signatures solely from internally coherent byte structure."""
    structure = parse_jpeg(data)
    profile = profile_jpeg_evidence(data, structure)
    evidence: list[Evidence] = []
    conflicts: list[Evidence] = []
    segments = structure.segments

    def award(code: str, weight: float, offset: int | None, detail: str) -> None:
        evidence.append(Evidence(code, weight, offset, detail))

    def conflict(code: str, weight: float, offset: int | None, detail: str) -> None:
        conflicts.append(Evidence(code, weight, offset, detail))

    app_segment = next((segment for segment in segments if _has_app_identifier(segment)), None)
    if app_segment is not None:
        award("jpeg.app_identifier", 0.10, app_segment.offset, "recognized APP identifier")

    dqt_segment = next((segment for segment in segments if segment.marker == 0xDB and _valid_dqt(segment)), None)
    if dqt_segment is not None:
        award("jpeg.dqt", 0.20, dqt_segment.offset, "valid quantization table payload")

    valid_frame = next((frame for frame in structure.frames if frame.valid), None)
    if valid_frame is not None:
        award("jpeg.sof", 0.20, valid_frame.offset, "valid frame dimensions and components")
    invalid_frame = next((frame for frame in structure.frames if not frame.valid), None)
    if invalid_frame is not None:
        conflict("jpeg.invalid_sof", -0.25, invalid_frame.offset, "invalid frame dimensions or components")

    dht_segment = next((segment for segment in segments if segment.marker == 0xC4 and _valid_dht(segment)), None)
    if dht_segment is not None:
        award("jpeg.dht", 0.15, dht_segment.offset, "valid Huffman table payload")

    valid_scan = next((scan for scan in structure.scans if scan.valid), None)
    if valid_scan is not None:
        award("jpeg.sos", 0.20, valid_scan.offset, "valid scan component selectors")
    incoherent_scan = next(
        (
            scan
            for scan in structure.scans
            if scan.valid
            and scan.frame_marker is not None
            and set(scan.component_ids) - set(scan.frame_component_ids)
        ),
        None,
    )
    if incoherent_scan is not None:
        conflict(
            "jpeg.sos_missing_component",
            -0.20,
            incoherent_scan.offset,
            "scan references components absent from its frame",
        )

    entropy_pair = next(
        (
            (scan, event)
            for scan in structure.scans
            if scan.valid
            for event in structure.entropy_events
            if event.kind in {"stuffed", "restart", "end"}
            and scan.entropy_start <= event.offset <= scan.entropy_end
        ),
        None,
    )
    if entropy_pair is not None:
        _, entropy_event = entropy_pair
        award("jpeg.entropy", 0.20, entropy_event.offset, "coherent entropy escaping, restart, or end marker")

    eoi_segment = next((segment for segment in segments if segment.marker == 0xD9), None)
    if eoi_segment is not None:
        award("jpeg.eoi", 0.05, eoi_segment.offset, "end of image marker")

    marker_anchors = sum(
        item is not None
        for item in (app_segment, dqt_segment, dht_segment, valid_frame, valid_scan, eoi_segment)
    )
    if marker_anchors >= 3 and (dqt_segment is not None or dht_segment is not None):
        award(
            "jpeg.correlated_marker_topology",
            0.35,
            next(
                segment.offset
                for segment in segments
                if segment is dqt_segment or segment is dht_segment
            ),
            "multiple format-specific markers form a coherent JPEG topology",
        )

    if (
        profile.entropy_start is not None
        and profile.scan_count == 0
        and profile.app_identifier
        and profile.dqt_count >= 2
        and profile.dht_count >= 1
        and profile.eoi
    ):
        award(
            "jpeg.headerless_entropy",
            0.15,
            profile.entropy_start,
            f"{profile.source_entropy_bytes} source bytes form a large byte-stuffed JPEG entropy region",
        )

    invalid_length_issue = next(
        (issue for issue in structure.issues if issue.category == "invalid_segment_length"), None
    )
    if invalid_length_issue is not None:
        conflict(
            "jpeg.impossible_segment_length",
            -0.15,
            invalid_length_issue.offset,
            "segment length exceeds source bounds",
        )
    if app_segment is not None and all(item.code == "jpeg.app_identifier" for item in evidence):
        conflict("jpeg.identifier_only", -0.30, app_segment.offset, "no structural evidence beyond identifier")

    ooxml_names = _ooxml_local_entry_names(data)
    has_media = any(name.startswith(b"xl/media/") for name in ooxml_names)
    has_worksheet = any(name.startswith(b"xl/worksheets/") for name in ooxml_names)
    if has_media and has_worksheet:
        conflict(
            "jpeg.ooxml_zip_container",
            -1.2,
            data.find(b"PK\x03\x04"),
            "validated OOXML ZIP local entries contain spreadsheet media and worksheet payloads",
        )

    # Do not promote an OOXML container merely because an embedded JPEG
    # happens to be recoverable.  This is a repair-verified JPEG signature,
    # not a filename or corpus-specific exception.
    if not (has_media and has_worksheet):
        repaired_length_fields = _validated_deleted_length_field_repair(data, structure)
        if repaired_length_fields is not None:
            _, operation_count = repaired_length_fields
            award(
                "jpeg.deleted_length_fields_recovered",
                0.55,
                0,
                f"{operation_count} deleted JPEG segment-length fields restore a strictly loadable frame and scan",
            )

    score = max(0.0, min(1.0, sum(item.weight for item in evidence) + sum(item.weight for item in conflicts)))
    covered = sum(segment.end_offset - segment.offset for segment in segments)
    if profile.entropy_start is not None and profile.entropy_end is not None:
        covered += profile.entropy_end - profile.entropy_start
    coverage = min(1.0, covered / len(data)) if data else 0.0
    return FormatEvidence(FileType.JPEG, score, tuple(evidence), tuple(conflicts), coverage)
