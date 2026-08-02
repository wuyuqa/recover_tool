from __future__ import annotations

from recover_tool.core.model import (
    DamageIssue,
    DamagePrecision,
    Evidence,
    FileType,
    PatchOp,
    PatchOpKind,
    PatchPlan,
)
from recover_tool.formats.pdf.model import PdfGraph, PdfObject, PdfReal, PdfToken, PdfValue
from recover_tool.formats.pdf.serialize import (
    CanonicalObject,
    canonical_object_from_source,
    serialize_canonical,
    serialize_dictionary,
    valid_classic_object_key,
)
from recover_tool.formats.pdf.tokenize import tokenize_pdf

_MAX_DIAGNOSTIC_ISSUES = 64
_MAX_DEPENDENCIES = 4096
_MAX_CONTENT_STREAM_BYTES = 1_048_576
_MAX_CONTENT_TOKENS = 65_536
_PATH_OPERANDS = {b"m": 2, b"l": 2, b"c": 6, b"v": 4, b"y": 4, b"re": 4}
_PATH_PAINT_OPERATORS = {b"S", b"s", b"f", b"F", b"f*", b"B", b"B*", b"b", b"b*"}


def _entry(obj: PdfObject, key: bytes) -> PdfValue | None:
    return next((value for name, value in obj.dictionary if name == key), None)


def _reference(value: PdfValue | None) -> tuple[int, int] | None:
    if (
        isinstance(value, tuple)
        and len(value) == 3
        and isinstance(value[0], int)
        and isinstance(value[1], int)
        and value[2] == b"R"
    ):
        return value[0], value[1]
    return None


def _references(value: PdfValue | None) -> tuple[tuple[int, int], ...]:
    reference = _reference(value)
    if reference is not None:
        return (reference,)
    if not isinstance(value, tuple):
        return ()
    if all(isinstance(item, tuple) and len(item) == 2 for item in value):
        return tuple(ref for _, child in value for ref in _references(child))  # type: ignore[misc]
    return tuple(ref for child in value for ref in _references(child))


def _issue(category: str, graph: PdfGraph, detail: str) -> DamageIssue:
    return DamageIssue(
        FileType.PDF,
        0,
        graph.data_length,
        DamagePrecision.BOUNDED,
        category,
        2,
        (Evidence(f"pdf.{category}", 0.0, 0, detail),),
        ("canonical_pdf_reconstruction",),
    )


def diagnose_pdf(data: bytes, graph: PdfGraph) -> tuple[DamageIssue, ...]:
    del data
    issues = list(graph.issues[:_MAX_DIAGNOSTIC_ISSUES])
    if not graph.startxref_valid and len(issues) < _MAX_DIAGNOSTIC_ISSUES:
        issues.append(_issue("missing_xref", graph, "classic xref reconstruction is required"))
    if not any(_entry(obj, b"Type") == b"Catalog" and obj.standalone for obj in graph.objects):
        if len(issues) < _MAX_DIAGNOSTIC_ISSUES:
            issues.append(_issue("missing_catalog", graph, "no physical Catalog object survives"))
    if not any(_entry(obj, b"Type") == b"Pages" and obj.standalone for obj in graph.objects):
        if len(issues) < _MAX_DIAGNOSTIC_ISSUES:
            issues.append(_issue("missing_pages_root", graph, "no physical Pages object survives"))
    return tuple(issues)


def _physical_objects(graph: PdfGraph) -> dict[tuple[int, int], PdfObject]:
    candidates: dict[int, list[PdfObject]] = {}
    duplicate_keys = set(graph.duplicate_object_keys)
    for obj in graph.objects:
        key = (obj.number, obj.generation)
        if obj.standalone and key not in duplicate_keys and valid_classic_object_key(*key):
            candidates.setdefault(obj.number, []).append(obj)
    xref_keys = {
        (entry.number, entry.generation)
        for entry in graph.xref_entries
        if entry.in_use and not entry.compressed and entry.matches_object is True
    }
    selected: dict[tuple[int, int], PdfObject] = {}
    for objects in candidates.values():
        matched = [obj for obj in objects if (obj.number, obj.generation) in xref_keys]
        pool = matched or objects
        representative = max(pool, key=lambda item: (item.generation, item.offset))
        selected[(representative.number, representative.generation)] = representative
    return selected


def _trailer_reference(graph: PdfGraph, key: bytes) -> tuple[int, int] | None:
    return _reference(next((value for name, value in graph.trailer if name == key), None))


def _inherited(
    page: PdfObject,
    key: bytes,
    physical: dict[tuple[int, int], PdfObject],
) -> PdfValue | None:
    current = page
    visited: set[tuple[int, int]] = set()
    for _ in range(64):
        value = _entry(current, key)
        if value is not None:
            return value
        parent = _reference(_entry(current, b"Parent"))
        if parent is None or parent in visited or parent not in physical:
            return None
        visited.add(parent)
        current = physical[parent]
    return None


def _is_media_box(value: PdfValue | None) -> bool:
    return isinstance(value, tuple) and len(value) == 4 and all(isinstance(item, (int, PdfReal)) for item in value)


def _dependency_closure(
    seeds: tuple[tuple[int, int], ...],
    physical: dict[tuple[int, int], PdfObject],
) -> tuple[PdfObject, ...] | None:
    pending = list(seeds)
    selected: dict[tuple[int, int], PdfObject] = {}
    while pending and len(selected) < _MAX_DEPENDENCIES:
        key = pending.pop()
        if key in selected:
            continue
        obj = physical.get(key)
        if obj is None or (obj.stream is not None and not obj.stream.valid):
            return None
        selected[key] = obj
        for name, value in obj.dictionary:
            if obj.stream is not None and name == b"Length":
                continue
            pending.extend(_references(value))
    if pending:
        return None
    return tuple(selected.values())


def _has_numeric_operands(tokens: tuple[PdfToken, ...], index: int, count: int) -> bool:
    return index >= count and all(token.kind in {"INTEGER", "REAL"} for token in tokens[index - count : index])


def _has_text(token: PdfToken) -> bool:
    if token.kind not in {"STRING", "HEX_STRING"} or len(token.value) < 2:
        return False
    return bool(token.value[1:-1].strip(b"\x00\x09\x0a\x0c\x0d\x20"))


def _text_array_has_content(tokens: tuple[PdfToken, ...], end_index: int) -> bool:
    depth = 0
    has_text = False
    for index in range(end_index, -1, -1):
        token = tokens[index]
        if token.kind == "ARRAY_END":
            depth += 1
        elif token.kind == "ARRAY_START":
            depth -= 1
            if depth == 0:
                return has_text
        elif depth == 1 and _has_text(token):
            has_text = True
    return False


def _inline_image_has_data(tokens: tuple[PdfToken, ...], start_index: int, payload: bytes) -> bool:
    data_marker: PdfToken | None = None
    for token in tokens[start_index + 1 : min(len(tokens), start_index + 257)]:
        if token.kind != "KEYWORD":
            continue
        if data_marker is None:
            if token.value == b"ID":
                data_marker = token
            elif token.value == b"BI":
                return False
            continue
        if token.value == b"EI":
            return bool(payload[data_marker.end_offset : token.offset].strip())
    return False


def _content_has_rendering_evidence(payload: bytes) -> bool:
    if not payload or len(payload) > _MAX_CONTENT_STREAM_BYTES:
        return False
    tokens = tuple(token for token in tokenize_pdf(payload) if token.kind != "COMMENT")
    if not tokens or len(tokens) >= _MAX_CONTENT_TOKENS or any(
        token.kind in {"DELIMITER", "STREAM_DATA"} for token in tokens
    ):
        return False

    in_text = False
    has_path = False
    for index, token in enumerate(tokens):
        if token.kind != "KEYWORD":
            continue
        operator = token.value
        if operator == b"BT":
            in_text = True
            continue
        if operator == b"ET":
            in_text = False
            continue
        if not in_text and operator == b"BI" and _inline_image_has_data(tokens, index, payload):
            return True
        if not in_text and operator in {b"Do", b"sh"} and index and tokens[index - 1].kind == "NAME":
            return True
        if in_text:
            if operator in {b"Tj", b"'"} and index and _has_text(tokens[index - 1]):
                return True
            if operator == b"TJ" and index and tokens[index - 1].kind == "ARRAY_END":
                if _text_array_has_content(tokens, index - 1):
                    return True
            if operator == b'"' and index >= 3 and _has_text(tokens[index - 1]):
                if _has_numeric_operands(tokens, index - 1, 2):
                    return True
        if not in_text and operator in _PATH_OPERANDS and _has_numeric_operands(tokens, index, _PATH_OPERANDS[operator]):
            has_path = True
        elif operator == b"h" and has_path:
            continue
        elif operator in _PATH_PAINT_OPERATORS:
            if has_path:
                return True
            has_path = False
        elif operator == b"n":
            has_path = False
    return False


def _page_candidate(
    graph: PdfGraph,
    page: PdfObject,
    physical: dict[tuple[int, int], PdfObject],
) -> tuple[PdfValue, PdfValue | None, tuple[PdfObject, ...]] | None:
    media_box = _inherited(page, b"MediaBox", physical)
    if not _is_media_box(media_box):
        return None
    contents = _entry(page, b"Contents")
    content_refs = _references(contents)
    if not content_refs:
        return None
    has_rendering_content = False
    for reference in content_refs:
        content = physical.get(reference)
        if content is None or content.stream is None or not content.stream.valid:
            return None
        if content.stream.decoded is not None and _content_has_rendering_evidence(content.stream.decoded):
            has_rendering_content = True
    if not has_rendering_content:
        return None
    resources = _inherited(page, b"Resources", physical)
    resource_refs = _references(resources)
    dependencies = _dependency_closure(content_refs + resource_refs, physical)
    if dependencies is None:
        return None
    return media_box, resources, dependencies


def _page_body(
    page: PdfObject,
    parent: tuple[int, int],
    media_box: PdfValue,
    resources: PdfValue | None,
) -> bytes:
    kept = {b"Type", b"MediaBox", b"CropBox", b"Rotate", b"UserUnit", b"Contents", b"Resources"}
    entries = tuple((key, value) for key, value in page.dictionary if key in kept)
    overrides: dict[bytes, PdfValue] = {b"Type": b"Page", b"Parent": (*parent, b"R"), b"MediaBox": media_box}
    if resources is not None:
        overrides[b"Resources"] = resources
    return serialize_dictionary(entries, overrides=overrides)


def _source_preservation(graph: PdfGraph, selected: tuple[CanonicalObject, ...]) -> float:
    all_ranges = {
        (obj.offset, obj.end_offset)
        for obj in graph.objects
        if obj.standalone and 0 <= obj.offset < obj.end_offset <= graph.data_length
    }
    selected_ranges = {
        source_range
        for obj in selected
        for source_range in obj.source_ranges
        if 0 <= source_range[0] < source_range[1] <= graph.data_length
    }
    denominator = sum(end - start for start, end in all_ranges)
    numerator = sum(end - start for start, end in selected_ranges)
    return min(1.0, numerator / denominator) if denominator else 0.0


def generate_pdf_plans(data: bytes, graph: PdfGraph) -> tuple[PatchPlan, ...]:
    physical = _physical_objects(graph)
    page_records: list[tuple[PdfObject, PdfValue, PdfValue | None, tuple[PdfObject, ...]]] = []
    for page in sorted(physical.values(), key=lambda item: (item.number, item.generation)):
        if _entry(page, b"Type") != b"Page":
            continue
        candidate = _page_candidate(graph, page, physical)
        if candidate is not None:
            page_records.append((page, *candidate))
    if not page_records:
        return ()

    maximum = max((obj.number for obj in graph.objects), default=0)
    catalogs = sorted(
        (obj for obj in physical.values() if _entry(obj, b"Type") == b"Catalog"),
        key=lambda item: (item.number, item.generation),
    )
    trailer_root = _trailer_reference(graph, b"Root")
    catalog = physical.get(trailer_root) if trailer_root is not None else None
    if catalog is None or _entry(catalog, b"Type") != b"Catalog":
        catalog = catalogs[0] if catalogs else None
    pages_roots = sorted(
        (obj for obj in physical.values() if _entry(obj, b"Type") == b"Pages"),
        key=lambda item: (item.number, item.generation),
    )
    catalog_pages = _reference(_entry(catalog, b"Pages")) if catalog is not None else None
    pages_root = physical.get(catalog_pages) if catalog_pages is not None else None
    if pages_root is None or _entry(pages_root, b"Type") != b"Pages":
        pages_root = pages_roots[0] if pages_roots else None
    pages_number = pages_root.number if pages_root is not None else maximum + 1
    catalog_number = catalog.number if catalog is not None else maximum + (2 if pages_root is None else 1)
    root_key = (catalog_number, catalog.generation if catalog is not None else 0)
    pages_key = (pages_number, pages_root.generation if pages_root is not None else 0)

    canonical: dict[int, CanonicalObject] = {}
    for page, media_box, resources, dependencies in page_records:
        canonical[page.number] = CanonicalObject(
            page.number,
            page.generation,
            _page_body(page, pages_key, media_box, resources),
            (),
        )
        for dependency in dependencies:
            existing = canonical.get(dependency.number)
            serialized = canonical_object_from_source(graph, dependency)
            if existing is not None and existing != serialized:
                return ()
            canonical[dependency.number] = serialized

    page_refs: PdfValue = tuple((page.number, page.generation, b"R") for page, *_ in page_records)
    pages_body = serialize_dictionary(
        (),
        overrides={b"Type": b"Pages", b"Kids": page_refs, b"Count": len(page_records)},
    )
    catalog_body = serialize_dictionary(
        (),
        overrides={b"Type": b"Catalog", b"Pages": (*pages_key, b"R")},
    )
    canonical[pages_number] = CanonicalObject(
        pages_number,
        pages_key[1],
        pages_body,
        (),
    )
    canonical[catalog_number] = CanonicalObject(
        catalog_number,
        root_key[1],
        catalog_body,
        (),
    )

    try:
        output = serialize_canonical(tuple(canonical.values()), root_key)
    except ValueError:
        return ()
    preservation = _source_preservation(graph, tuple(canonical.values()))
    return (
        PatchPlan(
            "canonical_pdf_reconstruction",
            (
                PatchOp(
                    PatchOpKind.REPLACE,
                    0,
                    len(data),
                    output,
                    "replace damaged structure with parser-derived canonical PDF",
                ),
            ),
            (
                "only standalone physical objects are serialized",
                "stream payloads require an unambiguous parsed boundary",
                "pages without resolvable content and MediaBox are excluded",
            ),
            estimated_cost=1.0 - preservation,
            source_preservation=preservation,
        ),
    )
