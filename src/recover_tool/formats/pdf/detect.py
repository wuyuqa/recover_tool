from __future__ import annotations

from recover_tool.core.model import Evidence, FileType, FormatEvidence
from recover_tool.formats.pdf.model import PdfObject, PdfValue
from recover_tool.formats.pdf.parse import parse_pdf


def _entry(obj: PdfObject, key: bytes) -> PdfValue | None:
    return next((value for name, value in obj.dictionary if name == key), None)


def _reference_key(value: PdfValue | None) -> tuple[int, int] | None:
    if isinstance(value, tuple) and len(value) == 3 and value[2] == b"R" and isinstance(value[0], int) and isinstance(value[1], int):
        return value[0], value[1]
    return None


def _has_page_chain(objects: tuple[PdfObject, ...]) -> bool:
    by_key = {(obj.number, obj.generation): obj for obj in objects}
    for catalog in objects:
        if _entry(catalog, b"Type") != b"Catalog":
            continue
        pages = by_key.get(_reference_key(_entry(catalog, b"Pages")))
        if pages is None or _entry(pages, b"Type") != b"Pages":
            continue
        kids = _entry(pages, b"Kids")
        if not isinstance(kids, tuple):
            continue
        for value in kids:
            page = by_key.get(_reference_key(value))
            if page is not None and _entry(page, b"Type") == b"Page" and _reference_key(_entry(page, b"Parent")) == (pages.number, pages.generation):
                return True
    return False


def detect_pdf(data: bytes) -> FormatEvidence:
    graph = parse_pdf(data)
    evidence: list[Evidence] = []
    conflicts: list[Evidence] = []

    if graph.objects:
        evidence.append(Evidence("pdf.object_pair", 0.15, graph.objects[0].offset, "coherent indirect object declaration"))
    object_keys = {(obj.number, obj.generation) for obj in graph.objects}
    resolved_references = tuple(
        reference for reference in graph.references
        if (reference.number, reference.generation) in object_keys
    )
    if len(resolved_references) >= 2:
        evidence.append(Evidence("pdf.references", 0.15, resolved_references[0].offset, "two or more resolved indirect references"))
    valid_stream = next((stream for stream in graph.streams if stream.valid), None)
    if valid_stream is not None:
        evidence.append(Evidence("pdf.stream_pair", 0.15, valid_stream.marker_offset, "matched stream and endstream"))
    if _has_page_chain(graph.objects):
        evidence.append(Evidence("pdf.page_tree", 0.25, None, "coherent Catalog to Pages to Page chain"))
    if len(graph.objects) >= 3 and len(resolved_references) >= 2 and valid_stream is not None:
        evidence.append(
            Evidence(
                "pdf.correlated_object_graph",
                0.50,
                graph.objects[0].offset,
                "multiple indirect objects, resolved references, and a valid stream",
            )
        )
    if graph.startxref_valid and graph.xref_entries and graph.trailer and all(
        not entry.in_use or entry.matches_object is True for entry in graph.xref_entries
    ):
        evidence.append(Evidence("pdf.xref", 0.20, graph.startxref, "valid xref, trailer, and startxref"))
    if graph.header_offsets or graph.eof_offsets:
        offset = graph.header_offsets[0] if graph.header_offsets else graph.eof_offsets[0]
        evidence.append(Evidence("pdf.header_eof", 0.10, offset, "PDF header or EOF marker"))
    if not resolved_references:
        conflicts.append(Evidence("pdf.no_graph_edges", -0.15, None, "no indirect-reference graph edges"))
    if graph.header_offsets and not graph.objects:
        conflicts.append(Evidence("pdf.literal_header_only", -0.30, graph.header_offsets[0], "PDF header literal without object structure"))
    impossible = next((issue for issue in graph.issues if issue.category == "impossible_object"), None)
    if impossible is not None:
        conflicts.append(Evidence("pdf.impossible_object", -0.20, impossible.offset, "impossible indirect object syntax"))
    unmatched = next((issue for issue in graph.issues if issue.category == "unmatched_stream"), None)
    if unmatched is not None:
        conflicts.append(Evidence("pdf.unmatched_stream", -0.15, unmatched.offset, "unmatched stream delimiters"))

    score = max(0.0, min(1.0, sum(item.weight for item in evidence) + sum(item.weight for item in conflicts)))
    covered = sum(obj.end_offset - obj.offset for obj in graph.objects)
    coverage = min(1.0, covered / len(data)) if data else 0.0
    return FormatEvidence(FileType.PDF, score, tuple(evidence), tuple(conflicts), coverage)
