from __future__ import annotations

import re
import zlib
from pathlib import Path

from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.pdf.parse import parse_pdf
from recover_tool.formats.pdf.repair import diagnose_pdf, generate_pdf_plans
from recover_tool.formats.pdf.serialize import serialize_pdf
from recover_tool.formats.pdf.validate import validate_pdf
from tests.builders.pdf import minimal_pdf, two_page_pdf


def _xref_offsets(data: bytes) -> dict[int, int]:
    section = data[data.index(b"xref\n") : data.index(b"trailer\n")]
    rows = section.splitlines()[2:]
    return {
        number: int(row[:10])
        for number, row in enumerate(rows)
        if row.endswith(b" n ")
    }


def test_missing_xref_is_rebuilt_without_changing_stream_payload(tmp_path: Path):
    clean = minimal_pdf(text="preserve this stream")
    damaged = clean[: clean.index(b"xref")]

    issues = diagnose_pdf(damaged, parse_pdf(damaged))
    plan = generate_pdf_plans(damaged, parse_pdf(damaged))[0]
    candidate = apply_patch_plan(damaged, plan)
    output = tmp_path / "fixed.pdf"
    output.write_bytes(candidate)

    assert any(issue.category == "missing_xref" for issue in issues)
    assert plan.operations[0].offset == 0
    assert plan.operations[0].delete_length == len(damaged)
    assert b"preserve this stream" in candidate
    assert candidate.count(b"preserve this stream") == 1
    result = validate_pdf(output)
    assert result.loadable is True
    assert result.metrics["rendered_pages"] == 1
    assert result.metrics["non_blank_pages"] == 1


def test_canonical_xref_offsets_point_to_exact_object_declarations():
    damaged = re.sub(rb"(?<=startxref\n)\d+", b"", two_page_pdf())
    candidate = apply_patch_plan(damaged, generate_pdf_plans(damaged, parse_pdf(damaged))[0])

    offsets = _xref_offsets(candidate)
    assert offsets
    for number, offset in offsets.items():
        assert candidate[offset : offset + len(f"{number} 0 obj".encode())] == f"{number} 0 obj".encode()
    startxref = int(re.search(rb"startxref\n(\d+)\n%%EOF", candidate).group(1))
    assert candidate[startxref : startxref + 4] == b"xref"


def test_serializer_emits_free_entries_for_object_number_gaps_and_removes_linearized():
    source = minimal_pdf().replace(b"/Type /Catalog", b"/Type /Catalog /Linearized 1")
    source = source.replace(b"4 0 R", b"6 0 R").replace(b"4 0 obj", b"6 0 obj")
    graph = parse_pdf(source)

    candidate = serialize_pdf(graph, (1, 2, 3, 6))

    assert b"/Linearized" not in candidate
    rows = candidate[candidate.index(b"xref\n") : candidate.index(b"trailer\n")].splitlines()[2:]
    assert rows[4] == b"0000000000 00000 f "
    assert rows[5] == b"0000000000 00000 f "
    assert b"/Root 1 0 R" in candidate


def test_missing_page_object_salvages_only_surviving_page(tmp_path: Path):
    clean = two_page_pdf()
    graph = parse_pdf(clean)
    missing = next(obj for obj in graph.objects if obj.number == 3)
    damaged = clean[: missing.offset] + clean[missing.end_offset :]

    candidate = apply_patch_plan(damaged, generate_pdf_plans(damaged, parse_pdf(damaged))[0])
    output = tmp_path / "one-page.pdf"
    output.write_bytes(candidate)

    rebuilt = parse_pdf(candidate)
    pages = [obj for obj in rebuilt.objects if dict(obj.dictionary).get(b"Type") == b"Page"]
    pages_root = next(obj for obj in rebuilt.objects if dict(obj.dictionary).get(b"Type") == b"Pages")
    assert len(pages) == 1
    assert dict(pages_root.dictionary)[b"Count"] == 1
    assert all(ref.number != 3 for ref in pages_root.references)
    result = validate_pdf(output)
    assert result.loadable is True
    assert result.metrics["page_count"] == 1
    assert result.metrics["dangling_refs"] == 0


def test_flate_payload_containing_endstream_bytes_is_preserved_exactly():
    payload = zlib.compress(b"prefix endstream suffix" * 20)
    source = minimal_pdf(stream_payload=payload).replace(b"/Length ", b"/Filter /FlateDecode /Length ")
    damaged = source[: source.index(b"xref")]
    graph = parse_pdf(damaged)

    candidate = apply_patch_plan(damaged, generate_pdf_plans(damaged, graph)[0])
    rebuilt_stream = next(obj.stream for obj in parse_pdf(candidate).objects if obj.stream is not None)

    assert candidate.count(payload) == 1
    assert candidate[rebuilt_stream.data_offset : rebuilt_stream.data_end_offset] == payload


def test_container_backed_page_is_not_invented_as_a_standalone_object():
    page = b"5 0 << /Type /Page /MediaBox [0 0 200 200] /Contents 6 0 R >>"
    compressed = zlib.compress(page)
    source = (
        b"%PDF-1.7\n10 0 obj << /Type /ObjStm /N 1 /First 4 /Length "
        + str(len(compressed)).encode()
        + b" /Filter /FlateDecode >>\nstream\n"
        + compressed
        + b"\nendstream\nendobj\n%%EOF\n"
    )

    assert generate_pdf_plans(source, parse_pdf(source)) == ()


def test_pdf_without_renderable_page_has_no_reconstruction_plan():
    source = b"%PDF-1.7\n1 0 obj << /Type /Catalog >>\nendobj\n%%EOF\n"

    assert generate_pdf_plans(source, parse_pdf(source)) == ()


def test_validator_captures_parser_repair_warnings_and_reduces_score(tmp_path: Path):
    clean = minimal_pdf(text="visible")
    damaged = re.sub(rb"(?<=startxref\n)\d+", b"1", clean)
    path = tmp_path / "warning.pdf"
    path.write_bytes(damaged)

    result = validate_pdf(path)

    assert result.metrics["warning_count"] >= 1
    assert result.structural_score < 1.0
    assert result.metrics["non_blank_pages"] == 1
