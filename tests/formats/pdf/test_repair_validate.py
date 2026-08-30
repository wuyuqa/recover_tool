from __future__ import annotations

import base64
import re
import subprocess
import time
import zlib
from dataclasses import replace
from pathlib import Path

import pytest

from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.pdf import validate as pdf_validate
from recover_tool.formats.pdf.parse import parse_pdf
from recover_tool.formats.pdf.repair import diagnose_pdf, generate_pdf_plans
from recover_tool.formats.pdf.serialize import canonical_object_from_source, serialize_pdf
from recover_tool.formats.pdf.validate import validate_pdf
from tests.builders.jpeg import baseline_jpeg
from tests.builders.pdf import minimal_pdf, two_page_pdf


_REPORTLAB_COMMENT = b"%\x93\x8c\x8b\x9e ReportLab Generated PDF document http://www.reportlab.com\n"


def _reportlab_like_pdf(source: bytes) -> bytes:
    old_header = b"%PDF-1.7\n"
    new_header = b"%PDF-1.3\n" + _REPORTLAB_COMMENT
    delta = len(new_header) - len(old_header)
    updated = source.replace(old_header, new_header, 1)
    xref_start = updated.index(b"xref\n")
    trailer_start = updated.index(b"trailer\n")
    prefix = updated[:xref_start]
    xref = updated[xref_start:trailer_start]
    suffix = updated[trailer_start:]

    def shift_row(match: re.Match[bytes]) -> bytes:
        offset = int(match.group(1))
        if offset == 0:
            return match.group(0)
        return f"{offset + delta:010d}".encode() + match.group(2)

    xref = re.sub(rb"^(\d{10})( 00000 n .*)$", shift_row, xref, flags=re.M)

    def shift_startxref(match: re.Match[bytes]) -> bytes:
        return b"startxref\n" + str(int(match.group(1)) + delta).encode()

    suffix = re.sub(rb"startxref\n(\d+)", shift_startxref, suffix)
    return prefix + xref + suffix


def _xref_offsets(data: bytes) -> dict[int, int]:
    section = data[data.index(b"xref\n") : data.index(b"trailer\n")]
    rows = section.splitlines()[2:]
    return {
        number: int(row[:10])
        for number, row in enumerate(rows)
        if row.endswith(b" n ")
    }


def _damaged_pdf_with_resources(
    payload: bytes,
    resources: bytes,
    *extra_objects: bytes,
) -> bytes:
    source = minimal_pdf(stream_payload=payload)
    damaged = source[: source.index(b"xref")]
    damaged = damaged.replace(b"/Contents 4 0 R >>", b"/Contents 4 0 R /Resources " + resources + b" >>")
    return damaged + b"".join(extra_objects)


def _orphan_dependency_pdf() -> tuple[bytes, bytes, bytes]:
    content = b"BT /F1 12 Tf (Recovered) Tj ET"
    form = b"0 0 12 12 re f"
    source = (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 72 72] "
        b"/Contents 4 0 R /Resources 5 0 R >> endobj\n"
        b"7 0 obj << /Length 999 >>\nstream\nunterminated\n"
        b"4 0 obj << /Length "
        + str(len(content)).encode("ascii")
        + b" >>\nstream\n"
        + content
        + b"\nendstream\nendobj\n"
        b"5 0 obj << /Font << /F1 6 0 R >> /XObject << /Fm0 8 0 R >> >> endobj\n"
        b"6 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n"
        b"8 0 obj << /Type /XObject /Subtype /Form /BBox [0 0 12 12] "
        b"/Resources << /Font << /F2 9 0 R >> >> /Length "
        + str(len(form)).encode("ascii")
        + b" >>\nstream\n"
        + form
        + b"\nendstream\nendobj\n"
        b"9 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj\n"
    )
    return source, content, form


def _orphan_generation_collision_pdf() -> bytes:
    content = b"BT /F1 12 Tf (Recovered) Tj ET"
    return (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 72 72] /Contents 4 0 R "
        b"/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> >> endobj\n"
        b"4 1 obj << /Type /Metadata /Subtype /XML /Length 4 >>\nstream\nold!\nendstream\nendobj\n"
        b"7 0 obj << /Length 999 >>\nstream\nunterminated\n"
        b"4 0 obj << /Length "
        + str(len(content)).encode("ascii")
        + b" >>\nstream\n"
        + content
        + b"\nendstream\nendobj\n"
    )


def _ambiguous_orphan_resource_pdf() -> bytes:
    content = b"BT /F1 12 Tf (Recovered) Tj ET"
    form = b"0 0 10 10 re f"
    return (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 72 72] "
        b"/Contents 4 0 R /Resources 5 0 R >> endobj\n"
        b"7 0 obj << /Length 999 >>\nstream\nunterminated\n"
        b"4 0 obj << /Length "
        + str(len(content)).encode("ascii")
        + b" >>\nstream\n"
        + content
        + b"\nendstream\nendobj\n"
        b"5 0 obj << /Font << /F1 6 0 R >> /XObject << /Fm0 6 1 R >> >> endobj\n"
        b"6 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n"
        b"6 1 obj << /Type /XObject /Subtype /Form /BBox [0 0 10 10] /Length "
        + str(len(form)).encode("ascii")
        + b" >>\nstream\n"
        + form
        + b"\nendstream\nendobj\n"
    )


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


def test_orphan_contents_and_transitive_resources_reconstruct_and_render(tmp_path: Path) -> None:
    source, content, form = _orphan_dependency_pdf()
    graph = parse_pdf(source)

    plan = next(
        plan
        for plan in generate_pdf_plans(source, graph)
        if plan.name == "canonical_pdf_reconstruction"
    )
    repaired = apply_patch_plan(source, plan)
    output = tmp_path / "orphan-recovered.pdf"
    output.write_bytes(repaired)
    result = validate_pdf(output)
    rebuilt = parse_pdf(repaired)

    assert result.loadable is True
    assert result.metrics["rendered_nonblank_pages"] == 1
    assert result.metrics["orphan_object_count"] == 5
    assert result.metrics["resynchronized_page_count"] == 1
    assert content in repaired and repaired.count(content) == 1
    assert form in repaired and repaired.count(form) == 1
    assert {obj.number for obj in rebuilt.objects} >= {4, 5, 6, 8, 9}
    assert all(
        repaired.count(f"{number} {generation} obj".encode("ascii")) == 1
        for number, generation in ((4, 0), (5, 0), (6, 0), (8, 0), (9, 0))
    )
    content_object = next(obj for obj in rebuilt.objects if obj.number == 4)
    assert dict(content_object.dictionary)[b"Length"] == len(content)
    offsets = _xref_offsets(repaired)
    assert all(
        repaired[offsets[number] :].startswith(f"{number} 0 obj".encode("ascii"))
        for number in offsets
    )
    root = next(value for key, value in rebuilt.trailer if key == b"Root")
    assert root == (1, 0, b"R")
    assert "resynchronized orphan objects have independently verified source boundaries" in plan.assumptions


def test_orphan_reconstruction_planning_is_deterministic() -> None:
    source, _, _ = _orphan_dependency_pdf()
    graph = parse_pdf(source)

    first = generate_pdf_plans(source, graph)
    second = generate_pdf_plans(source, graph)

    assert first == second


def test_dependency_closure_traverses_references_in_non_dictionary_object_bodies() -> None:
    source = _damaged_pdf_with_resources(
        b"0 0 10 10 re f",
        b"<< /Other 5 0 R >>",
        b"5 0 obj [6 0 R << /K 7 0 R >>] endobj\n",
        b"6 0 obj << /Type /ExtGState >> endobj\n",
        b"7 0 obj << /Type /ExtGState >> endobj\n",
    )
    graph = parse_pdf(source)

    plan = next(
        plan
        for plan in generate_pdf_plans(source, graph)
        if plan.name == "canonical_pdf_reconstruction"
    )
    repaired = apply_patch_plan(source, plan)
    rebuilt = parse_pdf(repaired)

    assert {obj.number for obj in rebuilt.objects} >= {5, 6, 7}
    assert b"[6 0 R << /K 7 0 R >>]" in repaired
    assert not rebuilt.dangling_references


def test_page_is_excluded_when_orphan_dependencies_require_two_generations() -> None:
    source = _ambiguous_orphan_resource_pdf()
    graph = parse_pdf(source)

    assert {obj.generation for obj in graph.orphan_objects if obj.number == 6} == {0, 1}
    assert not any(
        plan.name == "canonical_pdf_reconstruction"
        for plan in generate_pdf_plans(source, graph)
    )


def test_normal_and_orphan_generations_share_a_number_without_hiding_required_orphan() -> None:
    source = _orphan_generation_collision_pdf()
    graph = parse_pdf(source)

    plan = next(
        plan
        for plan in generate_pdf_plans(source, graph)
        if plan.name == "canonical_pdf_reconstruction"
    )
    repaired = apply_patch_plan(source, plan)
    rebuilt = parse_pdf(repaired)

    assert any(obj.number == 4 and obj.generation == 0 and obj.orphan for obj in graph.objects)
    assert [(obj.number, obj.generation) for obj in rebuilt.objects if obj.number == 4] == [(4, 0)]
    assert b"(Recovered)" in repaired


def test_matching_xref_generation_wins_over_higher_orphan_generation() -> None:
    normal = minimal_pdf(text="normal generation")
    orphan_content = b"BT /F1 12 Tf (orphan generation) Tj ET"
    source = (
        normal
        + b"7 0 obj << /Length 999 >>\nstream\nunterminated\n"
        b"3 1 obj << /Type /Page /MediaBox [0 0 72 72] /Contents 4 1 R "
        b"/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> >> endobj\n"
        b"4 1 obj << /Length "
        + str(len(orphan_content)).encode("ascii")
        + b" >>\nstream\n"
        + orphan_content
        + b"\nendstream\nendobj\n"
    )
    graph = parse_pdf(source)

    repaired = apply_patch_plan(source, generate_pdf_plans(source, graph)[0])
    rebuilt = parse_pdf(repaired)

    assert {obj.generation for obj in graph.objects if obj.number == 4} == {0, 1}
    assert [(obj.number, obj.generation) for obj in rebuilt.objects if obj.number == 4] == [(4, 0)]
    assert b"normal generation" in repaired
    assert b"orphan generation" not in repaired


def test_duplicate_physical_dependency_generation_excludes_page() -> None:
    first = b"0 0 10 10 re f"
    second = b"0 0 20 20 re f"
    source = (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 72 72] /Contents 4 0 R >> endobj\n"
        b"4 0 obj << /Length "
        + str(len(first)).encode("ascii")
        + b" >>\nstream\n"
        + first
        + b"\nendstream\nendobj\n"
        b"4 0 obj << /Length "
        + str(len(second)).encode("ascii")
        + b" >>\nstream\n"
        + second
        + b"\nendstream\nendobj\n"
    )
    graph = parse_pdf(source)

    assert (4, 0) in graph.duplicate_object_keys
    assert not any(
        plan.name == "canonical_pdf_reconstruction"
        for plan in generate_pdf_plans(source, graph)
    )


@pytest.mark.parametrize(
    ("data_offset", "data_end_delta"),
    [(-1, 0), (0, 1)],
    ids=["negative-start", "past-source-end"],
)
def test_canonical_stream_serialization_rejects_out_of_source_ranges(
    data_offset: int,
    data_end_delta: int,
) -> None:
    source = minimal_pdf()
    graph = parse_pdf(source)
    obj = next(obj for obj in graph.objects if obj.stream is not None)
    assert obj.stream is not None
    stream = replace(
        obj.stream,
        data_offset=data_offset if data_offset < 0 else obj.stream.data_offset,
        data_end_offset=(len(source) + data_end_delta) if data_end_delta else obj.stream.data_end_offset,
    )

    with pytest.raises(ValueError, match="stream.*source"):
        canonical_object_from_source(graph, replace(obj, stream=stream))


def test_missing_reportlab_pdf_header_is_restored_without_rewriting_objects(tmp_path: Path):
    clean = _reportlab_like_pdf(minimal_pdf(text="header repair"))
    damaged = clean[:1] + clean[10:-len(b"%%EOF\n")]

    plan = generate_pdf_plans(damaged, parse_pdf(damaged))[0]
    candidate = apply_patch_plan(damaged, plan)
    output = tmp_path / "header-restored.pdf"
    output.write_bytes(candidate)
    result = validate_pdf(output)

    assert plan.name == "pdf.reportlab_header_repair"
    assert candidate == clean
    assert result.loadable is True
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
    decoded = b"0 0 10 10 re f % prefix endstream suffix\n" * 20
    payload = zlib.compress(decoded, level=0)
    assert b"endstream" in payload
    source = minimal_pdf(stream_payload=payload).replace(b"/Length ", b"/Filter /FlateDecode /Length ")
    damaged = source[: source.index(b"xref")]
    graph = parse_pdf(damaged)

    candidate = apply_patch_plan(damaged, generate_pdf_plans(damaged, graph)[0])
    rebuilt_stream = next(obj.stream for obj in parse_pdf(candidate).objects if obj.stream is not None)

    assert candidate.count(payload) == 1
    assert candidate[rebuilt_stream.data_offset : rebuilt_stream.data_end_offset] == payload


def test_ascii85_flate_content_stream_can_drive_canonical_reconstruction(tmp_path: Path):
    decoded = b"0 0 0 rg 10 10 50 50 re f\n"
    encoded = base64.a85encode(zlib.compress(decoded), adobe=True)
    damaged = _damaged_pdf_with_resources(encoded, b"<<>>").replace(
        b"/Length ",
        b"/Filter [/ASCII85Decode /FlateDecode] /Length ",
    )

    graph = parse_pdf(damaged)
    decoded_streams = [
        obj.stream.decoded
        for obj in graph.objects
        if obj.stream is not None and obj.stream.decoded is not None
    ]
    plans = generate_pdf_plans(damaged, graph)

    assert decoded in decoded_streams
    assert [plan.name for plan in plans] == ["canonical_pdf_reconstruction"]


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


def test_complete_unlinked_jpeg_is_wrapped_in_a_renderable_pdf(tmp_path: Path) -> None:
    jpeg = baseline_jpeg((12, 8))
    source = (
        b"%PDF-1.7\n"
        b"7 0 obj << /Type /XObject /Subtype /Image /Width 12 /Height 8 "
        b"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length "
        + str(len(jpeg)).encode("ascii")
        + b" >>\nstream\n"
        + jpeg
        + b"\nendstream\nendobj\n%%EOF\n"
    )

    plans = generate_pdf_plans(source, parse_pdf(source))

    plan = next(plan for plan in plans if plan.name == "pdf.image_xobject_reconstruction")
    output = tmp_path / "image-wrapper.pdf"
    output.write_bytes(apply_patch_plan(source, plan))

    assert jpeg in output.read_bytes()
    assert validate_pdf(output).loadable is True


def test_headerless_complete_ascii85_jpeg_is_wrapped_in_a_renderable_pdf(tmp_path: Path) -> None:
    jpeg = baseline_jpeg((12, 8))
    encoded = base64.a85encode(jpeg, adobe=True)
    source = (
        b"%PDF-1.7\ncorrupted-prefix << /Type /XObject /Subtype /Image "
        b"/Width 12 /Height 8 /ColorSpace /DeviceRGB /BitsPerComponent 8 "
        b"/Filter [/ASCII85Decode /DCTDecode] /Length "
        + str(len(encoded)).encode("ascii")
        + b" >>\nstream\n"
        + encoded
        + b"\nendstream\n%%EOF\n"
    )

    plans = generate_pdf_plans(source, parse_pdf(source))

    plan = next(plan for plan in plans if plan.name == "pdf.image_xobject_reconstruction")
    output = tmp_path / "orphan-image-wrapper.pdf"
    output.write_bytes(apply_patch_plan(source, plan))
    assert jpeg in output.read_bytes()
    assert validate_pdf(output).loadable is True


def test_validator_captures_parser_repair_warnings_and_reduces_score(tmp_path: Path):
    clean = minimal_pdf(text="visible")
    damaged = re.sub(rb"(?<=startxref\n)\d+", b"1", clean)
    path = tmp_path / "warning.pdf"
    path.write_bytes(damaged)

    result = validate_pdf(path)

    assert result.metrics["warning_count"] >= 1
    assert result.structural_score < 1.0
    assert result.metrics["non_blank_pages"] == 1


def test_validator_reports_visible_text_payload_bytes(tmp_path: Path):
    path = tmp_path / "visible-text.pdf"
    source, _, _ = _orphan_dependency_pdf()
    canonical = next(
        plan
        for plan in generate_pdf_plans(source, parse_pdf(source))
        if plan.name == "canonical_pdf_reconstruction"
    )
    path.write_bytes(apply_patch_plan(source, canonical))

    result = validate_pdf(path)

    assert result.metrics["visible_text_payload_bytes"] >= len("Recovered".encode("utf-8"))


def test_generation_collision_keeps_one_page_and_matching_kids_reference():
    source = (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R 3 1 R] /Count 2 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R >> endobj\n"
        b"4 0 obj << /Length 26 >>\nstream\n0 0 10 10 re f % old page\nendstream\nendobj\n"
        b"3 1 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 5 0 R >> endobj\n"
        b"5 0 obj << /Length 26 >>\nstream\n0 0 20 20 re f % new page\nendstream\nendobj\n"
    )

    candidate = apply_patch_plan(source, generate_pdf_plans(source, parse_pdf(source))[0])
    rebuilt = parse_pdf(candidate)
    pages = [obj for obj in rebuilt.objects if dict(obj.dictionary).get(b"Type") == b"Page"]
    pages_root = next(obj for obj in rebuilt.objects if dict(obj.dictionary).get(b"Type") == b"Pages")

    assert [(page.number, page.generation) for page in pages] == [(3, 1)]
    assert dict(pages_root.dictionary)[b"Kids"] == ((3, 1, b"R"),)
    assert dict(pages_root.dictionary)[b"Count"] == 1


def test_catalog_and_pages_generation_collision_is_rejected_or_renumbered(
    tmp_path: Path,
) -> None:
    payload = b"0 0 20 20 re f"
    source = (
        b"%PDF-1.7\n"
        b"1 0 obj << /Type /Catalog /Pages 1 1 R >> endobj\n"
        b"1 1 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 1 1 R /MediaBox [0 0 72 72] /Contents 4 0 R >> endobj\n"
        b"4 0 obj << /Length "
        + str(len(payload)).encode("ascii")
        + b" >>\nstream\n"
        + payload
        + b"\nendstream\nendobj\n"
    )

    plans = tuple(
        plan
        for plan in generate_pdf_plans(source, parse_pdf(source))
        if plan.name == "canonical_pdf_reconstruction"
    )

    if not plans:
        return
    repaired = apply_patch_plan(source, plans[0])
    output = tmp_path / "renumbered-roots.pdf"
    output.write_bytes(repaired)
    result = validate_pdf(output)
    rebuilt = parse_pdf(repaired)
    catalog = next(
        obj
        for obj in rebuilt.objects
        if dict(obj.dictionary).get(b"Type") == b"Catalog"
    )
    pages_reference = dict(catalog.dictionary)[b"Pages"]

    assert result.loadable is True
    assert result.metrics["dangling_refs"] == 0
    assert len({obj.number for obj in rebuilt.objects}) == len(rebuilt.objects)
    assert pages_reference != (catalog.number, catalog.generation, b"R")
    assert pages_reference[:2] in {(obj.number, obj.generation) for obj in rebuilt.objects}


def test_empty_content_stream_does_not_produce_a_reconstruction_plan():
    source = minimal_pdf(stream_payload=b"")
    damaged = source[: source.index(b"xref")]

    assert generate_pdf_plans(damaged, parse_pdf(damaged)) == ()


@pytest.mark.parametrize(
    "payload",
    [
        b"% Tj /Im0 Do 0 0 10 10 re f are only comment text",
        b"q Q",
        b"BT (Tj /Im0 Do 0 0 10 10 re f) ET <546a20446f207368> % sh",
        b"0 0 10 10 re n",
    ],
    ids=["comment-only", "graphics-state-only", "operator-lookalikes", "unpainted-path"],
)
def test_non_rendering_content_streams_do_not_produce_a_plan(payload: bytes):
    source = minimal_pdf(stream_payload=payload)
    damaged = source[: source.index(b"xref")]

    assert generate_pdf_plans(damaged, parse_pdf(damaged)) == ()


@pytest.mark.parametrize(
    ("payload", "resources", "extra_objects"),
    [
        (
            b"BT /F1 12 Tf 10 20 Td (visible text) Tj ET",
            b"<< /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>",
            (),
        ),
        (
            b"q /Im0 Do Q",
            b"<< /XObject << /Im0 5 0 R >> >>",
            (
                b"5 0 obj << /Type /XObject /Subtype /Form /BBox [0 0 20 20] /Resources <<>> /Length 17 >>\n"
                b"stream\n0 0 20 20 re f\nendstream\nendobj\n",
            ),
        ),
        (
            b"/Shade0 sh",
            (
                b"<< /Shading << /Shade0 << /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 100 0] "
                b"/Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> "
                b"/Extend [true true] >> >> >>"
            ),
            (),
        ),
        (b"0 0 10 10 re f", b"<<>>", ()),
    ],
    ids=["text-show", "xobject", "shading", "painted-path"],
)
def test_rendering_content_operators_retain_the_page(
    payload: bytes,
    resources: bytes,
    extra_objects: tuple[bytes, ...],
    tmp_path: Path,
):
    damaged = _damaged_pdf_with_resources(payload, resources, *extra_objects)

    plans = generate_pdf_plans(damaged, parse_pdf(damaged))

    assert plans
    output = tmp_path / "renderable.pdf"
    output.write_bytes(apply_patch_plan(damaged, plans[0]))
    assert validate_pdf(output).metrics["non_blank_pages"] == 1


@pytest.mark.parametrize(
    "payload",
    [
        b"BT (fontless) Tj ET",
        b"/Im0 Do",
        b"/Shade0 sh",
        b"0 0 10 10 re BT f ET",
    ],
    ids=["fontless-text", "missing-xobject", "missing-shading", "paint-inside-text"],
)
def test_rendering_operators_without_usable_state_or_resources_do_not_qualify(payload: bytes):
    source = minimal_pdf(stream_payload=payload)
    damaged = source[: source.index(b"xref")]

    assert generate_pdf_plans(damaged, parse_pdf(damaged)) == ()


@pytest.mark.parametrize(
    ("payload", "resources", "extra_objects"),
    [
        (
            b"BT /F1 12 Tf (bogus font) Tj ET",
            b"<< /Font << /F1 << /Type /Font /Subtype /Bogus /BaseFont /Helvetica >> >> >>",
            (),
        ),
        (
            b"/Im0 Do",
            b"<< /XObject << /Im0 5 0 R >> >>",
            (
                b"5 0 obj << /Type /XObject /Subtype /Image /Width 1 /Height 1 "
                b"/ColorSpace /DeviceRGB /BitsPerComponent 8 >>\nendobj\n",
            ),
        ),
        (
            b"/Fm0 Do",
            b"<< /XObject << /Fm0 5 0 R >> >>",
            (b"5 0 obj << /Type /XObject /Subtype /Form /BBox [0 0 10 10] >>\nendobj\n",),
        ),
        (
            b"/Shade0 sh",
            b"<< /Shading << /Shade0 << /Type /Shading /ColorSpace /DeviceRGB >> >> >>",
            (),
        ),
        (
            b"/Shade0 sh",
            b"<< /Shading << /Shade0 << /Type /Shading /ShadingType 99 /ColorSpace /DeviceRGB >> >> >>",
            (),
        ),
    ],
    ids=["bogus-font", "streamless-image", "streamless-form", "shading-without-type", "invalid-shading-type"],
)
def test_malformed_rendering_resources_do_not_qualify(
    payload: bytes,
    resources: bytes,
    extra_objects: tuple[bytes, ...],
):
    damaged = _damaged_pdf_with_resources(payload, resources, *extra_objects)

    assert generate_pdf_plans(damaged, parse_pdf(damaged)) == ()


@pytest.mark.parametrize(
    ("payload", "resources", "extra_objects"),
    [
        (
            b"BT /F1 12 Tf (direct font) Tj ET",
            b"<< /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>",
            (),
        ),
        (
            b"BT /F1 12 Tf (indirect font) Tj ET",
            b"<< /Font << /F1 5 0 R >> >>",
            (b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",),
        ),
        (
            b"/Im0 Do",
            b"<< /XObject << /Im0 5 0 R >> >>",
            (
                b"5 0 obj << /Type /XObject /Subtype /Image /Width 1 /Height 1 "
                b"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Length 3 >>\n"
                b"stream\n\xff\x00\x00\nendstream\nendobj\n",
            ),
        ),
        (
            b"/Fm0 Do",
            b"<< /XObject << /Fm0 5 0 R >> >>",
            (
                b"5 0 obj << /Type /XObject /Subtype /Form /BBox [0 0 10 10] /Length 15 >>\n"
                b"stream\n0 0 10 10 re f\nendstream\nendobj\n",
            ),
        ),
        (
            b"/Shade0 sh",
            (
                b"<< /Shading << /Shade0 << /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 100 0] "
                b"/Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> >> >> >>"
            ),
            (),
        ),
        (
            b"/Shade0 sh",
            b"<< /Shading << /Shade0 5 0 R >> >>",
            (
                b"5 0 obj << /Type /Shading /ShadingType 2 /ColorSpace /DeviceRGB /Coords [0 0 100 0] "
                b"/Function << /FunctionType 2 /Domain [0 1] /C0 [1 0 0] /C1 [0 0 1] /N 1 >> >>\nendobj\n",
            ),
        ),
    ],
    ids=["direct-font", "indirect-font", "image-stream", "form-stream", "direct-shading", "indirect-shading"],
)
def test_usable_direct_and_indirect_resources_qualify(
    payload: bytes,
    resources: bytes,
    extra_objects: tuple[bytes, ...],
):
    damaged = _damaged_pdf_with_resources(payload, resources, *extra_objects)

    assert generate_pdf_plans(damaged, parse_pdf(damaged))


def test_indirect_image_mask_true_resource_qualifies_and_validates(tmp_path: Path):
    payload = b"q 0 g 100 0 0 100 10 10 cm /Mask0 Do Q"
    resources = b"<< /XObject << /Mask0 5 0 R >> >>"
    image_mask = (
        b"5 0 obj << /Type /XObject /Subtype /Image /Width 8 /Height 8 /ImageMask true "
        b"/BitsPerComponent 1 /Decode [1 0] /Length 8 >>\n"
        b"stream\n\xff\xff\xff\xff\xff\xff\xff\xff\nendstream\nendobj\n"
    )
    damaged = _damaged_pdf_with_resources(payload, resources, image_mask)

    plans = generate_pdf_plans(damaged, parse_pdf(damaged))

    assert plans
    output = tmp_path / "image-mask.pdf"
    output.write_bytes(apply_patch_plan(damaged, plans[0]))
    result = validate_pdf(output)
    assert result.loadable is True
    assert result.metrics["non_blank_pages"] == 1


@pytest.mark.parametrize(
    "image_mask",
    [b"bogus", b"/Maybe"],
    ids=["keyword", "name"],
)
def test_invalid_image_mask_values_do_not_fall_back_to_normal_image(image_mask: bytes):
    payload = b"/Im0 Do"
    resources = b"<< /XObject << /Im0 5 0 R >> >>"
    image = (
        b"5 0 obj << /Type /XObject /Subtype /Image /Width 1 /Height 1 "
        b"/ImageMask "
        + image_mask
        + b" /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length 3 >>\n"
        b"stream\n\xff\x00\x00\nendstream\nendobj\n"
    )
    damaged = _damaged_pdf_with_resources(payload, resources, image)

    assert generate_pdf_plans(damaged, parse_pdf(damaged)) == ()


def test_text_font_state_persists_across_text_objects():
    payload = b"BT /F1 12 Tf ET BT (persistent font) Tj ET"
    resources = b"<< /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>"
    damaged = _damaged_pdf_with_resources(payload, resources)

    assert generate_pdf_plans(damaged, parse_pdf(damaged))


def test_new_text_object_without_prior_font_state_does_not_qualify():
    payload = b"BT ET BT (still fontless) Tj ET"
    resources = b"<< /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>"
    damaged = _damaged_pdf_with_resources(payload, resources)

    assert generate_pdf_plans(damaged, parse_pdf(damaged)) == ()


def test_binary_inline_image_with_delimiter_byte_is_rendering_evidence():
    payload = b"q BI /W 1 /H 1 /BPC 8 /CS /RGB ID \xff>\x00 EI Q"
    source = minimal_pdf(stream_payload=payload)
    damaged = source[: source.index(b"xref")]

    assert generate_pdf_plans(damaged, parse_pdf(damaged))


@pytest.mark.parametrize(
    "payload",
    [
        b"BI /W 1 /H 1 /BPC 8 /CS /RGB ID \xff> EI",
        b"BI /W 1 /H 1 /BPC 8 /CS /RGB ID \xff>\x00 no-end-marker",
    ],
)
def test_malformed_inline_images_do_not_qualify(payload: bytes):
    source = minimal_pdf(stream_payload=payload)
    damaged = source[: source.index(b"xref")]

    assert generate_pdf_plans(damaged, parse_pdf(damaged)) == ()


def test_repeated_malformed_tj_arrays_are_scanned_in_bounded_time():
    payload = (
        b"BT /F1 12 Tf "
        + b"] TJ " * 6000
        + b"ET"
    )
    resources = b"<< /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>"
    damaged = _damaged_pdf_with_resources(payload, resources)

    started = time.perf_counter()
    plans = generate_pdf_plans(damaged, parse_pdf(damaged))
    elapsed = time.perf_counter() - started

    assert plans == ()
    assert elapsed < 1.0


def test_real_media_box_values_remain_numeric_in_canonical_output():
    source = minimal_pdf().replace(b"[0 0 200 200]", b"[0.5 0 200.25 200]")
    damaged = source[: source.index(b"xref")]

    plans = generate_pdf_plans(damaged, parse_pdf(damaged))

    assert plans
    candidate = apply_patch_plan(damaged, plans[0])
    assert b"/MediaBox [0.5 0 200.25 200]" in candidate
    assert b"/0.5" not in candidate
    assert b"/200.25" not in candidate


def test_source_preservation_counts_only_bytes_copied_verbatim():
    source = minimal_pdf(text="preservation payload")
    damaged = source[: source.index(b"xref")]
    graph = parse_pdf(damaged)
    stream = next(obj.stream for obj in graph.objects if obj.stream is not None)
    physical_object_bytes = sum(obj.end_offset - obj.offset for obj in graph.objects if obj.standalone)

    plan = generate_pdf_plans(damaged, graph)[0]

    expected = (stream.data_end_offset - stream.data_offset) / physical_object_bytes
    assert plan.source_preservation == pytest.approx(expected)
    assert 0.0 < plan.source_preservation < 1.0
    assert plan.estimated_cost > 0.0


def test_classic_xref_rejects_generation_outside_five_digit_in_use_range():
    source = minimal_pdf().replace(b"1 0 obj", b"1 100000 obj")
    graph = parse_pdf(source)

    with pytest.raises(ValueError, match="generation"):
        serialize_pdf(graph, (1, 2, 3, 4))


def test_canonical_serialization_is_deterministic():
    graph = parse_pdf(minimal_pdf())

    assert serialize_pdf(graph, (1, 2, 3, 4)) == serialize_pdf(graph, (1, 2, 3, 4))


def test_run_child_timeout_is_an_incomplete_parser_result(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    def time_out(*args, **kwargs):
        raise subprocess.TimeoutExpired("pdf-parser", 1)

    monkeypatch.setattr(pdf_validate.subprocess, "run", time_out)

    result, warnings = pdf_validate._run_child("pass", tmp_path / "input.pdf", "pikepdf")

    assert result == {"opened": False, "completed": False}
    assert warnings == ("pikepdf:timeout",)


@pytest.mark.parametrize("failed_child", ["pikepdf", "pypdf", "pypdfium2"])
def test_validator_rejects_late_child_errors(
    failed_child: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
):
    results = {
        "pikepdf": {"opened": True, "page_count": 1, "object_count": 4},
        "pypdf": {"opened": True, "page_count": 1, "dangling_refs": 0},
        "pypdfium2": {"opened": True, "rendered_pages": 1, "non_blank_pages": 1},
    }
    results[failed_child]["error"] = "LateChildError"

    def injected(script: str, path: Path, name: str):
        del script, path
        return results[name], (f"{name}:LateChildError",) if name == failed_child else ()

    monkeypatch.setattr(pdf_validate, "_run_child", injected)

    result = validate_pdf(tmp_path / "input.pdf")

    assert result.loadable is False
    assert result.structural_score < 1.0
    assert result.metrics["warning_count"] == 1


def test_repeated_parser_warnings_are_counted_without_deduplication(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
):
    def injected(script: str, path: Path, name: str):
        del script, path
        if name == "pikepdf":
            return {"opened": True, "page_count": 1, "object_count": 4}, ("pikepdf:repair", "pikepdf:repair")
        if name == "pypdf":
            return {"opened": True, "page_count": 1, "dangling_refs": 0}, ()
        return {"opened": True, "rendered_pages": 1, "non_blank_pages": 1}, ()

    monkeypatch.setattr(pdf_validate, "_run_child", injected)

    result = validate_pdf(tmp_path / "input.pdf")

    assert result.warnings == ("pikepdf:repair", "pikepdf:repair")
    assert result.metrics["warning_count"] == 2


def test_oversized_media_box_is_rejected_before_raster_allocation(tmp_path: Path):
    source = minimal_pdf().replace(b"[0 0 200 200]", b"[0 0 1000000 1000000]")
    path = tmp_path / "oversized.pdf"
    path.write_bytes(source)

    result = validate_pdf(path)

    assert result.loadable is False
    assert result.metrics["rendered_pages"] == 0
    assert any(warning == "pypdfium2:RenderLimitError" for warning in result.warnings)
