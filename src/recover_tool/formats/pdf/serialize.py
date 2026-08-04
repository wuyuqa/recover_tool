from __future__ import annotations

from dataclasses import dataclass

from recover_tool.formats.pdf.model import PdfGraph, PdfObject, PdfReal, PdfValue

_MAX_CLASSIC_XREF_OBJECT = 100_000
_MAX_CLASSIC_XREF_GENERATION = 65_534


@dataclass(frozen=True, slots=True)
class CanonicalObject:
    number: int
    generation: int
    body: bytes
    source_ranges: tuple[tuple[int, int], ...] = ()


def _is_reference(value: PdfValue) -> bool:
    return (
        isinstance(value, tuple)
        and len(value) == 3
        and isinstance(value[0], int)
        and isinstance(value[1], int)
        and value[2] == b"R"
    )


def serialize_value(value: PdfValue) -> bytes:
    if value is None:
        return b"null"
    if value is True:
        return b"true"
    if value is False:
        return b"false"
    if isinstance(value, int):
        return str(value).encode("ascii")
    if isinstance(value, PdfReal):
        return value.lexeme
    if isinstance(value, bytes):
        if value.startswith((b"(", b"<")) or value in {b"true", b"false", b"null"}:
            return value
        return b"/" + value
    if _is_reference(value):
        return f"{value[0]} {value[1]} R".encode("ascii")
    if isinstance(value, tuple) and all(
        isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], bytes)
        for item in value
    ):
        return serialize_dictionary(value)  # type: ignore[arg-type]
    if isinstance(value, tuple):
        return b"[" + b" ".join(serialize_value(item) for item in value) + b"]"
    raise ValueError("unsupported parsed PDF value")


def serialize_dictionary(
    entries: tuple[tuple[bytes, PdfValue], ...],
    *,
    overrides: dict[bytes, PdfValue] | None = None,
    drop: frozenset[bytes] = frozenset(),
) -> bytes:
    replacements = overrides or {}
    emitted: set[bytes] = set()
    parts: list[bytes] = []
    for key, value in entries:
        if key in emitted or key in drop or key == b"Linearized":
            continue
        emitted.add(key)
        parts.append(b"/" + key + b" " + serialize_value(replacements.get(key, value)))
    for key, value in replacements.items():
        if key not in emitted and key not in drop and key != b"Linearized":
            parts.append(b"/" + key + b" " + serialize_value(value))
    return b"<< " + b" ".join(parts) + b" >>"


def canonical_object_from_source(graph: PdfGraph, obj: PdfObject) -> CanonicalObject:
    if not obj.standalone:
        raise ValueError("container-backed objects cannot be serialized standalone")
    if not valid_classic_object_key(obj.number, obj.generation):
        raise ValueError("object number or generation exceeds classic xref range")
    source_end = min(graph.data_length, len(graph.source))
    if not (
        0 <= obj.offset < obj.end_offset <= source_end
        and obj.offset <= obj.body_offset <= obj.body_end_offset <= obj.end_offset
    ):
        raise ValueError("object range is outside source bytes")
    if obj.stream is not None:
        if not obj.stream.valid:
            raise ValueError("stream boundary is ambiguous")
        if not (
            obj.body_offset <= obj.stream.marker_offset < obj.stream.data_offset
            <= obj.stream.data_end_offset <= obj.stream.end_marker_offset
            <= obj.body_end_offset
        ):
            raise ValueError("stream range is outside source bytes")
        payload = graph.source[obj.stream.data_offset : obj.stream.data_end_offset]
        if len(payload) != obj.stream.data_end_offset - obj.stream.data_offset:
            raise ValueError("stream range is outside source bytes")
        dictionary = serialize_dictionary(
            obj.dictionary,
            overrides={b"Length": len(payload)},
            drop=frozenset({b"Linearized"}),
        )
        return CanonicalObject(
            obj.number,
            obj.generation,
            dictionary + b"\nstream\n" + payload + b"\nendstream",
            ((obj.stream.data_offset, obj.stream.data_end_offset),) if payload else (),
        )
    dictionary_body = obj.body_kind == "DICT_START"
    if dictionary_body:
        body = serialize_dictionary(obj.dictionary, drop=frozenset({b"Linearized"}))
    else:
        raw_body = graph.source[obj.body_offset : obj.body_end_offset]
        leading = len(raw_body) - len(raw_body.lstrip())
        trailing = len(raw_body.rstrip())
        body = raw_body[leading:trailing]
    if not body:
        raise ValueError("object has no serializable body")
    source_ranges = () if dictionary_body else ((obj.body_offset + leading, obj.body_offset + trailing),)
    return CanonicalObject(obj.number, obj.generation, body, source_ranges)


def valid_classic_object_key(number: int, generation: int) -> bool:
    return 1 <= number <= _MAX_CLASSIC_XREF_OBJECT and 0 <= generation <= _MAX_CLASSIC_XREF_GENERATION


def serialize_canonical(objects: tuple[CanonicalObject, ...], root: tuple[int, int]) -> bytes:
    if not objects:
        raise ValueError("at least one object is required")
    ordered = tuple(sorted(objects, key=lambda item: (item.number, item.generation)))
    numbers = [item.number for item in ordered]
    if len(numbers) != len(set(numbers)):
        raise ValueError("object numbers must be unique")
    if any(not valid_classic_object_key(item.number, item.generation) for item in ordered):
        raise ValueError("object number or generation exceeds classic xref range")
    maximum = max(numbers)
    if maximum < 1 or maximum > _MAX_CLASSIC_XREF_OBJECT:
        raise ValueError("object number exceeds bounded classic xref range")
    if root not in {(item.number, item.generation) for item in ordered}:
        raise ValueError("Root must reference a serialized object")

    output = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: dict[int, tuple[int, int]] = {}
    for item in ordered:
        offsets[item.number] = (len(output), item.generation)
        output.extend(f"{item.number} {item.generation} obj\n".encode("ascii"))
        output.extend(item.body)
        output.extend(b"\nendobj\n")

    xref_offset = len(output)
    output.extend(f"xref\n0 {maximum + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for number in range(1, maximum + 1):
        if number in offsets:
            offset, generation = offsets[number]
            output.extend(f"{offset:010d} {generation:05d} n \n".encode("ascii"))
        else:
            output.extend(b"0000000000 00000 f \n")
    output.extend(
        f"trailer\n<< /Size {maximum + 1} /Root {root[0]} {root[1]} R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return bytes(output)


def serialize_pdf(graph: PdfGraph, selected_object_numbers: tuple[int, ...]) -> bytes:
    selected = set(selected_object_numbers)
    by_number: dict[int, PdfObject] = {}
    for obj in graph.objects:
        if obj.number not in selected:
            continue
        if not obj.standalone or obj.number in by_number:
            raise ValueError("selected object is not an unambiguous physical object")
        by_number[obj.number] = obj
    if selected != set(by_number):
        raise ValueError("selected object number is missing")
    catalogs = [obj for obj in by_number.values() if dict(obj.dictionary).get(b"Type") == b"Catalog"]
    if len(catalogs) != 1:
        raise ValueError("exactly one selected Catalog is required")
    objects = tuple(canonical_object_from_source(graph, by_number[number]) for number in sorted(selected))
    root = catalogs[0]
    return serialize_canonical(objects, (root.number, root.generation))
