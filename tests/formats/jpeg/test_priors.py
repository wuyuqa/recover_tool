from io import BytesIO
from pathlib import Path

from recover_tool.formats.jpeg.coefficients import parse_huffman_tables
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.priors import (
    build_jpeg_prior_pack,
    build_optimized_jpeg_prior_pack,
    build_jpeg_prior_index,
    composite_headerless_jpeg_priors,
    group_headerless_sources,
    headerless_encoder_fingerprint,
    load_jpeg_prior_pack,
    matching_headerless_jpeg_priors,
    matching_jpeg_priors,
    matching_progressive_content_priors,
)
from tests.builders.jpeg import baseline_jpeg


def _headerless_source(complete: bytes, *, entropy_suffix: bytes = b"") -> bytes:
    parsed = parse_jpeg(complete)
    scan = parsed.scans[0]
    segments = tuple(
        complete[segment.offset : segment.end_offset]
        for segment in parsed.segments
        if segment.marker in {0xE0, 0xE1, 0xDB, 0xC4}
    )
    return (
        b"\xff\xd8"
        + b"".join(segments)
        + complete[scan.entropy_start : scan.entropy_end]
        + entropy_suffix
        + b"\xff\xd9"
    )


def test_groups_headerless_sources_by_surviving_encoder_evidence() -> None:
    complete = baseline_jpeg(size=(32, 32))
    first = _headerless_source(complete)
    second = _headerless_source(complete, entropy_suffix=b"different-entropy")
    changed = bytearray(first)
    dqt = parse_jpeg(first).quantization_segments[0]
    changed[dqt.offset + 5] ^= 1

    assert headerless_encoder_fingerprint(parse_jpeg(first)) is not None
    assert group_headerless_sources(
        {"first": first, "changed": bytes(changed), "second": second}
    ) == (("first", "second"),)


def test_malformed_surviving_huffman_payload_is_ignored_not_raised() -> None:
    dqt = bytes([0]) + bytes(range(1, 65))
    # Two one-bit canonical codes would use the reserved all-ones code.
    malformed_dht = bytes([0]) + b"\x02" + b"\x00" * 15 + b"\x00\x01"
    source = (
        b"\xff\xdb" + (len(dqt) + 2).to_bytes(2, "big") + dqt
        + b"\xff\xc4" + (len(malformed_dht) + 2).to_bytes(2, "big") + malformed_dht
    )

    assert composite_headerless_jpeg_priors(parse_jpeg(source), (), max_candidates=4) == ()


def test_prior_index_matches_complete_jpeg_with_same_source_fingerprints(tmp_path: Path) -> None:
    complete = baseline_jpeg(size=(16, 16))
    library = tmp_path / "library"
    library.mkdir()
    (library / "complete.jpg").write_bytes(complete)

    priors = build_jpeg_prior_index((library,))

    assert len(priors) == 1
    assert matching_jpeg_priors(complete, parse_jpeg(complete), priors) == priors


def test_prior_index_accepts_complete_jpeg_without_extension(tmp_path: Path) -> None:
    library = tmp_path / "competition-library"
    library.mkdir()
    complete = baseline_jpeg(size=(16, 16))
    (library / "08_6").write_bytes(complete)
    (library / "notes.bin").write_bytes(b"not a JPEG")

    priors = build_jpeg_prior_index((library,))

    assert len(priors) == 1
    assert priors[0].data == complete


def test_prior_index_accepts_complete_jpeg_without_soi_or_extension(tmp_path: Path) -> None:
    library = tmp_path / "competition-library"
    library.mkdir()
    complete = baseline_jpeg(size=(16, 16))
    (library / "08_6").write_bytes(complete[2:])

    priors = build_jpeg_prior_index((library,))

    assert len(priors) == 1
    assert priors[0].data == complete[2:]


def test_progressive_content_prior_requires_unique_delete_only_match(tmp_path: Path) -> None:
    from PIL import Image

    payload = BytesIO()
    Image.new("RGB", (32, 24), (17, 83, 149)).save(payload, format="JPEG", progressive=True)
    complete = payload.getvalue()
    structure = parse_jpeg(complete)
    sof = next(segment for segment in structure.segments if segment.marker == 0xC2)
    damaged = complete[: sof.offset] + complete[sof.end_offset :]
    library = tmp_path / "library"
    library.mkdir()
    (library / "same-source.jpg").write_bytes(complete)
    (library / "different.jpg").write_bytes(baseline_jpeg(size=(32, 24)))

    priors = build_jpeg_prior_index((library,))

    assert matching_progressive_content_priors(damaged, parse_jpeg(damaged), priors) == (
        next(prior for prior in priors if prior.data == complete),
    )


def test_prior_pack_is_content_free_and_deduplicates_headers(tmp_path: Path) -> None:
    library = tmp_path / "library"
    library.mkdir()
    complete = baseline_jpeg(size=(16, 16))
    (library / "one.jpg").write_bytes(complete)
    (library / "two.jpeg").write_bytes(complete)
    pack_path = tmp_path / "training-priors.json"

    pack = build_jpeg_prior_pack(
        (library,), pack_path, origin="training_reference", license_name="internal-training", source_name="training-reference"
    )
    raw = pack_path.read_text(encoding="utf-8")

    assert len(pack.priors) == 1
    assert pack.priors[0].occurrences == 2
    assert pack.priors[0].data is None
    assert '"data"' not in raw and "one.jpg" not in raw and "two.jpeg" not in raw
    loaded = load_jpeg_prior_pack(pack_path)
    assert loaded[0].record_id == pack.priors[0].record_id
    assert loaded[0].pack_id == pack.pack_id
    assert matching_jpeg_priors(complete, parse_jpeg(complete), loaded) == loaded


def test_headerless_prior_search_combines_independent_huffman_tables(tmp_path: Path) -> None:
    from PIL import Image

    library = tmp_path / "library"
    library.mkdir()
    for index, pixel in enumerate(
        (
            lambda x, y: ((x * 17 + y * 3) & 255, (x * 5) & 255, (y * 11) & 255),
            lambda x, y: (255 if (x + y) & 1 else 0, (x * y) & 255, (x * 13 + y * 7) & 255),
        )
    ):
        image = Image.new("RGB", (32, 32))
        image.putdata([pixel(x, y) for y in range(32) for x in range(32)])
        output = BytesIO()
        image.save(output, format="JPEG", quality=85, optimize=True)
        (library / f"optimized-{index}.jpg").write_bytes(output.getvalue())

    priors = build_jpeg_prior_index((library,))
    assert len(priors) == 2
    first = parse_jpeg(priors[0].data or b"")
    scan = first.scans[0]
    surviving = first.huffman_segments[0]
    damaged = (
        (priors[0].data or b"")[: first.frames[0].offset]
        + (priors[0].data or b"")[surviving.offset : surviving.end_offset]
        + (priors[0].data or b"")[scan.entropy_start : scan.entropy_end]
        + b"\xff\xd9"
    )

    candidates = composite_headerless_jpeg_priors(parse_jpeg(damaged), priors, max_candidates=256)

    original_headers = {prior.header for prior in priors}
    assert any(candidate.header not in original_headers for candidate in candidates)
    visible_tables = {
        (table.table_class, table.table_id): (table.counts, table.symbols)
        for table in parse_huffman_tables(surviving.payload)
    }
    assert all(
        all(
            candidate_tables.get(selector) == signature
            for selector, signature in visible_tables.items()
        )
        for candidate in candidates
        for candidate_tables in ({
            (table.table_class, table.table_id): (table.counts, table.symbols)
            for segment in parse_jpeg(candidate.header + b"\xff\xd9").huffman_segments
            for table in parse_huffman_tables(segment.payload)
        },)
    )


def test_headerless_prior_matching_ignores_dqt_segment_grouping(tmp_path: Path) -> None:
    complete = baseline_jpeg(size=(16, 16))
    parsed = parse_jpeg(complete)
    assert len(parsed.quantization_segments) == 2
    merged_payload = b"".join(segment.payload for segment in parsed.quantization_segments)
    merged_dqt = b"\xff\xdb" + (len(merged_payload) + 2).to_bytes(2, "big") + merged_payload
    visible_dht = parsed.huffman_segments[0]
    scan = parsed.scans[0]
    damaged = (
        b"\xff\xd8"
        + merged_dqt
        + complete[visible_dht.offset : visible_dht.end_offset]
        + complete[scan.entropy_start : scan.entropy_end]
        + b"\xff\xd9"
    )
    library = tmp_path / "library"
    library.mkdir()
    (library / "complete.jpg").write_bytes(complete)
    priors = build_jpeg_prior_index((library,))

    assert matching_headerless_jpeg_priors(damaged, parse_jpeg(damaged), priors) == priors


def test_composite_prior_uses_source_visible_dht_absent_from_library(tmp_path: Path) -> None:
    complete = baseline_jpeg(size=(16, 16))
    parsed = parse_jpeg(complete)
    scan = parsed.scans[0]
    source_table = next(
        table
        for segment in parsed.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if (table.table_class, table.table_id) == (0, 1)
    )
    source_payload = (
        bytes([0x01])
        + bytes(source_table.counts)
        + bytes(reversed(source_table.symbols))
    )
    source_dht = b"\xff\xc4" + (len(source_payload) + 2).to_bytes(2, "big") + source_payload
    damaged = (
        complete[: parsed.frames[0].offset]
        + source_dht
        + complete[scan.entropy_start : scan.entropy_end]
        + b"\xff\xd9"
    )
    library = tmp_path / "library"
    library.mkdir()
    (library / "complete.jpg").write_bytes(complete)
    priors = build_jpeg_prior_index((library,))

    candidates = composite_headerless_jpeg_priors(parse_jpeg(damaged), priors, max_candidates=32)

    assert candidates
    assert all(
        _candidate_tables(candidate).get((0, 1))
        == (source_table.counts, tuple(reversed(source_table.symbols)))
        for candidate in candidates
    )


def _candidate_tables(candidate: object) -> dict[tuple[int, int], tuple[tuple[int, ...], tuple[int, ...]]]:
    return {
        (table.table_class, table.table_id): (table.counts, table.symbols)
        for segment in parse_jpeg(candidate.header + b"\xff\xd9").huffman_segments
        for table in parse_huffman_tables(segment.payload)
    }


def test_optimized_prior_pack_derives_content_free_structural_variants(tmp_path: Path) -> None:
    from PIL import Image

    source = tmp_path / "source"
    source.mkdir()
    image = Image.new("RGB", (64, 48))
    image.putdata([
        ((x * 7 + y * 3) & 255, (x * y) & 255, (x * 11 + y * 13) & 255)
        for y in range(48)
        for x in range(64)
    ])
    image.save(source / "input.png")
    output = tmp_path / "derived.json"

    pack = build_optimized_jpeg_prior_pack(
        (source,),
        output,
        quality=95,
        origin="user_library",
        license_name="user-provided",
        source_name="derived-test",
    )

    assert len(pack.priors) >= 3
    assert all(prior.data is None for prior in pack.priors)
    raw = output.read_text(encoding="utf-8")
    assert "input.png" not in raw and '"data"' not in raw


def test_composite_search_prioritizes_joint_encoder_table_sets(tmp_path: Path) -> None:
    from PIL import Image
    from recover_tool.formats.jpeg.priors import _header_with_huffman_tables

    library = tmp_path / "library"
    library.mkdir()
    for index in range(2):
        image = Image.new("RGB", (32 + index * 16, 32))
        image.putdata([
            ((x * (7 + index)) & 255, (x * y + index * 31) & 255, (y * (13 + index)) & 255)
            for y in range(32)
            for x in range(32 + index * 16)
        ])
        buffer = BytesIO()
        image.save(buffer, format="JPEG", quality=95, optimize=True, subsampling=2)
        (library / f"source-{index}.jpg").write_bytes(buffer.getvalue())
    priors = build_jpeg_prior_index((library,))
    source_structure = parse_jpeg(priors[0].data or b"")
    source_scan = source_structure.scans[0]
    visible = next(
        table
        for segment in source_structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if (table.table_class, table.table_id) == (0, 1)
    )
    visible = parse_huffman_tables(
        bytes([0x01]) + bytes(visible.counts) + bytes(reversed(visible.symbols))
    )[0]
    payload = bytes([0x01]) + bytes(visible.counts) + bytes(visible.symbols)
    dht = b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload
    damaged = (
        (priors[0].data or b"")[: source_structure.frames[0].offset]
        + dht
        + (priors[0].data or b"")[source_scan.entropy_start : source_scan.entropy_end]
        + b"\xff\xd9"
    )
    expected = set()
    for prior in priors:
        tables = [
            table
            for segment in parse_jpeg(prior.header + b"\xff\xd9").huffman_segments
            for table in parse_huffman_tables(segment.payload)
        ]
        tables = [visible if (table.table_class, table.table_id) == (0, 1) else table for table in tables]
        expected.add(_header_with_huffman_tables(prior, tuple(tables)))

    candidates = composite_headerless_jpeg_priors(parse_jpeg(damaged), priors, max_candidates=2)

    assert {candidate.header for candidate in candidates} == expected


def test_composite_search_tries_one_missing_table_substitution_before_cartesian_mix(tmp_path: Path) -> None:
    from PIL import Image

    library = tmp_path / "library"
    library.mkdir()
    for index in range(3):
        image = Image.new("RGB", (32 + index * 16, 32))
        image.putdata([
            ((x * (5 + index)) & 255, (x * y + index * 47) & 255, (y * (9 + index)) & 255)
            for y in range(32)
            for x in range(32 + index * 16)
        ])
        buffer = BytesIO()
        image.save(buffer, format="JPEG", quality=95, optimize=True, subsampling=2)
        (library / f"source-{index}.jpg").write_bytes(buffer.getvalue())
    priors = build_jpeg_prior_index((library,))
    parsed = parse_jpeg(priors[0].data or b"")
    scan = parsed.scans[0]
    dc1 = next(
        table
        for segment in parsed.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if (table.table_class, table.table_id) == (0, 1)
    )
    payload = bytes([0x01]) + bytes(dc1.counts) + bytes(dc1.symbols)
    dht = b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload
    damaged = (
        (priors[0].data or b"")[: parsed.frames[0].offset]
        + dht
        + (priors[0].data or b"")[scan.entropy_start : scan.entropy_end]
        + b"\xff\xd9"
    )

    candidates = composite_headerless_jpeg_priors(parse_jpeg(damaged), priors, max_candidates=4)
    base_tables = _candidate_tables(candidates[0])
    substituted_tables = _candidate_tables(candidates[3])

    assert {
        selector
        for selector in base_tables
        if base_tables[selector] != substituted_tables[selector]
    } == {(0, 0)}


def test_lightweight_composite_candidates_do_not_materialize_headers(tmp_path: Path, monkeypatch) -> None:
    """Candidate enumeration must not serialize a JPEG before entropy verification."""
    from PIL import Image
    import recover_tool.formats.jpeg.priors as prior_module

    library = tmp_path / "library"
    library.mkdir()
    payload = BytesIO()
    Image.new("RGB", (32, 32), (23, 71, 149)).save(
        payload, format="JPEG", quality=95, optimize=True, subsampling=2
    )
    clean = payload.getvalue()
    (library / "source.jpg").write_bytes(clean)
    priors = build_jpeg_prior_index((library,))
    parsed = parse_jpeg(clean)
    scan = parsed.scans[0]
    visible = next(
        table
        for segment in parsed.huffman_segments
        for table in parse_huffman_tables(segment.payload)
        if (table.table_class, table.table_id) == (0, 0)
    )
    table_payload = bytes([0]) + bytes(visible.counts) + bytes(visible.symbols)
    dht = b"\xff\xc4" + (len(table_payload) + 2).to_bytes(2, "big") + table_payload
    damaged = clean[: parsed.frames[0].offset] + dht + clean[scan.entropy_start : scan.entropy_end] + b"\xff\xd9"

    def fail_if_materialized(*_args, **_kwargs):
        raise AssertionError("header materialized during lightweight enumeration")

    monkeypatch.setattr(prior_module, "_header_with_huffman_tables", fail_if_materialized)

    candidates = prior_module.composite_headerless_jpeg_table_candidates(
        parse_jpeg(damaged), priors, max_candidates=8
    )

    assert candidates
    assert all(candidate.tables for candidate in candidates)
