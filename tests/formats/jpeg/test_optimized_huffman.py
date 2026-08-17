from __future__ import annotations

from io import BytesIO

from PIL import Image

from recover_tool.formats.jpeg.coefficients import parse_huffman_tables
from recover_tool.formats.jpeg.optimized_huffman import (
    generate_optimal_huffman_table,
    solve_optimized_huffman,
)
from recover_tool.formats.jpeg.parse import parse_jpeg


def _optimized_420_jpeg() -> tuple[bytes, bytes, tuple[object, ...]]:
    image = Image.new("RGB", (32, 16))
    image.putdata(
        [
            ((x * 19 + y * 3) % 256, (x * 7 + y * 23) % 256, (x * 13 + y * 11) % 256)
            for y in range(16)
            for x in range(32)
        ]
    )
    output = BytesIO()
    image.save(output, format="JPEG", quality=95, subsampling=2, optimize=True, progressive=False)
    data = output.getvalue()
    structure = parse_jpeg(data)
    scan = next(item for item in structure.scans if item.valid)
    tables = tuple(
        table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
    )
    return data, data[scan.entropy_start : scan.entropy_end], tables


def test_four_y_blocks_keep_independent_boundaries_before_chroma() -> None:
    _, entropy, tables = _optimized_420_jpeg()

    proofs = solve_optimized_huffman(entropy, tables, horizons=(1, 2), beam_size=64)

    proof = next(item for item in proofs if item.roundtrip_exact)
    first = proof.boundaries[:6]
    assert [(item.component, item.block_index) for item in first] == [
        (1, 0),
        (1, 1),
        (1, 2),
        (1, 3),
        (2, 0),
        (3, 0),
    ]
    assert all(left.end_bit == right.start_bit for left, right in zip(first, first[1:]))
    assert proof.mcu_count == 2
    assert proof.clean_end


def test_optimized_jpeg_tables_are_a_frequency_fixed_point() -> None:
    _, entropy, tables = _optimized_420_jpeg()

    proof = next(
        item
        for item in solve_optimized_huffman(entropy, tables, horizons=(1, 2), beam_size=64)
        if item.roundtrip_exact
    )

    assert proof.fixed_point
    assert proof.clean_end


def test_optimal_table_generation_is_deterministic_and_length_limited() -> None:
    frequencies = tuple((index + 1) ** 3 if index < 64 else 0 for index in range(256))

    first = generate_optimal_huffman_table(frequencies, 1, 0)
    second = generate_optimal_huffman_table(frequencies, 1, 0)

    assert first == second
    assert max(code.bit_length for code in first.codes) <= 16
    assert set(first.symbols) == set(range(64))
