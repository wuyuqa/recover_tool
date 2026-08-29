from __future__ import annotations

from pathlib import Path

from recover_tool.cli import main
from recover_tool.formats.jpeg.parse import parse_jpeg
from tests.builders.jpeg import baseline_jpeg


def test_long_search_cli_checkpoints_and_writes_best_prior_candidate(
    tmp_path: Path,
) -> None:
    clean = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    structure = parse_jpeg(clean)
    scan = structure.scans[0]
    frame_offset = structure.frames[0].offset
    dc0 = next(
        segment
        for segment in structure.huffman_segments
        if segment.payload and segment.payload[0] == 0
    )
    damaged = (
        clean[:frame_offset]
        + clean[dc0.offset : dc0.end_offset]
        + clean[scan.entropy_start : scan.entropy_end]
        + b"\xff\xd9"
    )
    source = tmp_path / "damaged"
    source.write_bytes(damaged)
    library = tmp_path / "library"
    library.mkdir()
    (library / "complete.jpg").write_bytes(clean)
    output = tmp_path / "best.jpg"
    store = tmp_path / "search.sqlite"

    result = main(
        [
            "jpeg-long-search",
            str(source),
            "--store",
            str(store),
            "--output",
            str(output),
            "--prior-candidates",
            "16",
            "--jpeg-prior-library",
            str(library),
        ]
    )

    assert result == 0
    assert output.is_file()
    assert store.is_file()
    assert parse_jpeg(output.read_bytes()).scans
