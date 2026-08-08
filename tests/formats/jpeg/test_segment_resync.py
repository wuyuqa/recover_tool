from __future__ import annotations

from tests.builders.jpeg import baseline_jpeg

from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.repair import generate_hard_jpeg_plans, generate_jpeg_plans


def test_length_repair_resynchronizes_after_declared_segment_end() -> None:
    source = baseline_jpeg(size=(32, 16))
    structure = parse_jpeg(source)
    dqt = next(segment for segment in structure.segments if segment.marker == 0xDB)
    damaged = source[: dqt.offset + 2] + b"\x00\x05" + source[dqt.offset + 4 :]

    plans = generate_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=3, allow_pixel_validation=False)

    assert any(plan.name == "jpeg.inferred_segment_length_repair" for plan in plans)


def test_length_repair_extends_a_premature_but_syntactically_valid_dqt() -> None:
    source = baseline_jpeg(size=(32, 16))
    structure = parse_jpeg(source)
    first_dqt, second_dqt = tuple(segment for segment in structure.segments if segment.marker == 0xDB)
    # The second table survives but its marker and length bytes do not.  The
    # first DQT is therefore locally valid, while the following table payload
    # is skipped until the next real marker.
    damaged = source[: second_dqt.offset] + source[second_dqt.offset + 4 :]

    plans = generate_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=3, allow_pixel_validation=False)

    assert any(plan.name == "jpeg.inferred_segment_length_repair" for plan in plans)


def test_hard_plans_publish_grammar_verified_missing_segment_length_bytes() -> None:
    source = baseline_jpeg(size=(32, 16))
    structure = parse_jpeg(source)
    dqt = next(segment for segment in structure.segments if segment.marker == 0xDB)
    damaged = source[: dqt.offset + 2] + source[dqt.offset + 4 :]

    plans = generate_hard_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=3)

    assert any(plan.name == "jpeg.inferred_missing_segment_bytes_repair" for plan in plans)
