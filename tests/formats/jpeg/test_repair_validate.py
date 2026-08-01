from __future__ import annotations

from recover_tool.core.model import DamagePrecision, PatchOpKind
from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.repair import diagnose_jpeg, generate_jpeg_plans
from recover_tool.formats.jpeg.validate import validate_jpeg
from tests.builders.jpeg import baseline_jpeg


def _without_progressive_ac_tables(source: bytes) -> bytes:
    structure = parse_jpeg(source)
    ac_segments = [
        segment
        for segment in structure.huffman_segments
        if segment.payload and segment.payload[0] >> 4 == 1
    ]
    output = source
    for segment in reversed(ac_segments):
        output = output[: segment.offset] + output[segment.end_offset :]
    return output


def test_missing_soi_and_eoi_are_restored_without_changing_middle_bytes():
    clean = baseline_jpeg(size=(24, 16), color=(50, 60, 70))
    damaged = clean[2:-2]

    plans = generate_jpeg_plans(damaged, parse_jpeg(damaged))

    repaired = apply_patch_plan(damaged, plans[0])
    assert repaired[:2] == b"\xff\xd8"
    assert repaired[-2:] == b"\xff\xd9"
    assert repaired[2:-2] == damaged
    assert plans[0].assumptions == ()


def test_only_boundary_soi_and_eoi_satisfy_marker_repair_checks():
    clean = baseline_jpeg()
    damaged = b"\xff\xd9" + clean[2:-2] + b"\xff\xd8"
    structure = parse_jpeg(damaged)

    issues = diagnose_jpeg(damaged, structure)
    repaired = apply_patch_plan(damaged, generate_jpeg_plans(damaged, structure)[0])

    assert any(issue.category == "jpeg.missing_soi" and (issue.offset, issue.end_offset) == (0, 0) for issue in issues)
    assert any(
        issue.category == "jpeg.missing_eoi" and (issue.offset, issue.end_offset) == (len(damaged), len(damaged))
        for issue in issues
    )
    assert repaired.startswith(b"\xff\xd8")
    assert repaired.endswith(b"\xff\xd9")


def test_truncated_dqt_payload_has_bounded_diagnosis_without_guessed_replacement():
    clean = baseline_jpeg()
    dqt = next(segment for segment in parse_jpeg(clean).segments if segment.marker == 0xDB)
    damaged = clean[: dqt.offset + 10] + clean[dqt.offset + 12 :]
    structure = parse_jpeg(damaged)

    issues = diagnose_jpeg(damaged, structure)
    plans = generate_jpeg_plans(damaged, structure)

    assert any(
        issue.category == "jpeg.segment_length_mismatch"
        and issue.precision is DamagePrecision.BOUNDED
        for issue in issues
    )
    assert not any(
        operation.kind is PatchOpKind.REPLACE and operation.offset == dqt.offset + 2
        for plan in plans
        for operation in plan.operations
    )


def test_dqt_data_that_resembles_a_marker_does_not_trigger_a_length_repair():
    payload = b"\x00\xff\xc0" + b"\x01" * 62
    dqt = b"\xff\xdb" + (len(payload) + 2).to_bytes(2, "big") + payload
    source = b"\xff\xd8" + dqt + b"\xff\xd9"

    issues = diagnose_jpeg(source, parse_jpeg(source))

    assert not any(issue.category == "jpeg.segment_length_mismatch" for issue in issues)


def test_tier_one_repair_validates_with_strict_pillow_loading(tmp_path):
    damaged = baseline_jpeg(size=(24, 16), color=(50, 60, 70))[2:-2]
    plan = generate_jpeg_plans(damaged, parse_jpeg(damaged))[0]
    repaired_path = tmp_path / "repaired.jpg"
    repaired_path.write_bytes(apply_patch_plan(damaged, plan))

    result = validate_jpeg(repaired_path)

    assert result.loadable is True
    assert result.metrics["decoded_pixels"] == result.metrics["width"] * result.metrics["height"]
    assert result.metrics["scan_count"] >= 1
    assert result.metrics["warning_count"] == len(result.warnings)
    assert result.content_yield > 0.0


def test_in_bounds_dht_length_mismatch_is_diagnosed_and_repaired_from_source_offsets():
    clean = baseline_jpeg()
    dht = parse_jpeg(clean).huffman_segments[0]
    damaged = (
        clean[: dht.offset + 2]
        + (dht.length + 2).to_bytes(2, "big")
        + clean[dht.offset + 4 :]
    )

    issues = diagnose_jpeg(damaged, parse_jpeg(damaged))
    plan = next(
        plan
        for plan in generate_jpeg_plans(damaged, parse_jpeg(damaged))
        if plan.name == "jpeg.inferred_segment_length_repair"
    )

    assert any(issue.category == "jpeg.segment_length_mismatch" for issue in issues)
    assert apply_patch_plan(damaged, plan) == clean
    assert plan.source_preservation == (len(damaged) - 2) / len(damaged)


def test_progressive_dc_scans_do_not_require_ac_huffman_tables():
    damaged = _without_progressive_ac_tables(baseline_jpeg(progressive=True))
    structure = parse_jpeg(damaged)
    dc_scan = next(scan for scan in structure.scans if scan.spectral_start == 0)

    issues = diagnose_jpeg(damaged, structure)
    dc_selector_offsets = {
        dc_scan.offset + 6 + index * 2
        for index in range(len(dc_scan.components))
    }

    assert any("missing ac Huffman table" in issue.evidence[0].detail for issue in issues)
    assert not any(
        issue.category == "jpeg.missing_huffman_table_reference"
        and issue.offset in dc_selector_offsets
        for issue in issues
    )


def test_validation_failure_has_deterministic_reason_and_complete_metrics(tmp_path):
    invalid_path = tmp_path / "invalid.jpg"
    invalid_path.write_bytes(b"\xff\xd8")

    result = validate_jpeg(invalid_path)

    assert result.loadable is False
    assert result.warnings == ("validation_error:UnidentifiedImageError",)
    assert result.metrics["warning_count"] == len(result.warnings)
    assert set(result.metrics) == {
        "width",
        "height",
        "decoded_pixels",
        "non_uniform_pixels",
        "scan_count",
        "warning_count",
    }
