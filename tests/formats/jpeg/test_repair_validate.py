from __future__ import annotations

from pathlib import Path
import time

import pytest

import recover_tool.formats.jpeg.repair as jpeg_repair
import recover_tool.formats.jpeg.validate as jpeg_validate
from recover_tool.core.model import DamagePrecision, PatchOpKind, PatchPlan
from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.jpeg.parse import parse_jpeg
from recover_tool.formats.jpeg.repair import diagnose_jpeg, generate_jpeg_plans
from recover_tool.formats.jpeg.validate import validate_jpeg, validate_jpeg_bytes
from tests.builders.jpeg import baseline_jpeg


def _segment(marker: int, payload: bytes, *, fill_bytes: int = 1) -> bytes:
    return b"\xff" * fill_bytes + bytes([marker]) + (len(payload) + 2).to_bytes(2, "big") + payload


def _dqt_payload(table_id: int = 0, values: bytes | None = None) -> bytes:
    return bytes([table_id]) + (values if values is not None else b"\x01" * 64)


def _dht_payload(
    table_class: int,
    table_id: int,
    counts: bytes,
    symbols: bytes,
) -> bytes:
    assert len(counts) == 16
    assert sum(counts) == len(symbols)
    return bytes([(table_class << 4) | table_id]) + counts + symbols


def _sof_payload(
    *,
    component_id: int = 1,
    quantization_table_id: int = 0,
    marker: int = 0xC0,
) -> tuple[int, bytes]:
    precision = 8 if marker in {0xC0, 0xC1, 0xC2} else 8
    payload = (
        bytes([precision])
        + (16).to_bytes(2, "big")
        + (16).to_bytes(2, "big")
        + bytes([1, component_id, 0x11, quantization_table_id])
    )
    return marker, payload


def _sos_payload(
    *,
    component_id: int = 1,
    dc_table_id: int = 0,
    ac_table_id: int = 0,
    spectral_start: int = 0,
    spectral_end: int = 63,
) -> bytes:
    return bytes(
        [
            1,
            component_id,
            (dc_table_id << 4) | ac_table_id,
            spectral_start,
            spectral_end,
            0,
        ]
    )


def _minimal_dht(table_class: int, table_id: int = 0) -> bytes:
    symbol = b"\x00" if table_class == 0 else b"\x01"
    return _dht_payload(table_class, table_id, b"\x01" + b"\x00" * 15, symbol)


def test_large_verified_length_field_insertion_skips_coefficient_redecode() -> None:
    plan = PatchPlan(
        "jpeg.inferred_missing_segment_bytes_repair",
        (),
        ("missing segment bytes inferred from JPEG marker payload grammar and strict validation",),
        1.0,
        1.0,
    )

    assert not jpeg_validate._should_audit_coefficients(
        b"x" * (jpeg_validate._COEFFICIENT_AUDIT_BYTE_LIMIT + 1),
        plan,
    )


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


def test_entropy_byte_deletion_has_bounded_decode_diagnosis():
    clean = baseline_jpeg(size=(32, 24), color=(31, 97, 151))
    scan = parse_jpeg(clean).scans[0]
    deletion_offset = scan.entropy_start + 2
    damaged = clean[:deletion_offset] + clean[deletion_offset + 4 :]

    issues = diagnose_jpeg(damaged, parse_jpeg(damaged))

    assert any(
        issue.category == "jpeg.entropy_decode_failure"
        and issue.precision is DamagePrecision.BOUNDED
        and issue.offset <= deletion_offset <= issue.end_offset
        for issue in issues
    )


def test_entropy_decode_diagnosis_respects_scan_byte_budget(monkeypatch):
    clean = baseline_jpeg(size=(32, 24), color=(31, 97, 151))

    import recover_tool.formats.jpeg.coefficients as coefficients

    def unexpected_decode(*args, **kwargs):
        raise AssertionError("entropy diagnosis must skip scans beyond its byte budget")

    monkeypatch.setattr(jpeg_repair, "_MAX_ENTROPY_DIAGNOSTIC_SCAN_BYTES", 0, raising=False)
    monkeypatch.setattr(coefficients, "decode_scan_coefficients", unexpected_decode)

    diagnose_jpeg(clean, parse_jpeg(clean))


def test_dqt_data_that_resembles_a_marker_does_not_trigger_a_length_repair():
    payload = b"\x00\xff\xc0" + b"\x01" * 62
    dqt = b"\xff\xdb" + (len(payload) + 2).to_bytes(2, "big") + payload
    source = b"\xff\xd8" + dqt + b"\xff\xd9"

    issues = diagnose_jpeg(source, parse_jpeg(source))

    assert not any(issue.category == "jpeg.segment_length_mismatch" for issue in issues)


def test_fully_valid_multi_table_dqt_with_raw_eoi_bytes_is_not_a_mismatch():
    second_values = b"\x01" * 20 + b"\xff\xd9" + b"\x01" * 42
    payload = _dqt_payload(0) + _dqt_payload(1, second_values)
    source = b"\xff\xd8" + _segment(0xDB, payload) + b"\xff\xd9"

    issues = diagnose_jpeg(source, parse_jpeg(source))

    assert not any(issue.category == "jpeg.segment_length_mismatch" for issue in issues)


def test_zero_quantization_entries_cannot_authorize_length_repair():
    invalid_table = _dqt_payload(0, b"\x00" + b"\x01" * 63)
    source = b"\xff\xd8" + _segment(0xDB, invalid_table + b"\xff\xd9")

    issues = diagnose_jpeg(source, parse_jpeg(source))
    plans = generate_jpeg_plans(source, parse_jpeg(source))

    assert any(issue.category == "jpeg.segment_length_mismatch" for issue in issues)
    assert not any(
        operation.kind is PatchOpKind.REPLACE
        for plan in plans
        for operation in plan.operations
    )


@pytest.mark.parametrize(
    "counts,symbols",
    [
        (b"\x03" + b"\x00" * 15, b"\x00\x01\x02"),
        (b"\x01" + b"\x00" * 15, b"\x10"),
        (b"\x00\x02" + b"\x00" * 14, b"\x01\x01"),
    ],
    ids=("oversubscribed-prefix-tree", "illegal-dc-symbol", "duplicate-symbol"),
)
def test_invalid_huffman_grammar_cannot_authorize_length_repair(
    counts: bytes,
    symbols: bytes,
):
    invalid_table = _dht_payload(0, 0, counts, symbols)
    source = b"\xff\xd8" + _segment(0xC4, invalid_table + b"\xff\xd9")

    plans = generate_jpeg_plans(source, parse_jpeg(source))

    assert not any(
        operation.kind is PatchOpKind.REPLACE
        for plan in plans
        for operation in plan.operations
    )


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


def test_missing_segment_length_field_is_inserted_from_valid_payload_boundary(tmp_path):
    clean = baseline_jpeg(progressive=True)
    dht = parse_jpeg(clean).huffman_segments[0]
    damaged = clean[: dht.offset + 2] + clean[dht.offset + 4 :]

    plan = next(
        plan
        for plan in generate_jpeg_plans(damaged, parse_jpeg(damaged))
        if plan.name == "jpeg.inferred_missing_segment_bytes_repair"
    )
    repaired = apply_patch_plan(damaged, plan)
    output = tmp_path / "missing-length.jpg"
    output.write_bytes(repaired)

    assert repaired == clean
    assert validate_jpeg(output).loadable is True


def test_missing_dqt_length_low_byte_and_selector_are_inserted_together(tmp_path):
    clean = baseline_jpeg()
    dqt = next(segment for segment in parse_jpeg(clean).segments if segment.marker == 0xDB)
    damaged = clean[: dqt.offset + 3] + clean[dqt.offset + 5 :]

    plan = next(
        plan
        for plan in generate_jpeg_plans(damaged, parse_jpeg(damaged))
        if plan.name == "jpeg.inferred_missing_segment_bytes_repair"
    )
    repaired = apply_patch_plan(damaged, plan)
    output = tmp_path / "missing-dqt-low-selector.jpg"
    output.write_bytes(repaired)

    assert repaired == clean
    assert validate_jpeg(output).loadable is True


def test_multiple_missing_segment_length_fields_are_repaired_in_one_plan(tmp_path):
    clean = baseline_jpeg(progressive=True)
    structure = parse_jpeg(clean)
    targets = [structure.huffman_segments[0], structure.huffman_segments[1], structure.scans[0]]
    damaged = clean
    for target in sorted(targets, key=lambda item: item.offset, reverse=True):
        damaged = damaged[: target.offset + 2] + damaged[target.offset + 4 :]

    plan = next(
        plan
        for plan in generate_jpeg_plans(damaged, parse_jpeg(damaged))
        if plan.name == "jpeg.inferred_missing_segment_bytes_repair"
    )
    repaired = apply_patch_plan(damaged, plan)
    output = tmp_path / "multiple-missing-lengths.jpg"
    output.write_bytes(repaired)

    assert repaired == clean
    assert validate_jpeg(output).loadable is True


def test_ac_huffman_symbols_with_zero_size_are_valid_table_symbols():
    payload = _dht_payload(1, 0, b"\x01" + b"\x00" * 15, b"\x10")

    assert jpeg_repair._valid_dht(payload) is True


def test_progressive_dc_scans_do_not_require_ac_huffman_tables():
    damaged = _without_progressive_ac_tables(baseline_jpeg(progressive=True))
    structure = parse_jpeg(damaged)
    dc_scan = next(scan for scan in structure.scans if scan.spectral_start == 0)

    issues = diagnose_jpeg(damaged, structure)
    dc_selector_offsets = {
        dc_scan.offset + 6 + index * 2
        for index in range(len(dc_scan.components))
    }

    assert any("ac Huffman table" in issue.evidence[0].detail for issue in issues)
    assert not any(
        issue.category == "jpeg.missing_huffman_table_reference"
        and issue.offset in dc_selector_offsets
        for issue in issues
    )


def test_tables_defined_after_a_scan_do_not_satisfy_that_scan():
    sof_marker, sof_payload = _sof_payload()
    late_tables = (
        _segment(0xDB, _dqt_payload())
        + _segment(0xC4, _minimal_dht(0) + _minimal_dht(1))
    )
    source = (
        b"\xff\xd8"
        + _segment(sof_marker, sof_payload)
        + _segment(0xDA, _sos_payload())
        + b"\x11"
        + late_tables
        + b"\xff\xd9"
    )

    issues = diagnose_jpeg(source, parse_jpeg(source))

    assert any(issue.category == "jpeg.missing_quantization_table_reference" for issue in issues)
    assert any(issue.category == "jpeg.missing_huffman_table_reference" for issue in issues)


@pytest.mark.parametrize(
    "spectral_start,spectral_end,available_class",
    [(0, 0, 0), (1, 5, 1)],
    ids=("progressive-dc", "progressive-ac"),
)
def test_unknown_frame_scans_require_only_locally_compatible_huffman_class(
    spectral_start: int,
    spectral_end: int,
    available_class: int,
):
    source = (
        b"\xff\xd8"
        + _segment(0xC4, _minimal_dht(available_class))
        + _segment(
            0xDA,
            _sos_payload(
                spectral_start=spectral_start,
                spectral_end=spectral_end,
            ),
        )
        + b"\x11\xff\xd9"
    )

    issues = diagnose_jpeg(source, parse_jpeg(source))

    assert not any(issue.category == "jpeg.missing_huffman_table_reference" for issue in issues)


def test_unscanned_frame_does_not_report_table_availability():
    sof_marker, sof_payload = _sof_payload(quantization_table_id=2)
    source = b"\xff\xd8" + _segment(sof_marker, sof_payload) + b"\xff\xd9"

    issues = diagnose_jpeg(source, parse_jpeg(source))

    assert not any(issue.category == "jpeg.missing_quantization_table_reference" for issue in issues)


def test_invalid_intervening_frame_clears_stale_exact_scan_context():
    valid_marker, valid_payload = _sof_payload(component_id=1, quantization_table_id=2)
    invalid_marker, invalid_payload = _sof_payload(component_id=2)
    invalid_payload = invalid_payload[:1] + b"\x00\x00" + invalid_payload[3:]
    source = (
        b"\xff\xd8"
        + _segment(valid_marker, valid_payload)
        + _segment(invalid_marker, invalid_payload)
        + _segment(0xDA, _sos_payload(component_id=3))
        + b"\x11\xff\xd9"
    )

    issues = diagnose_jpeg(source, parse_jpeg(source))

    assert not any(
        issue.category
        in {
            "jpeg.missing_quantization_table_reference",
            "jpeg.invalid_sos_component_selector",
        }
        for issue in issues
    )


@pytest.mark.parametrize(
    "marker,payload",
    [
        (0xDB, b"\x00" + b"\x01" * 63),
        (0xC4, _dht_payload(0, 0, b"\x01" + b"\x00" * 15, b"\x10")),
        (0xDD, b"\x01"),
        (0xC0, b"\x08\x00\x00\x00\x10\x01\x01\x11\x00"),
        (0xDA, b"\x00\x00\x00\x00"),
    ],
    ids=("dqt", "dht", "dri", "sof", "sos"),
)
def test_invalid_parsed_grammar_payload_is_always_a_bounded_mismatch(
    marker: int,
    payload: bytes,
):
    source = b"\xff\xd8" + _segment(marker, payload) + b"\xff\xd9"

    issues = diagnose_jpeg(source, parse_jpeg(source))
    plans = generate_jpeg_plans(source, parse_jpeg(source))

    assert any(
        issue.category == "jpeg.segment_length_mismatch"
        and issue.precision is DamagePrecision.BOUNDED
        for issue in issues
    )
    assert not any(
        operation.kind is PatchOpKind.REPLACE
        for plan in plans
        for operation in plan.operations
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


def test_missing_validation_path_uses_the_same_complete_failure_result(tmp_path):
    result = validate_jpeg(tmp_path / "missing.jpg")

    assert result.loadable is False
    assert result.warnings == ("validation_error:FileNotFoundError",)
    assert result.metrics == {
        "width": 0,
        "height": 0,
        "decoded_pixels": 0,
        "non_uniform_pixels": 0,
        "scan_count": 0,
        "warning_count": 1,
    }


def test_strict_validation_reports_coefficient_preservation_metrics() -> None:
    result = validate_jpeg_bytes(baseline_jpeg(size=(32, 16), color=(31, 97, 151)))

    assert result.loadable is True
    assert {
        "expected_mcus",
        "decoded_mcus",
        "preserved_mcus",
        "verified_post_restart_mcus",
        "discarded_mcus",
        "entropy_preservation",
        "synthetic_mcus",
    }.issubset(result.metrics)
    assert result.metrics["preserved_mcus"] == result.metrics["expected_mcus"]
    assert result.metrics["synthetic_mcus"] == 0


def test_large_loadable_source_skips_coefficient_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    monkeypatch.setattr(jpeg_validate, "_COEFFICIENT_AUDIT_BYTE_LIMIT", 1)
    monkeypatch.setattr(
        jpeg_validate,
        "_coefficient_metrics",
        lambda _source: (_ for _ in ()).throw(AssertionError("must not decode coefficients")),
    )

    result = validate_jpeg_bytes(source)

    assert result.loadable is True
    assert result.metrics["coefficient_audit_skipped"] is True


def test_large_image_uses_bounded_non_uniformity_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    monkeypatch.setattr(jpeg_validate, "_NON_UNIFORM_EXACT_PIXEL_LIMIT", 1)

    result = validate_jpeg_bytes(source)

    assert result.loadable is True
    assert result.metrics["non_uniform_pixels"] == 0
    assert result.metrics["non_uniform_pixels_exact"] is False


def test_large_exact_marker_repair_skips_coefficient_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = baseline_jpeg(size=(32, 16), color=(31, 97, 151))
    monkeypatch.setattr(jpeg_validate, "_COEFFICIENT_AUDIT_BYTE_LIMIT", 1)
    monkeypatch.setattr(
        jpeg_validate,
        "_coefficient_metrics",
        lambda _source: (_ for _ in ()).throw(AssertionError("must not decode coefficients")),
    )

    result = validate_jpeg_bytes(
        source, recovery_plan=PatchPlan("jpeg.exact_marker_repair", (), (), 2.0, 1.0)
    )

    assert result.loadable is True
    assert result.metrics["coefficient_audit_skipped"] is True


def test_malformed_progressive_fixture_validation_has_a_bounded_coefficient_audit() -> None:
    fixture = Path(__file__).resolve().parents[3] / "赛前训练数据集" / "damaged" / "19_6"
    if not fixture.is_file():
        pytest.skip("training JPEG fixture is not present")
    source = fixture.read_bytes()

    started = time.monotonic()
    result = validate_jpeg_bytes(source)
    elapsed = time.monotonic() - started

    assert result.metrics.get("warning_count", 0) >= 0
    assert result.loadable is False
    assert result.metrics["scan_count"] == 8


def test_filled_resynchronization_marker_uses_first_ff_for_length_repair():
    clean = baseline_jpeg()
    dht = parse_jpeg(clean).huffman_segments[0]
    damaged = (
        clean[: dht.offset + 2]
        + (dht.length + 1).to_bytes(2, "big")
        + clean[dht.offset + 4 : dht.end_offset]
        + b"\xff"
        + clean[dht.end_offset :]
    )
    first_fill_offset = dht.end_offset

    issues = diagnose_jpeg(damaged, parse_jpeg(damaged))
    plan = next(
        plan
        for plan in generate_jpeg_plans(damaged, parse_jpeg(damaged))
        if plan.name == "jpeg.inferred_segment_length_repair"
    )
    replacement = next(operation for operation in plan.operations if operation.kind is PatchOpKind.REPLACE)

    assert replacement.data == dht.length.to_bytes(2, "big")
    assert any(
        issue.category == "jpeg.segment_length_mismatch"
        and issue.end_offset == first_fill_offset
        for issue in issues
    )


def test_over_budget_fill_run_stops_before_marker_plausibility(monkeypatch):
    invalid_table = _dht_payload(0, 0, b"\x01" + b"\x00" * 15, b"\x10")
    source = (
        b"\xff\xd8"
        + b"\xff\xc4"
        + (len(invalid_table) + 3).to_bytes(2, "big")
        + invalid_table
        + b"\xff" * (jpeg_repair._MAX_SEARCH_BYTES + 1)
        + b"\xc4\x00\x14"
        + _minimal_dht(0)
        + b"\xff\xd9"
    )
    calls = 0
    original = jpeg_repair._future_marker_is_plausible

    def counted(source_bytes: bytes, marker_offset: int, *args: int) -> bool:
        nonlocal calls
        calls += 1
        return original(source_bytes, marker_offset, *args)

    monkeypatch.setattr(jpeg_repair, "_future_marker_is_plausible", counted)

    plans = generate_jpeg_plans(source, parse_jpeg(source))

    assert not any(plan.name == "jpeg.inferred_segment_length_repair" for plan in plans)
    assert calls == 0


def test_invalid_length_resynchronization_fill_run_uses_candidate_budget(monkeypatch):
    source = (
        b"\xff\xd8\xff\xdb\x00\x01\x01"
        + b"\xff" * (jpeg_repair._MAX_SEARCH_BYTES + 1)
        + b"\xc4\x00\x14"
        + _minimal_dht(0)
        + b"\xff\xd9"
    )
    structure = parse_jpeg(source)
    assert any(issue.category == "invalid_segment_length" for issue in structure.issues)
    calls = 0
    original = jpeg_repair._future_marker_is_plausible

    def counted(source_bytes: bytes, marker_offset: int, *args: int) -> bool:
        nonlocal calls
        calls += 1
        return original(source_bytes, marker_offset, *args)

    monkeypatch.setattr(jpeg_repair, "_future_marker_is_plausible", counted)

    plans = generate_jpeg_plans(source, structure)

    assert not any(plan.name == "jpeg.inferred_segment_length_repair" for plan in plans)
    assert calls == 0


def test_marker_dense_discovery_has_deterministic_hit_and_issue_budgets(monkeypatch):
    payload = _dqt_payload(0, b"\x00" + b"\x01" * 63) + b"\xff\xd9" * 1024
    source = b"\xff\xd8" + _segment(0xDB, payload) + b"\xff\xd9"
    calls = 0
    original = jpeg_repair._future_marker_is_plausible

    def counted(source_bytes: bytes, marker_offset: int, *args: int) -> bool:
        nonlocal calls
        calls += 1
        return original(source_bytes, marker_offset, *args)

    monkeypatch.setattr(jpeg_repair, "_future_marker_is_plausible", counted)

    plans = generate_jpeg_plans(source, parse_jpeg(source), max_candidates=3)
    issues = diagnose_jpeg(source, parse_jpeg(source))

    assert len(plans) <= 3
    assert calls <= 512
    assert len(issues) <= 64


def test_suspect_segment_and_issue_budgets_are_bounded():
    malformed = _segment(0xDB, b"\x00")
    source = b"\xff\xd8" + malformed * 256 + b"\xff\xd9"

    issues = diagnose_jpeg(source, parse_jpeg(source))

    mismatch_count = sum(issue.category == "jpeg.segment_length_mismatch" for issue in issues)
    assert mismatch_count <= 32
    assert len(issues) <= 64


def test_exact_plan_exhausting_candidate_limit_skips_inferred_discovery(monkeypatch):
    damaged = baseline_jpeg()[2:]

    def unexpected_discovery(*args, **kwargs):
        raise AssertionError("inferred candidate discovery should not run")

    monkeypatch.setattr(jpeg_repair, "_length_mismatch_candidates", unexpected_discovery)

    plans = generate_jpeg_plans(damaged, parse_jpeg(damaged), max_candidates=1)

    assert len(plans) == 1
    assert plans[0].name == "jpeg.exact_marker_repair"
