from pathlib import Path

from recover_tool.core.candidates import rank_candidates
from recover_tool.core.model import CandidateResult, ValidationResult
from recover_tool.core.patches import PatchPlan


LICENSES_PATH = Path(__file__).parents[2] / "THIRD_PARTY_LICENSES.md"

PINNED_PACKAGES = {
    "Pillow": "12.3.0",
    "pypdf": "6.14.2",
    "pikepdf": "10.11.0",
    "pypdfium2": "5.12.1",
    "pytest": "9.1.1",
    "hypothesis": "6.164.0",
    "pytest-timeout": "2.4.0",
}

RUNTIME_PACKAGES = frozenset({"Pillow", "pypdf", "pikepdf", "pypdfium2"})


def _license_rows() -> dict[str, list[str]]:
    rows = {}
    for line in LICENSES_PATH.read_text(encoding="utf-8").splitlines():
        if not line.startswith("|") or line.startswith("| ---"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if cells[0] != "Package":
            rows[cells[0]] = cells
    return rows


def test_license_inventory_covers_pinned_dependencies_with_validation_only_runtime_purposes():
    rows = _license_rows()

    assert {package: rows[package][1] for package in PINNED_PACKAGES} == PINNED_PACKAGES

    for package in RUNTIME_PACKAGES:
        purpose = rows[package][4].lower()
        assert "repair" not in purpose
        assert "recovery" not in purpose


def test_semantic_gain_beats_lower_container_byte_density(tmp_path: Path) -> None:
    source = ValidationResult(
        True,
        0.65,
        0.90,
        ("header_run_after_separator",),
        {"semantic_payload_bytes": 4},
    )
    repaired = CandidateResult(
        PatchPlan("mime", (), (), 0.1, 0.95),
        tmp_path / "candidate.eml",
        ValidationResult(
            True,
            1.0,
            0.50,
            (),
            {"semantic_payload_bytes": 1024, "issue_count": 0},
        ),
        0.0,
    )

    assert rank_candidates(source, (repaired,)) == (
        CandidateResult(repaired.plan, repaired.output_path, repaired.validation, 357.7474),
    )


def test_fatal_validator_warning_still_rejects_candidate(tmp_path: Path) -> None:
    source = ValidationResult(False, 0.0, 0.0, (), {})
    bad = CandidateResult(
        PatchPlan("bad", (), (), 0.0, 1.0),
        tmp_path / "bad",
        ValidationResult(
            True,
            1.0,
            1.0,
            ("fatal:bad",),
            {"semantic_payload_bytes": 99},
        ),
        0.0,
    )

    assert rank_candidates(source, (bad,)) == ()


def test_source_decoded_pixels_beat_lower_cost_prefix(tmp_path: Path) -> None:
    source = ValidationResult(False, 0.0, 0.0, (), {})
    short = CandidateResult(
        PatchPlan("short-prefix", (), (), 1.0, 0.01),
        tmp_path / "short.jpg",
        ValidationResult(
            True,
            1.0,
            1.0,
            (),
            {"decoded_mcus": 8, "decoded_pixels": 2_048, "synthetic_mcus": 0},
        ),
        0.0,
    )
    long = CandidateResult(
        PatchPlan("long-prefix", (), (), 10.0, 0.01),
        tmp_path / "long.jpg",
        ValidationResult(
            True,
            1.0,
            1.0,
            (),
            {"decoded_mcus": 65, "decoded_pixels": 16_640, "synthetic_mcus": 0},
        ),
        0.0,
    )

    assert rank_candidates(source, (short, long))[0].plan.name == "long-prefix"
