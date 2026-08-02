from pathlib import Path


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
