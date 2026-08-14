from __future__ import annotations

import json
from pathlib import Path

import pytest

from recover_tool.cli import main
from recover_tool.evaluation.content_ceiling import analyze_content_ceiling


def _write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def test_unique_deletion_only_reference_is_recorded(tmp_path: Path) -> None:
    source = _write(tmp_path / "input" / "09", b"ACE")
    _write(tmp_path / "reference" / "a.bin", b"ABCDE")

    manifest = analyze_content_ceiling(
        source.parent, tmp_path / "audit", tmp_path / "recover", tmp_path / "reference"
    )

    entry = manifest["entries"][0]
    assert entry["reference_proof"]["status"] == "unique_delete_only"
    assert entry["reference_proof"]["reference_name"] == "a.bin"


def test_multiple_delete_only_references_are_not_content_evidence(tmp_path: Path) -> None:
    source = _write(tmp_path / "input" / "09", b"ACE")
    _write(tmp_path / "reference" / "a.bin", b"ABCDE")
    _write(tmp_path / "reference" / "b.bin", b"AXCYE")

    entry = analyze_content_ceiling(
        source.parent, tmp_path / "audit", tmp_path / "recover", tmp_path / "reference"
    )["entries"][0]

    assert entry["reference_proof"]["status"] == "ambiguous_delete_only"
    assert "reference_name" not in entry["reference_proof"]


def test_cli_writes_report_outside_input_and_returns_zero_for_blocked_entry(
    tmp_path: Path,
) -> None:
    input_dir = tmp_path / "input"
    _write(input_dir / "09", b"ACE")
    report = tmp_path / "report.json"

    result = main(
        [
            "content-ceiling",
            str(input_dir),
            "--audit",
            str(tmp_path / "audit"),
            "--output",
            str(tmp_path / "recover"),
            "--report",
            str(report),
        ]
    )

    assert result == 0
    assert json.loads(report.read_text(encoding="utf-8"))["entries"][0]["outcome"] == "blocked"


def test_cli_rejects_report_beneath_input_directory(tmp_path: Path) -> None:
    input_dir = tmp_path / "input"
    _write(input_dir / "09", b"ACE")

    with pytest.raises(ValueError, match="report path must not be beneath input"):
        main(
            [
                "content-ceiling",
                str(input_dir),
                "--audit",
                str(tmp_path / "audit"),
                "--output",
                str(tmp_path / "recover"),
                "--report",
                str(input_dir / "report.json"),
            ]
        )
