from __future__ import annotations

import json
import base64
from hashlib import sha256
from pathlib import Path

import pikepdf
import pytest

from recover_tool.cli import main
from recover_tool.evaluation.content_ceiling import analyze_content_ceiling
from recover_tool.formats.eml.parse import parse_eml
from recover_tool.formats.eml.repair import generate_eml_plans
from tests.builders.jpeg import baseline_jpeg


def _write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def _write_audit(
    path: Path,
    source_name: str,
    source: bytes,
    *,
    artifacts: list[dict[str, object]] | None = None,
    output_path: str | None = None,
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "source_path": source_name,
                "source_sha256": sha256(source).hexdigest(),
                "artifacts": artifacts or [],
                "output_path": output_path,
            }
        ),
        encoding="utf-8",
    )


def _two_part_eml() -> bytes:
    return (
        b"From: sender@example.test\r\n"
        b"To: recipient@example.test\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=outer\r\n"
        b"\r\n"
        b"--outer\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: 7bit\r\n"
        b"\r\n"
        b"first\r\n"
        b"--outer\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: 7bit\r\n"
        b"\r\n"
        b"second\r\n"
        b"--outer--\r\n"
    )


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


def test_published_artifacts_require_matching_audited_source_sha256(tmp_path: Path) -> None:
    source = baseline_jpeg()
    _write(tmp_path / "input" / "09", source)
    _write(tmp_path / "recover" / "09.jpg", source)
    _write_audit(
        tmp_path / "audit" / "09.audit.json",
        "09",
        baseline_jpeg(color=(40, 50, 60)),
        output_path="09.jpg",
    )

    entry = analyze_content_ceiling(
        tmp_path / "input", tmp_path / "audit", tmp_path / "recover"
    )["entries"][0]

    assert entry["published_artifacts"] == []
    assert entry["outcome"] == "below_ceiling"


def test_headerless_jpeg_audit_is_blocked_for_missing_header_evidence(tmp_path: Path) -> None:
    source = baseline_jpeg()[2:-2]
    _write(tmp_path / "input" / "09", source)
    _write_audit(
        tmp_path / "audit" / "09.audit.json",
        "09",
        source,
        artifacts=[],
    )
    audit_path = tmp_path / "audit" / "09.audit.json"
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    audit["issues"] = [{"category": "jpeg.headerless_missing_topology"}]
    audit_path.write_text(json.dumps(audit), encoding="utf-8")

    entry = analyze_content_ceiling(
        tmp_path / "input", tmp_path / "audit", tmp_path / "recover"
    )["entries"][0]

    assert entry["outcome"] == "blocked"
    assert entry["reasons"] == ["missing_header_evidence"]


def test_nondecodable_jpeg_without_audit_uses_generic_source_evidence_reason(
    tmp_path: Path,
) -> None:
    _write(tmp_path / "input" / "09", baseline_jpeg()[2:-2])

    entry = analyze_content_ceiling(
        tmp_path / "input", tmp_path / "audit", tmp_path / "recover"
    )["entries"][0]

    assert entry["outcome"] == "blocked"
    assert entry["reasons"] == ["no_source_decodable_artifact"]


def test_missing_soi_and_eoi_audit_does_not_claim_missing_entropy(
    tmp_path: Path,
) -> None:
    source = baseline_jpeg()[2:-2]
    _write(tmp_path / "input" / "50", source)
    _write_audit(tmp_path / "audit" / "50.audit.json", "50", source)
    audit_path = tmp_path / "audit" / "50.audit.json"
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    audit["issues"] = [
        {"category": "jpeg.missing_soi"},
        {"category": "jpeg.missing_eoi"},
    ]
    audit_path.write_text(json.dumps(audit), encoding="utf-8")

    entry = analyze_content_ceiling(
        tmp_path / "input", tmp_path / "audit", tmp_path / "recover"
    )["entries"][0]

    assert entry["outcome"] == "blocked"
    assert entry["reasons"] == ["no_source_decodable_artifact"]


def test_manifest_marks_missing_output_with_source_visible_jpeg_as_below_ceiling(
    tmp_path: Path,
) -> None:
    source = _write(tmp_path / "input" / "09", baseline_jpeg())

    entry = analyze_content_ceiling(
        source.parent, tmp_path / "audit", tmp_path / "recover"
    )["entries"][0]

    assert entry["outcome"] == "below_ceiling"
    assert "unpublished_source_artifact" in entry["reasons"]


def test_jpeg_islands_are_individually_accounted_for_in_content_ceiling(tmp_path: Path) -> None:
    first = baseline_jpeg(size=(2, 3), color=(10, 20, 30))
    second = baseline_jpeg(size=(4, 5), color=(40, 50, 60))
    source = b"prefix" + first + b"middle" + second + b"suffix"
    _write(tmp_path / "input" / "50", source)
    _write(tmp_path / "recover" / "50-1.jpg", first)
    _write(tmp_path / "recover" / "50-2.jpg", second)
    _write_audit(
        tmp_path / "audit" / "50.audit.json",
        "50",
        source,
        artifacts=[
            {"kind": "image", "path": "50-1.jpg", "source_ranges": [[6, 6 + len(first)]]},
            {"kind": "image", "path": "50-2.jpg", "source_ranges": [[12 + len(first), 12 + len(first) + len(second)]]},
        ],
    )

    entry = analyze_content_ceiling(
        tmp_path / "input", tmp_path / "audit", tmp_path / "recover"
    )["entries"][0]

    assert [artifact["fingerprint"] for artifact in entry["source_artifacts"]] == [
        sha256(first).hexdigest(),
        sha256(second).hexdigest(),
    ]
    assert entry["outcome"] == "at_ceiling"


def test_malformed_mime_boundary_blocks_even_when_source_text_is_visible(tmp_path: Path) -> None:
    source = _two_part_eml()
    _write(tmp_path / "input" / "80", source)
    _write_audit(tmp_path / "audit" / "80.audit.json", "80", source)
    audit_path = tmp_path / "audit" / "80.audit.json"
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    audit["issues"] = [{"category": "eml.missing_multipart_content_type"}]
    audit_path.write_text(json.dumps(audit), encoding="utf-8")

    entry = analyze_content_ceiling(
        tmp_path / "input", tmp_path / "audit", tmp_path / "recover"
    )["entries"][0]

    assert entry["outcome"] == "blocked"
    assert entry["reasons"] == ["malformed_mime_boundary"]


def test_duplicate_audit_records_are_not_used_for_source_artifact_matching(tmp_path: Path) -> None:
    source = baseline_jpeg()
    _write(tmp_path / "input" / "09", source)
    _write(tmp_path / "recover" / "09.jpg", source)
    _write_audit(tmp_path / "audit" / "first.audit.json", "09", source, output_path="09.jpg")
    _write_audit(tmp_path / "audit" / "second.audit.json", "09", source, output_path="09.jpg")

    entry = analyze_content_ceiling(
        tmp_path / "input", tmp_path / "audit", tmp_path / "recover"
    )["entries"][0]

    assert entry["published_artifacts"] == []
    assert entry["outcome"] == "below_ceiling"


def test_pdf_bom_text_artifact_matches_source_at_content_ceiling(tmp_path: Path) -> None:
    from io import BytesIO

    buffer = BytesIO()
    with pikepdf.Pdf.new() as pdf:
        font = pdf.make_indirect(
            pikepdf.Dictionary(Type=pikepdf.Name.Font, Subtype=pikepdf.Name.Type1, BaseFont=pikepdf.Name.Helvetica)
        )
        page = pdf.add_blank_page(page_size=(72, 72))
        page.Resources = pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=font))
        page.Contents = pdf.make_stream(b"BT /F1 12 Tf (hello) Tj ET")
        pdf.save(buffer)
    source = _write(tmp_path / "input" / "03", buffer.getvalue())
    _write(tmp_path / "recover" / "03.txt", b"\xef\xbb\xbfhello")
    _write_audit(
        tmp_path / "audit" / "03.audit.json",
        "03",
        buffer.getvalue(),
        artifacts=[{"kind": "text", "path": "03.txt", "source_ranges": [[1, 2]]}],
    )

    entry = analyze_content_ceiling(
        tmp_path / "input", tmp_path / "audit", tmp_path / "recover"
    )["entries"][0]

    assert entry["outcome"] == "at_ceiling"


def test_multi_part_source_text_matches_single_published_text_artifact(tmp_path: Path) -> None:
    source = _two_part_eml()
    _write(tmp_path / "input" / "09", source)
    _write(tmp_path / "recover" / "09.txt", b"first\r\nsecond\r\n")
    _write_audit(
        tmp_path / "audit" / "09.audit.json",
        "09",
        source,
        artifacts=[{"kind": "text", "path": "09.txt", "source_ranges": [[1, 2], [3, 4]]}],
    )

    entry = analyze_content_ceiling(
        tmp_path / "input", tmp_path / "audit", tmp_path / "recover"
    )["entries"][0]

    assert [artifact["fingerprint"] for artifact in entry["source_artifacts"]] == [
        sha256(b"first\r\nsecond\r\n").hexdigest()
    ]
    assert entry["outcome"] == "at_ceiling"


def test_premature_separator_eml_uses_the_audited_repaired_body_as_source_evidence(
    tmp_path: Path,
) -> None:
    body = b"Recovered body text.\r\n"
    source = (
        b"From: sender@example.test\r\n"
        b"To: recipient@example.test\r\n"
        b"Date: Wed, 1 Jan 2025 00:00:00 +0000\r\n"
        b"Subject: Traditional message\r\n"
        b"Message-ID: <example@test>\r\n\r\n"
        b"Received: from relay.example.test by mailbox.example.test\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: base64"
        + base64.b64encode(body)
        + b"\r\n"
    )
    plan = next(
        candidate
        for candidate in generate_eml_plans(source, parse_eml(source))
        if candidate.name == "eml.merge_premature_separator_and_transfer_body"
    )
    _write(tmp_path / "input" / "35", source)
    _write(tmp_path / "recover" / "35.txt", body)
    _write_audit(
        tmp_path / "audit" / "35.audit.json",
        "35",
        source,
        artifacts=[{"kind": "text", "path": "35.txt", "source_ranges": [[len(source) - len(base64.b64encode(body)) - 2, len(source) - 2]]}],
    )
    audit_path = tmp_path / "audit" / "35.audit.json"
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    audit["selected"] = {
        "plan": {
            "name": plan.name,
            "operations": [
                {
                    "kind": operation.kind.value,
                    "offset": operation.offset,
                    "delete_length": operation.delete_length,
                    "data_length": len(operation.data),
                    "data_sha256": sha256(operation.data).hexdigest(),
                }
                for operation in plan.operations
            ],
        }
    }
    audit_path.write_text(json.dumps(audit), encoding="utf-8")

    entry = analyze_content_ceiling(
        tmp_path / "input", tmp_path / "audit", tmp_path / "recover"
    )["entries"][0]

    assert [artifact["fingerprint"] for artifact in entry["source_artifacts"]] == [
        sha256(body).hexdigest()
    ]
    assert entry["outcome"] == "at_ceiling"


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


@pytest.mark.parametrize("report_tree", ("input", "audit", "recover", "reference"))
def test_cli_rejects_report_beneath_any_scanned_directory(
    tmp_path: Path, report_tree: str
) -> None:
    input_dir = tmp_path / "input"
    _write(input_dir / "09", b"ACE")
    audit_dir = tmp_path / "audit"
    output_dir = tmp_path / "recover"
    reference_dir = tmp_path / "reference"

    with pytest.raises(ValueError, match="report path must not be beneath a scanned directory"):
        main(
            [
                "content-ceiling",
                str(input_dir),
                "--audit",
                str(audit_dir),
                "--output",
                str(output_dir),
                "--reference",
                str(reference_dir),
                "--report",
                str(tmp_path / report_tree / "report.json"),
            ]
        )
