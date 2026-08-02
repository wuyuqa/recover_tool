from __future__ import annotations

import base64
from email import policy
from email.parser import BytesParser

from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.eml.parse import parse_eml
from recover_tool.formats.eml.repair import diagnose_eml, generate_eml_plans
from recover_tool.formats.eml.validate import validate_eml
from tests.builders.eml import multipart_eml


def test_missing_separator_and_mime_version_are_repaired_without_body_change():
    clean = multipart_eml().replace(b"Hello=20world", b"body remains exact")
    damaged = clean.replace(b"MIME-Version: 1.0\r\n", b"").replace(b"\r\n\r\n", b"", 1)

    plan = generate_eml_plans(damaged, parse_eml(damaged))[0]
    repaired = apply_patch_plan(damaged, plan)
    message = BytesParser(policy=policy.default).parsebytes(repaired)

    assert message["MIME-Version"] == "1.0"
    assert b"body remains exact" in repaired
    assert repaired.count(b"body remains exact") == 1


def test_repeated_delimiters_reconstruct_missing_multipart_content_type():
    source = multipart_eml().replace(b"Content-Type: multipart/mixed; boundary=outer\r\n", b"")

    repaired = apply_patch_plan(source, generate_eml_plans(source, parse_eml(source))[0])

    assert b"Content-Type: multipart/mixed; boundary=outer\r\n" in repaired
    assert repaired.count(b"QUJDRA==") == 1


def test_coherent_unlabelled_base64_is_declared_without_changing_body_bytes():
    source = b"From: sender@example.test\r\nSubject: sample\r\n\r\nQUJDRA==\r\n"

    repaired = apply_patch_plan(source, generate_eml_plans(source, parse_eml(source))[0])

    assert b"Content-Transfer-Encoding: base64\r\n" in repaired
    assert repaired.endswith(b"\r\nQUJDRA==\r\n")


def test_surviving_mime_parts_gain_a_minimal_tree_and_conservative_attachment_type():
    jpeg_payload = base64.b64encode(b"\xff\xd8surviving bytes\xff\xd9")
    unknown_payload = base64.b64encode(b"not independently identifiable")
    source = (
        b"--parts\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        + jpeg_payload
        + b"\r\n--parts\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        + unknown_payload
        + b"\r\n--parts--\r\n"
    )

    repaired = apply_patch_plan(source, generate_eml_plans(source, parse_eml(source))[0])

    assert repaired.startswith(b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=parts\r\n\r\n")
    assert b"Content-Type: image/jpeg\r\n" in repaired
    assert b"Content-Type: application/octet-stream\r\n" in repaired
    assert repaired.count(jpeg_payload) == 1
    assert repaired.count(unknown_payload) == 1


def test_terminal_base64_padding_is_the_only_payload_syntax_that_may_be_added():
    source = b"Content-Transfer-Encoding: base64\r\n\r\nTQ\r\n"

    repaired = apply_patch_plan(source, generate_eml_plans(source, parse_eml(source))[0])

    assert repaired.endswith(b"\r\nTQ==\r\n")


def test_base64_gap_is_audited_and_suffix_is_never_filled_with_guessed_characters():
    payload = b"A" * 180
    encoded = base64.b64encode(payload)
    lines = [encoded[index : index + 76] for index in range(0, len(encoded), 76)]
    damaged_lines = (lines[0], lines[1][:-4], lines[2])
    source = (
        b"From: sender@example.test\r\n"
        b"Content-Type: multipart/mixed; boundary=outer\r\n\r\n"
        b"--outer\r\nContent-Type: application/octet-stream\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n"
        + b"\r\n".join(damaged_lines)
        + b"\r\n--outer--\r\n"
    )

    issues = diagnose_eml(source, parse_eml(source))
    plan = generate_eml_plans(source, parse_eml(source))[0]
    repaired = apply_patch_plan(source, plan)

    assert any(issue.category == "eml.base64_content_gap" for issue in issues)
    assert not any(operation.data == lines[1][-4:] for operation in plan.operations)
    assert b"x-recovery-status=partial" in repaired
    assert b"x-recovery-status=partial\r\n\r\n" + lines[2] in repaired


def test_validator_reports_strict_metrics_and_rejects_invalid_base64(tmp_path):
    valid_path = tmp_path / "valid.eml"
    valid_path.write_bytes(multipart_eml())
    valid = validate_eml(valid_path)

    invalid_path = tmp_path / "invalid.eml"
    invalid_path.write_bytes(multipart_eml().replace(b"QUJDRA==", b"QUJD?A=="))
    invalid = validate_eml(invalid_path)

    assert valid.loadable is True
    assert valid.metrics["part_count"] == 3
    assert valid.metrics["attachment_count"] == 1
    assert valid.metrics["roundtrip_part_count"] == 3
    assert invalid.loadable is False
    assert any(warning == "strict_base64_decode" for warning in invalid.warnings)
