from __future__ import annotations

import base64
from email import policy
from email.parser import BytesParser
from hashlib import sha256
from pathlib import Path

import pytest

from recover_tool.core.patches import apply_patch_plan
from recover_tool.formats.eml.analysis import analyze_eml_bytes
from recover_tool.formats.eml import repair as eml_repair
from recover_tool.formats.eml.parse import parse_eml
from recover_tool.formats.eml.repair import diagnose_eml, generate_eml_plans
from recover_tool.formats.eml.validate import validate_eml
from tests.builders.eml import multipart_eml


@pytest.mark.parametrize("source", [
    b"From: a@test\r\n\r\nReceived: x\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nbody\r\n",
    b"From: a@test\r\nContent-Transfer-Encoding: base64QUJDRA==\r\n",
    b"From: a@test\r\nContent-Ty\r\n\r\nQUJDRA==\r\n",
])
def test_generic_mime_repairs_are_reparsed_and_improve_semantic_payload(source: bytes, tmp_path: Path) -> None:
    plans = generate_eml_plans(source, parse_eml(source))

    assert plans
    repaired = apply_patch_plan(source, plans[0])
    path = tmp_path / "repaired.eml"
    path.write_bytes(repaired)
    assert validate_eml(path).loadable
    assert analyze_eml_bytes(repaired).readable


def test_repair_rewraps_recovered_plain_text_when_top_level_mime_body_is_garbled(tmp_path: Path) -> None:
    damaged = (
        b"From: sender@example.test\r\n"
        b"Subject: sample\r\n"
        b"MIME-Version: 1.0\r\n\r\n"
        b"Content-Typ=\"utf-8\"\r\n\r\n"
        b"=E6=82=A8=E5=A5=BD=EF=BC=8C=E4=B8=96=E7=95=8C=E3=80=82\r\n"
    )

    plans = generate_eml_plans(damaged, parse_eml(damaged))

    assert plans
    repaired = apply_patch_plan(damaged, plans[0])
    message = BytesParser(policy=policy.default).parsebytes(repaired)
    output = tmp_path / "displayable.eml"
    output.write_bytes(repaired)

    assert message.get_content_charset() == "utf-8"
    assert message.get("Content-Transfer-Encoding") == "base64"
    assert message.get_payload(decode=True) == "您好，世界。\r\n".encode()
    assert validate_eml(output).loadable


def test_repair_prefers_recovered_base64_text_over_qp_passthrough_when_padding_is_lost() -> None:
    """A damaged Base64 tail must not make a client display its encoded alphabet."""
    original = (b"Recovered message content.\r\n" * 40)
    lines = [
        base64.b64encode(original)[offset : offset + 76]
        for offset in range(0, len(base64.b64encode(original)), 76)
    ]
    lines[3] = lines[3][:-6]
    wrapped = b"\r\n".join(lines)
    damaged = (
        b"From: sender@example.test\r\n"
        b"MIME-Version: 1.0\r\n\r\n"
        b"Content-Typ=\"utf-8\"\r\n\r\n"
        + wrapped
        + b"\r\n"
    )

    plan = next(
        plan
        for plan in generate_eml_plans(damaged, parse_eml(damaged))
        if plan.name == "eml.rewrap_recovered_text_for_display"
    )
    message = BytesParser(policy=policy.default).parsebytes(apply_patch_plan(damaged, plan))

    assert message.get_content_type() == "text/plain"
    assert message.get_payload(decode=True).startswith(b"Recovered message content.\r\n")
    assert not message.get_payload(decode=True).lstrip().startswith(b"UmVjb3ZlcmVk")


def test_repair_rewraps_unframed_verified_jpeg_attachment_for_display() -> None:
    from tests.builders.jpeg import baseline_jpeg

    jpeg = baseline_jpeg(color=(20, 30, 40))
    encoded = base64.b64encode(jpeg)
    lines = b"\r\n".join(encoded[offset : offset + 76] for offset in range(0, len(encoded), 76))
    damaged = (
        b"From: sender@example.test\r\nMIME-Version: 1.0\r\n\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Recovered note\r\n\r\n"
        b"Content-Disposition: inline; filename=photo.jpg\r\n"
        b"Content-ID: <photo@example.test>\r\n\r\n"
        + lines
        + b"\r\n"
    )

    plan = next(
        candidate
        for candidate in generate_eml_plans(damaged, parse_eml(damaged))
        if candidate.name == "eml.rewrap_recovered_text_for_display"
    )
    message = BytesParser(policy=policy.default).parsebytes(apply_patch_plan(damaged, plan))

    assert message.get_body(preferencelist=("plain",)) is not None
    attachments = tuple(message.iter_attachments())
    assert len(attachments) == 1
    assert attachments[0].get_content_type() == "image/jpeg"
    assert attachments[0].get_payload(decode=True) == jpeg


def test_repair_drops_only_the_torn_qp_utf8_region_before_mime_rewrapping() -> None:
    """A syntactically valid but byte-corrupt QP record must not reach a UTF-8 client."""
    import quopri

    original = bytes.fromhex("e6b082e5a5bd") * 160
    encoded = quopri.encodestring(original, quotetabs=True, header=False)
    corruption = encoded.find(b"=E5", 300)
    assert corruption > 0
    damaged = (
        b"From: sender@example.test\r\n"
        b"MIME-Version: 1.0\r\n\r\n"
        b"Content-Typ=\"utf-8\"\r\n\r\n"
        + encoded[:corruption]
        + b"5"
        + encoded[corruption + 3 :]
    )

    plan = next(
        plan
        for plan in generate_eml_plans(damaged, parse_eml(damaged))
        if plan.name == "eml.rewrap_recovered_text_for_display"
    )
    message = BytesParser(policy=policy.default).parsebytes(apply_patch_plan(damaged, plan))
    decoded = message.get_payload(decode=True)

    assert decoded is not None
    assert decoded.decode("utf-8", "strict")
    assert len(decoded) >= 500


def test_multipart_rewrap_uses_source_derived_new_boundary_and_never_guesses_payload() -> None:
    source = (
        b"Content-Transfer-Encoding: base64\r\n\r\nQUJDRA==\r\n\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\nRUZHSA==\r\n"
    )

    repaired = apply_patch_plan(source, generate_eml_plans(source, parse_eml(source))[0])

    assert b"X-Recovery-Boundary" not in repaired
    assert b'boundary="recovery-' + sha256(source).hexdigest()[:24].encode("ascii") + b'"' in repaired
    assert b"QUJDRA==" in repaired and b"RUZHSA==" in repaired


def test_multipart_rewrap_recovers_unlabelled_strict_base64_blocks() -> None:
    text = base64.b64encode(b"Recovered text payload")
    jpeg_payload = b"\xff\xd8" + b"\x00" * 512
    jpeg = base64.b64encode(jpeg_payload)
    source = (
        b"From: sender@example.test\r\n"
        b"Content-Type: multipart/related;\r\n\r\n"
        + text
        + b"\r\n\r\nContent-Disposition: inline; filename=\"image.jpg\"\r\n\r\n"
        + jpeg
        + b"\r\n"
    )

    plans = generate_eml_plans(source, parse_eml(source))

    assert any(plan.name == "eml.rewrap_unlabelled_base64_parts" for plan in plans)
    repaired = apply_patch_plan(source, plans[0])
    message = BytesParser(policy=policy.default).parsebytes(repaired)
    decoded = [part.get_payload(decode=True) for part in message.walk() if part.get("Content-Transfer-Encoding") == "base64"]
    assert b"Recovered text payload" in decoded
    assert jpeg_payload in decoded


def test_multipart_rewrap_preserves_unverified_base64_remainder_as_partial_attachment() -> None:
    text = base64.b64encode(b"Recovered text payload")
    jpeg_payload = b"\xff\xd8" + bytes(range(256)) * 4
    encoded = base64.b64encode(jpeg_payload)
    lines = [encoded[index : index + 76] for index in range(0, len(encoded), 76)]
    shortened_line = lines[9][:58]
    damaged_payload = b"\r\n".join([*lines[:9], shortened_line, *lines[10:]])
    raw_remainder = damaged_payload[len(b"\r\n".join(lines[:9])) + 2 :]
    source = (
        b"From: sender@example.test\r\n"
        b"Content-Type: multipart/related;\r\n\r\n"
        + text
        + b"\r\n\r\nContent-Disposition: inline; filename=\"image.jpg\"\r\n\r\n"
        + damaged_payload
        + b"\r\n"
    )

    plan = next(plan for plan in generate_eml_plans(source, parse_eml(source)) if plan.name == "eml.rewrap_unlabelled_base64_parts")
    repaired = apply_patch_plan(source, plan)
    message = BytesParser(policy=policy.default).parsebytes(repaired)
    partial_parts = [
        part
        for part in message.walk()
        if part.get("X-Recovery-Status") == "partial" and part.get("Content-Transfer-Encoding") == "8bit"
    ]

    assert len(partial_parts) == 1
    assert partial_parts[0].get_payload(decode=True) == raw_remainder
    assert repaired.count(raw_remainder) == 1
    assert partial_parts[0].get_filename() == "image.jpg.raw"


def test_multipart_rewrap_preserves_mixed_body_segments_and_decoded_payloads() -> None:
    source = (
        b"From: a@test\r\n\r\n"
        b"preamble\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n"
        b"QUJDRA==\r\n"
        b"inter-block\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n"
        b"RUZHSA==\r\n"
        b"tail!\r\n"
    )
    structure = parse_eml(source)
    repaired = apply_patch_plan(source, generate_eml_plans(source, structure)[0])
    message = BytesParser(policy=policy.default).parsebytes(repaired)
    leaves = [part for part in message.walk() if not part.is_multipart()]
    decoded = [part.get_payload(decode=True) for part in message.walk() if part.get("Content-Transfer-Encoding") == "base64"]
    text_payloads = [
        part.get_payload(decode=True)
        for part in leaves
        if part.get("Content-Transfer-Encoding") is None
    ]

    assert all(b"Content-Transfer-Encoding:" not in payload for payload in text_payloads)
    assert b"preamble" in b"".join(text_payloads)
    assert b"inter-block" in b"".join(text_payloads)
    assert b"tail!\r\n" in repaired
    assert decoded == [b"ABCD", b"EFGH"]
    assert len(leaves) == len(text_payloads) + 2
    assert analyze_eml_bytes(repaired).readable


def test_multipart_rewrap_rejects_an_unexpected_decoded_transfer_leaf() -> None:
    source = (
        b"Content-Transfer-Encoding: base64\r\n\r\nQUJDRA==\r\n\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\nRUZHSA==\r\n"
    )
    structure = parse_eml(source)
    plan = generate_eml_plans(source, structure)[0]
    repaired = apply_patch_plan(source, plan)
    boundary = b"recovery-" + sha256(source).hexdigest()[:24].encode("ascii")
    closing = b"--" + boundary + b"--\r\n"
    repaired = repaired.replace(
        closing,
        b"--" + boundary
        + b"\r\nContent-Type: application/octet-stream\r\n"
        + b"Content-Transfer-Encoding: base64\r\n\r\nSVVOQQ==\r\n"
        + closing,
    )
    unexpected = eml_repair._plan(
        "eml.rewrap_unbounded_parts",
        [
            eml_repair.PatchOp(
                eml_repair.PatchOpKind.REPLACE,
                0,
                len(source),
                repaired,
                "test unexpected decoded leaf",
            )
        ],
        (),
        len(source),
    )

    assert eml_repair._reparsed_valid_plan(
        source,
        structure,
        unexpected,
        ((b"base64", b"ABCD"), (b"base64", b"EFGH")),
        reject_unexpected_transfer_leaves=True,
    ) is None


def test_standalone_mime_version_repair_is_suppressed_without_structural_improvement() -> None:
    source = b"Content-Type: text/plain\r\n\r\nbody\r\n"

    assert generate_eml_plans(source, parse_eml(source)) == ()


def test_truncated_content_type_reconstruction_never_guesses_base64_alphabet_bytes() -> None:
    source = b"From: a@test\r\nContent-Ty\r\n\r\nQUJD?A==\r\n"

    assert generate_eml_plans(source, parse_eml(source)) == ()


def test_near_plain_content_type_value_is_repaired_without_reconstructing_base64_body(tmp_path: Path) -> None:
    source = (
        b"From: sender@example.test\r\n"
        b"Content-Type: text/plaiharset=\"utf-8\"\r\n\r\n"
        + b"QUJD" * 19
        + b"\r\n"
        + b"QUJD" * 18
        + b"\r\n"
        + b"QUJD" * 19
        + b"\r\nQQ==\r\n"
    )

    plans = generate_eml_plans(source, parse_eml(source))

    assert plans
    assert plans[0].name == "eml.repair_content_type_value"
    repaired = apply_patch_plan(source, plans[0])
    output = tmp_path / "repaired-content-type.eml"
    output.write_bytes(repaired)
    validation = validate_eml(output)
    assert b'Content-Type: text/plain; charset="utf-8"\r\n' in repaired
    assert validation.structural_score == 1.0
    assert b"QUJD" * 18 in repaired


@pytest.mark.parametrize(("source", "plan_name", "decoded_payload"), [
    (b"From: a@test\r\nContent-Transfer-Encoding: base64QUJDRA==\r\n", "eml.separate_merged_transfer_body", b"ABCD"),
    (b"From: a@test\r\nContent-Ty\r\n\r\nQUJDRA==\r\n", "eml.reconstruct_truncated_content_type", b"ABCD"),
    (b"From: a@test\r\nSubject: sample\r\n\r\nQUJDRA==\r\n", "eml.header_and_transfer_repair", b"ABCD"),
])
def test_transfer_leaf_repairs_pass_explicit_source_decoded_payload_contracts(monkeypatch, source: bytes, plan_name: str, decoded_payload: bytes) -> None:
    seen: list[tuple[str, tuple[tuple[bytes, bytes], ...] | None]] = []
    original = eml_repair._reparsed_valid_plan

    def validate(data, structure, plan, expected_leaf_payloads=None):
        seen.append((plan.name, expected_leaf_payloads))
        return original(data, structure, plan, expected_leaf_payloads)

    monkeypatch.setattr(eml_repair, "_reparsed_valid_plan", validate)
    plan = generate_eml_plans(source, parse_eml(source))[0]
    repaired = apply_patch_plan(source, plan)
    payloads = [part.get_payload(decode=True) for part in BytesParser(policy=policy.default).parsebytes(repaired).walk() if part.get("Content-Transfer-Encoding") == "base64"]

    assert plan.name == plan_name
    assert (plan_name, ((b"base64", decoded_payload),)) in seen
    assert payloads == [decoded_payload]


def test_explicit_transfer_leaf_payload_mismatch_rejects_an_otherwise_valid_plan() -> None:
    source = b"From: a@test\r\nContent-Transfer-Encoding: base64QUJDRA==\r\n"
    structure = parse_eml(source)
    plan = eml_repair._merged_transfer_body_plan(source, structure)

    assert plan is not None
    assert eml_repair._reparsed_valid_plan(source, structure, plan, ((b"base64", b"mismatch"),)) is None


def test_missing_separator_and_mime_version_are_repaired_without_body_change(tmp_path):
    clean = multipart_eml().replace(b"Hello=20world", b"body remains exact")
    damaged = clean.replace(b"MIME-Version: 1.0\r\n", b"").replace(b"\r\n\r\n", b"", 1)

    plan = generate_eml_plans(damaged, parse_eml(damaged))[0]
    repaired = apply_patch_plan(damaged, plan)
    message = BytesParser(policy=policy.default).parsebytes(repaired)
    output = tmp_path / "repaired.eml"
    output.write_bytes(repaired)
    validation = validate_eml(output)

    assert message["MIME-Version"] == "1.0"
    assert message.get_boundary() == "outer"
    assert len(tuple(message.walk())) == 3
    assert b"body remains exact" in repaired
    assert repaired.count(b"body remains exact") == 1
    assert validation.loadable is True
    assert validation.metrics["defect_count"] == 0


def test_repeated_delimiters_reconstruct_missing_multipart_content_type():
    source = multipart_eml().replace(b"Content-Type: multipart/mixed; boundary=outer\r\n", b"")

    repaired = apply_patch_plan(source, generate_eml_plans(source, parse_eml(source))[0])

    assert b"Content-Type: multipart/mixed; boundary=outer\r\n" in repaired
    assert repaired.count(b"QUJDRA==") == 1


def test_premature_separator_and_merged_first_boundary_are_repaired_together(tmp_path: Path):
    """Retain a multipart message when two adjacent header separators were lost."""
    source = (
        b"From: sender@example.test\r\n"
        b"To: recipient@example.test\r\n"
        b"Date: Tue, 01 Jan 2024 00:00:00 +0000\r\n"
        b"Message-ID: <example@test>\r\n"
        b"\r\n"
        b"Received: from relay.example.test\r\n"
        b"Content-Type: multipart/mixed; boundary=\"outer\"--outer\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"retained body\r\n"
        b"--outer--\r\n"
    )

    plan = next(
        plan
        for plan in generate_eml_plans(source, parse_eml(source))
        if plan.name == "eml.merge_premature_separator_and_boundary"
    )
    repaired = apply_patch_plan(source, plan)
    output = tmp_path / "repaired.eml"
    output.write_bytes(repaired)

    assert b"MIME-Version: 1.0\r\nReceived:" in repaired
    assert b"boundary=\"outer\"\r\n\r\n--outer\r\n" in repaired
    assert repaired.count(b"retained body") == 1
    assert validate_eml(output).loadable is True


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


def test_valid_short_base64_wrapping_is_not_diagnosed_as_missing_content():
    encoded = base64.b64encode(bytes(range(80)))
    source = (
        b"MIME-Version: 1.0\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        + encoded[:40]
        + b"\r\n"
        + encoded[40:80]
        + b"\r\n"
        + encoded[80:]
        + b"\r\n"
    )

    structure = parse_eml(source)

    assert not any(issue.category == "eml.base64_content_gap" for issue in diagnose_eml(source, structure))
    assert generate_eml_plans(source, structure) == ()


def test_evidenced_base64_gap_is_not_repaired_when_the_original_leaf_remains_structurally_damaged():
    payload = bytes(range(256)) * 2
    encoded = base64.b64encode(payload)
    lines = [encoded[index : index + 76] for index in range(0, len(encoded), 76)]
    removed = lines[2][30:34]
    damaged_lines = [*lines]
    damaged_lines[2] = lines[2][:30] + lines[2][34:]
    source = (
        b"MIME-Version: 1.0\r\nFrom: sender@example.test\r\n"
        b"Content-Type: multipart/mixed; boundary=outer\r\n\r\n"
        b"--outer\r\nContent-Type: application/octet-stream\r\n"
        b"Content-Transfer-Encoding: base64\r\nContent-Length: "
        + str(len(payload)).encode()
        + b"\r\n\r\n"
        + b"\r\n".join(damaged_lines)
        + b"\r\n--outer--\r\n"
    )

    issues = diagnose_eml(source, parse_eml(source))

    assert any(issue.category == "eml.base64_content_gap" for issue in issues)
    assert removed not in source
    assert generate_eml_plans(source, parse_eml(source)) == ()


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
    assert invalid.metrics["defect_count"] >= 1
    assert invalid.metrics["roundtrip_integrity"] is True
    assert "roundtrip_integrity" not in invalid.warnings
    assert valid.metrics["roundtrip_integrity"] is True


def test_validator_uses_shared_body_analysis_metrics(tmp_path):
    source = (
        b"From: sender@example.test\r\n"
        b"Content-Type: text/plain\r\n"
        b"\r\n"
        b"shared decoded body\r\n"
    )
    path = tmp_path / "shared-analysis.eml"
    path.write_bytes(source)

    result = validate_eml(path)

    assert result.metrics["decoded_text_bytes"] == len(b"shared decoded body\r\n")
    assert result.metrics["part_count"] == 1
    assert result.metrics["header_count"] == 2
    assert result.metrics["roundtrip_integrity"] is True


def test_validator_reports_exact_semantic_leaf_payload_metrics(tmp_path):
    path = tmp_path / "semantic-metrics.eml"
    path.write_bytes(multipart_eml())

    result = validate_eml(path)

    for name in (
        "semantic_payload_bytes",
        "text_payload_bytes",
        "image_payload_bytes",
        "attachment_count",
        "issue_count",
    ):
        assert type(result.metrics[name]) is int
    assert result.metrics["text_payload_bytes"] == result.metrics["decoded_text_bytes"]
    assert result.metrics["image_payload_bytes"] == 0
    assert result.metrics["semantic_payload_bytes"] == (
        result.metrics["text_payload_bytes"] + result.metrics["image_payload_bytes"]
    )
    assert result.metrics["issue_count"] == result.metrics["defect_count"]


def test_validator_counts_only_image_attachments_as_image_payload(tmp_path):
    image = b"\x89PNG\r\n"
    document = b"document bytes"
    source = (
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=outer\r\n"
        b"\r\n"
        b"--outer\r\n"
        b"Content-Type: text/plain\r\n"
        b"\r\n"
        b"message body\r\n"
        b"--outer\r\n"
        b"Content-Type: image/png\r\n"
        b"Content-Disposition: attachment; filename=image.png\r\n"
        b"Content-Transfer-Encoding: base64\r\n"
        b"\r\n"
        b"iVBORw0K\r\n"
        b"--outer\r\n"
        b"Content-Type: application/pdf\r\n"
        b"Content-Disposition: attachment; filename=document.pdf\r\n"
        b"Content-Transfer-Encoding: base64\r\n"
        b"\r\n"
        b"ZG9jdW1lbnQgYnl0ZXM=\r\n"
        b"--outer--\r\n"
    )
    path = tmp_path / "mixed-attachments.eml"
    path.write_bytes(source)

    result = validate_eml(path)

    assert result.loadable is True
    assert result.metrics["attachment_count"] == 2
    assert result.metrics["decoded_attachment_bytes"] == len(image) + len(document)
    assert result.metrics["image_payload_bytes"] == len(image)
    assert result.metrics["semantic_payload_bytes"] == result.metrics["text_payload_bytes"] + len(image)


def test_validator_rejects_dangling_quoted_printable_and_header_object_defects(tmp_path):
    quoted_printable = tmp_path / "dangling.eml"
    quoted_printable.write_bytes(b"Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nabc=\r\n")
    malformed_header = tmp_path / "malformed-header.eml"
    malformed_header.write_bytes(b"Content-Type: text/plain; charset=\"unterminated\r\n\r\nreadable\r\n")

    qp_result = validate_eml(quoted_printable)
    header_result = validate_eml(malformed_header)

    assert qp_result.loadable is False
    assert "strict_quoted_printable_decode" in qp_result.warnings
    assert qp_result.metrics["defect_count"] >= 1
    assert header_result.loadable is False
    assert header_result.metrics["defect_count"] >= 1


def test_diagnosis_locates_a_header_run_after_a_premature_separator():
    damaged = (
        b"From: sender@example.test\r\n"
        b"To: recipient@example.test\r\n"
        b"Date: Tue, 01 Jan 2024 00:00:00 +0000\r\n"
        b"Message-ID: <example@test>\r\n"
        b"\r\n"
        b"Received: from relay.example.test\r\n"
        b"X-Trace: relay evidence\r\n"
        b"\r\n"
        b"readable body\r\n"
    )

    issue = next(
        item
        for item in diagnose_eml(damaged, parse_eml(damaged))
        if item.category == "eml.header_run_after_separator"
    )

    assert issue.precision.value == "bounded"
    assert issue.offset <= damaged.index(b"Received:") <= issue.end_offset


def test_diagnosis_finds_an_early_header_run_before_a_large_body():
    damaged = (
        b"From: sender@example.test\r\n"
        b"Message-ID: <example@test>\r\n"
        b"\r\n"
        b"Received: from relay.example.test\r\n"
        b"X-Trace: relay evidence\r\n"
        b"\r\n"
        + b"retained body\r\n" * 9_000
    )

    issues = diagnose_eml(damaged, parse_eml(damaged))

    assert any(item.category == "eml.header_run_after_separator" for item in issues)


def test_diagnosis_reports_the_bounded_body_range_for_invalid_declared_transfer():
    damaged = (
        b"From: sender@example.test\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Transfer-Encoding: base64\r\n"
        b"\r\n"
        b"QUJD!A==\r\n"
    )

    issue = next(
        item
        for item in diagnose_eml(damaged, parse_eml(damaged))
        if item.category == "eml.invalid_declared_transfer"
    )

    assert issue.offset <= damaged.index(b"!") <= issue.end_offset
    assert "preserve_prefix" in issue.strategies


def test_diagnosis_locates_a_transfer_header_merged_with_its_first_body_line():
    damaged = (
        b"From: sender@example.test\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Transfer-Encoding: base64QUJDRA==\r\n"
        b"\r\n"
        b"next body line\r\n"
    )

    issue = next(
        item
        for item in diagnose_eml(damaged, parse_eml(damaged))
        if item.category == "eml.merged_transfer_header_body"
    )

    assert issue.offset <= damaged.index(b"QUJD") <= issue.end_offset
    assert "insert_header_body_separator" in issue.strategies


def test_merged_transfer_header_body_is_repaired_without_payload_guessing(tmp_path):
    damaged = (
        b"From: sender@example.test\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Transfer-Encoding: base64QUJDRA==\r\n"
        b"\r\n"
    )

    plan = generate_eml_plans(damaged, parse_eml(damaged))[0]
    repaired = apply_patch_plan(damaged, plan)
    output = tmp_path / "merged-transfer.eml"
    output.write_bytes(repaired)
    validation = validate_eml(output)

    assert b"Content-Transfer-Encoding: base64\r\n\r\nQUJDRA==" in repaired
    assert repaired.count(b"QUJDRA==") == 1
    assert validation.loadable is True
    assert validation.metrics["defect_count"] == 0


def test_premature_header_separator_and_merged_transfer_are_repaired_together(tmp_path):
    damaged = (
        b"From: sender@example.test\r\n"
        b"Message-ID: <example@test>\r\n"
        b"\r\n"
        b"Received: from relay.example.test\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Transfer-Encoding: base64QUJDRA==\r\n"
    )

    plans = generate_eml_plans(damaged, parse_eml(damaged))
    assert plans
    repaired = apply_patch_plan(damaged, plans[0])
    output = tmp_path / "combined.eml"
    output.write_bytes(repaired)
    validation = validate_eml(output)

    assert b"Message-ID: <example@test>\r\nMIME-Version: 1.0\r\nReceived:" in repaired
    assert b"Content-Transfer-Encoding: base64\r\n\r\nQUJDRA==" in repaired
    assert validation.loadable is True


def test_overlong_quoted_printable_lines_are_soft_wrapped_without_changing_text(tmp_path):
    body = b"=E4" * 26
    damaged = (
        b"From: sender@example.test\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Transfer-Encoding: quoted-printable"
        + body
        + b"\r\n"
    )

    plan = generate_eml_plans(damaged, parse_eml(damaged))[0]
    repaired = apply_patch_plan(damaged, plan)
    output = tmp_path / "soft-wrapped.eml"
    output.write_bytes(repaired)
    validation = validate_eml(output)
    message = BytesParser(policy=policy.default).parsebytes(repaired)

    assert b"Content-Transfer-Encoding: quoted-printable\r\n\r\n" in repaired
    assert b"=\r\n" in repaired
    assert message.get_payload(decode=True) == (b"\xe4" * 26) + b"\r\n"
    assert validation.loadable is True
    assert validation.metrics["defect_count"] == 0


def test_declared_quoted_printable_overlong_line_is_soft_wrapped(tmp_path):
    body = b"=E4" * 26
    damaged = (
        b"From: sender@example.test\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Transfer-Encoding: quoted-printable\r\n"
        b"\r\n"
        + body
        + b"\r\n"
    )

    plan = generate_eml_plans(damaged, parse_eml(damaged))[0]
    repaired = apply_patch_plan(damaged, plan)
    output = tmp_path / "declared-soft-wrapped.eml"
    output.write_bytes(repaired)
    validation = validate_eml(output)
    message = BytesParser(policy=policy.default).parsebytes(repaired)

    assert b"=\r\n" in repaired
    assert message.get_payload(decode=True) == (b"\xe4" * 26) + b"\r\n"
    assert validation.loadable is True
    assert validation.metrics["defect_count"] == 0


def test_boundary_separator_repair_rescans_child_quoted_printable_body(tmp_path):
    body = b"=E4" * 26
    clean = (
        b"From: sender@example.test\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=outer\r\n"
        b"\r\n"
        b"--outer\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Transfer-Encoding: quoted-printable\r\n"
        b"\r\n"
        + body
        + b"\r\n"
        b"--outer\r\n"
        b"Content-Type: text/plain\r\n"
        b"\r\n"
        b"second part\r\n"
        b"--outer--\r\n"
    )
    damaged = clean.replace(b"\r\n\r\n--outer", b"--outer", 1)

    plan = generate_eml_plans(damaged, parse_eml(damaged))[0]
    repaired = apply_patch_plan(damaged, plan)
    output = tmp_path / "boundary-rescan.eml"
    output.write_bytes(repaired)
    validation = validate_eml(output)
    message = BytesParser(policy=policy.default).parsebytes(repaired)
    leaf = next(part for part in message.walk() if part.get("Content-Transfer-Encoding") == "quoted-printable")

    assert b"=\r\n" in repaired
    assert leaf.get_payload(decode=True) == b"\xe4" * 26
    assert validation.loadable is True
    assert validation.metrics["defect_count"] == 0


def test_malformed_content_header_line_is_demoted_to_body_with_separator(tmp_path):
    damaged = (
        b"From: sender@example.test\r\n"
        b"To: recipient@example.test\r\n"
        b"X-Mailer: WebMail\r\n"
        b"Content-Ty=\"utf-8\"\r\n"
        b"\r\n"
        b"SGVsbG8sIHRoaXMgaXMgYm9keSB0ZXh0Lg==\r\n"
    )

    plan = generate_eml_plans(damaged, parse_eml(damaged))[0]
    repaired = apply_patch_plan(damaged, plan)
    output = tmp_path / "demoted-content-line.eml"
    output.write_bytes(repaired)
    validation = validate_eml(output)

    assert b"X-Mailer: WebMail\r\n\r\nContent-Ty=\"utf-8\"" in repaired
    assert validation.loadable is True
    assert validation.structural_score >= 0.80
    assert validation.metrics["defect_count"] == 0


def test_malformed_content_type_value_is_demoted_when_body_evidence_survives(tmp_path):
    damaged = (
        b"From: sender@example.test\r\n"
        b"X-Mailer: WebMail\r\n"
        b"Content-Type: text/plaiharset=\"utf-8\"\r\n"
        b"\r\n"
        b"SGVsbG8sIHRoaXMgaXMgYm9keSB0ZXh0Lg==\r\n"
    )

    plan = generate_eml_plans(damaged, parse_eml(damaged))[0]
    repaired = apply_patch_plan(damaged, plan)
    output = tmp_path / "demoted-content-type-value.eml"
    output.write_bytes(repaired)
    validation = validate_eml(output)

    assert b"X-Mailer: WebMail\r\n\r\nContent-Type: text/plaiharset" in repaired
    assert validation.loadable is True
    assert validation.structural_score >= 0.80
    assert validation.metrics["defect_count"] == 0


def test_diagnosis_locates_an_unlabelled_base64_record_gap_without_repairing_it():
    encoded_line = b"QUJD" * 19
    damaged = (
        b"From: sender@example.test\r\n"
        b"Subject: attachment\r\n"
        b"\r\n"
        + encoded_line
        + b"\r\n"
        + encoded_line[:-4]
        + b"\r\n"
        + encoded_line
        + b"\r\n"
    )

    issue = next(
        item
        for item in diagnose_eml(damaged, parse_eml(damaged))
        if item.category == "eml.base64_content_gap"
    )

    assert issue.offset <= damaged.index(encoded_line[:-4]) + len(encoded_line[:-4]) <= issue.end_offset
    assert issue.strategies == ("preserve_prefix", "emit_partial_suffix")
    assert generate_eml_plans(damaged, parse_eml(damaged)) == ()


def test_diagnosis_locates_unlabelled_base64_gap_after_malformed_preamble():
    normal_a = b"A" * 76
    short = b"B" * 60
    normal_c = b"C" * 76
    damaged = (
        b"From: sender@example.test\r\n"
        b"Subject: attachment\r\n"
        b"\r\n"
        b"Content-Ty=\"utf-8\"\r\n"
        b"\r\n"
        b"\r\n"
        + normal_a
        + b"\r\n"
        + short
        + b"\r\n"
        + normal_c
        + b"\r\n"
    )

    issue = next(
        item
        for item in diagnose_eml(damaged, parse_eml(damaged))
        if item.category == "eml.base64_content_gap"
    )

    assert issue.offset <= damaged.index(short) + len(short) <= issue.end_offset
    assert issue.strategies == ("preserve_prefix", "emit_partial_suffix")
    assert generate_eml_plans(damaged, parse_eml(damaged)) == ()


def test_diagnosis_locates_unlabelled_base64_record_separator_gap_after_preamble():
    normal_a = b"A" * 76
    merged = b"B" * 140
    normal_c = b"C" * 76
    final = b"D" * 40
    damaged = (
        b"From: sender@example.test\r\n"
        b"Subject: attachment\r\n"
        b"\r\n"
        b"Content-Ty=\"utf-8\"\r\n"
        b"\r\n"
        b"\r\n"
        + normal_a
        + b"\r\n"
        + merged
        + b"\r\n"
        + normal_c
        + b"\r\n"
        + final
        + b"\r\n"
    )

    issue = next(
        item
        for item in diagnose_eml(damaged, parse_eml(damaged))
        if item.category == "eml.base64_record_separator_gap"
    )

    assert issue.offset <= damaged.index(merged) <= issue.end_offset
    assert issue.strategies == ("insert_base64_record_separator", "preserve_payload")
    assert generate_eml_plans(damaged, parse_eml(damaged)) == ()


def test_diagnosis_reports_unlabelled_encoded_base64_body():
    line = b"QUJD" * 19
    damaged = (
        b"MIME-Version: 1.0\r\n"
        b"From: sender@example.test\r\n"
        b"Subject: encoded body\r\n"
        b"\r\n"
        b"\r\n"
        + line
        + b"\r\n"
        + line
        + b"\r\n"
        + line[:40]
        + b"\r\n"
    )

    issue = next(
        item
        for item in diagnose_eml(damaged, parse_eml(damaged))
        if item.category == "eml.unlabelled_encoded_body"
    )

    assert issue.offset <= damaged.index(line) <= issue.end_offset
    assert issue.strategies == ("diagnose_missing_transfer_headers",)


def test_diagnosis_reports_unlabelled_base64_body_with_one_anomalous_record():
    line = b"QUJD" * 19
    anomalous = (b"REVG" * 25) + b"R"
    damaged = (
        b"MIME-Version: 1.0\r\n"
        b"From: sender@example.test\r\n"
        b"Subject: encoded body\r\n"
        b"\r\n"
        b"\r\n"
        + b"\r\n".join((line, line, anomalous, line, line))
        + b"\r\n"
    )

    issue = next(
        item
        for item in diagnose_eml(damaged, parse_eml(damaged))
        if item.category == "eml.unlabelled_encoded_body"
    )

    assert issue.offset <= damaged.index(anomalous) <= issue.end_offset
    assert issue.strategies == ("diagnose_missing_transfer_headers",)


def test_diagnosis_reports_unlabelled_quoted_printable_body():
    damaged = (
        b"MIME-Version: 1.0\r\n"
        b"From: sender@example.test\r\n"
        b"Subject: encoded body\r\n"
        b"\r\n"
        b"\r\n"
        b"hello=20world=\r\n"
        b"continued=2E line=\r\n"
        b"third=20line\r\n"
    )

    issue = next(
        item
        for item in diagnose_eml(damaged, parse_eml(damaged))
        if item.category == "eml.unlabelled_encoded_body"
    )

    assert issue.offset <= damaged.index(b"hello=20world") <= issue.end_offset
    assert issue.strategies == ("diagnose_missing_transfer_headers",)


def test_diagnosis_reports_unlabelled_quoted_printable_soft_wrapped_body():
    damaged = (
        b"MIME-Version: 1.0\r\n"
        b"From: sender@example.test\r\n"
        b"Subject: encoded body\r\n"
        b"\r\n"
        b"\r\n"
        b"The bicycle is a simple, efficient, and environmentally friendly invention th=\r\n"
        b"at changed personal transportation. It is affordable and useful=\r\n"
        b"for short trips, and beneficial for health. It can also offer knowledge=\r\n"
        b"and personal meaning.\r\n"
    )

    issue = next(
        item
        for item in diagnose_eml(damaged, parse_eml(damaged))
        if item.category == "eml.unlabelled_encoded_body"
    )

    assert issue.offset <= damaged.index(b"The bicycle") <= issue.end_offset
    assert issue.strategies == ("diagnose_missing_transfer_headers",)


def test_unlabelled_encoded_body_diagnosis_ignores_plain_text_near_neighbors():
    plain = (
        b"MIME-Version: 1.0\r\n"
        b"From: sender@example.test\r\n"
        b"Subject: ordinary body\r\n"
        b"\r\n"
        b"\r\n"
        b"This line mentions AAAAAAAA and BBBBBBBB but is prose.\r\n"
        b"A single formula line can end with =\r\n"
        b"without making the whole body quoted printable.\r\n"
    )

    assert not any(
        item.category == "eml.unlabelled_encoded_body"
        for item in diagnose_eml(plain, parse_eml(plain))
    )


def test_validator_enforces_physical_transfer_line_and_literal_byte_rules(tmp_path):
    invalid_sources = {
        "base64-long": b"Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b"QUJD" * 20 + b"\r\n",
        "quoted-printable-long": b"Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" + b"A" * 77 + b"\r\n",
        "quoted-printable-trailing-space": b"Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nplain \r\n",
        "quoted-printable-raw-nul": b"Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nplain\x00text\r\n",
    }
    for name, source in invalid_sources.items():
        path = tmp_path / f"{name}.eml"
        path.write_bytes(source)
        result = validate_eml(path)
        assert result.loadable is False
        assert result.warnings
        assert result.metrics["defect_count"] >= 1

    valid_path = tmp_path / "quoted-printable-soft-break.eml"
    valid_path.write_bytes(b"Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhello=\r\nworld=20ok\r\n")
    valid = validate_eml(valid_path)

    assert valid.loadable is True
    assert valid.metrics["decoded_text_bytes"] == len(b"helloworld ok\r\n")


def test_synthesized_tspecial_boundary_is_quoted_and_multiple_boundaries_are_ambiguous():
    quoted_source = (
        b"MIME-Version: 1.0\r\nFrom: sender@example.test\r\n\r\n"
        b"--a:b\r\nContent-Type: text/plain\r\n\r\nbody\r\n--a:b--\r\n"
    )
    repaired = apply_patch_plan(quoted_source, generate_eml_plans(quoted_source, parse_eml(quoted_source))[0])
    ambiguous = (
        b"MIME-Version: 1.0\r\n\r\n"
        b"--first\r\nContent-Type: text/plain\r\n\r\none\r\n--first--\r\n"
        b"--second\r\nContent-Type: text/plain\r\n\r\ntwo\r\n--second--\r\n"
    )

    assert b'boundary="a:b"' in repaired
    assert generate_eml_plans(ambiguous, parse_eml(ambiguous)) == ()
    assert any(issue.category == "eml.ambiguous_boundary_evidence" for issue in diagnose_eml(ambiguous, parse_eml(ambiguous)))


def test_quoted_boundary_with_a_deleted_separator_is_repaired_or_declined_conservatively(tmp_path):
    clean = multipart_eml().replace(b"outer", b"a:b").replace(b"boundary=a:b", b'boundary="a:b"')
    damaged = clean.replace(b"MIME-Version: 1.0\r\n", b"").replace(b"\r\n\r\n", b"", 1)
    plans = generate_eml_plans(damaged, parse_eml(damaged))

    if plans:
        output = tmp_path / "quoted-boundary.eml"
        output.write_bytes(apply_patch_plan(damaged, plans[0]))
        result = validate_eml(output)
        assert result.loadable is True
        assert result.metrics["defect_count"] == 0


def test_valid_nested_declared_multipart_is_not_ambiguous():
    source = (
        b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=outer\r\n\r\n"
        b"--outer\r\nContent-Type: multipart/alternative; boundary=inner\r\n\r\n"
        b"--inner\r\nContent-Type: text/plain\r\n\r\nplain\r\n"
        b"--inner\r\nContent-Type: text/html\r\n\r\n<html>plain</html>\r\n"
        b"--inner--\r\n--outer--\r\n"
    )

    issues = diagnose_eml(source, parse_eml(source))

    assert not any(issue.category == "eml.ambiguous_boundary_evidence" for issue in issues)


def test_marker_counting_scans_newline_heavy_input_without_line_tuple_materialization(monkeypatch):
    def fail_lines(*args, **kwargs):
        raise AssertionError("marker counting must scan streaming bytes")

    monkeypatch.setattr(eml_repair, "_lines", fail_lines)

    assert eml_repair._marker_counts(b"\n" * 1_000_000) == {}
