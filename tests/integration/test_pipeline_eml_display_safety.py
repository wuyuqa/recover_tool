from __future__ import annotations

import json
from pathlib import Path

from recover_tool.pipeline import RecoveryConfig, recover_one
from tests.builders.eml import multipart_eml


def _multipart_eml_with_app2_like_binary_text() -> bytes:
    return multipart_eml().replace(
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: quoted-printable\r\n\r\n"
        b"Hello=20world\r\n",
        b"Content-Type: text/plain; charset=unicode_escape\r\n"
        b"Content-Transfer-Encoding: 7bit\r\n\r\n"
        b"\\ud800\r\n\xff\xd8\xff\xe2APP2META\r\n",
    )


def test_pipeline_does_not_crash_on_app2_like_binary_in_eml_display_text(tmp_path: Path) -> None:
    source = tmp_path / "app2-like"
    source.write_bytes(_multipart_eml_with_app2_like_binary_text())

    outcome = recover_one(source, tmp_path / "output", RecoveryConfig(per_file_seconds=20))

    assert "pipeline_crash:ValueError" not in outcome.warnings
    assert "pipeline_crash:UnicodeEncodeError" not in outcome.warnings
    assert outcome.audit_path.is_file()
    json.loads(outcome.audit_path.read_text(encoding="utf-8"))
