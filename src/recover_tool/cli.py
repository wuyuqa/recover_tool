from __future__ import annotations

import argparse
import importlib
from pathlib import Path
from typing import Any, Sequence

from recover_tool import __version__
from recover_tool.core.audit import serialize_audit, write_audit
from recover_tool.pipeline import (
    RecoveryConfig,
    RecoveryOutcome,
    _recover_batch,
    _load_configured_jpeg_priors,
    inspect_path,
    recover_one,
)
from recover_tool.formats.jpeg.priors import build_jpeg_prior_pack
from recover_tool.formats.jpeg.search_runner import run_prior_search

_DEFAULTS = RecoveryConfig()


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return parsed


def _nonnegative_int(value: str) -> int:
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be non-negative")
    return parsed


def _nonnegative_float(value: str) -> float:
    parsed = float(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be non-negative")
    return parsed


def _outcome_payload(outcome: RecoveryOutcome) -> dict[str, Any]:
    return {
        "source_path": outcome.source_path,
        "file_type": outcome.file_type,
        "detection_state": outcome.detection_state,
        "output_path": outcome.output_path,
        "audit_path": outcome.audit_path,
        "selected_sha256": outcome.selected_sha256,
        "warnings": outcome.warnings,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="recover-tool",
        description=(
            "inspect exits 0 after local analysis; repair and batch exit 0 only when "
            "every requested recovery publishes an output, otherwise 1"
        ),
    )
    parser.add_argument("--version", action="version", version=f"recover-tool {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    build_pack_command = commands.add_parser("build-jpeg-prior-pack")
    build_pack_command.add_argument("path", type=Path)
    build_pack_command.add_argument("--output", type=Path, required=True)
    build_pack_command.add_argument("--origin", choices=("training_reference", "public_corpus", "user_library"), required=True)
    build_pack_command.add_argument("--license", dest="license_name", required=True)
    build_pack_command.add_argument("--source-name", required=True)

    inspect_command = commands.add_parser("inspect")
    inspect_command.add_argument("path", type=Path)
    inspect_command.add_argument("--max-bytes", type=_positive_int, default=_DEFAULTS.max_bytes)

    long_search_command = commands.add_parser("jpeg-long-search")
    long_search_command.add_argument("path", type=Path)
    long_search_command.add_argument("--store", type=Path, required=True)
    long_search_command.add_argument("--output", type=Path, required=True)
    long_search_command.add_argument("--prior-candidates", type=_positive_int, default=1024)
    long_search_command.add_argument("--jpeg-prior-library", type=Path, action="append", default=[])
    long_search_command.add_argument("--jpeg-prior-pack", type=Path, action="append", default=[])

    repair_command = commands.add_parser("repair")
    repair_command.add_argument("path", type=Path)
    repair_command.add_argument("--output", type=Path, required=True)
    repair_command.add_argument("--timeout", type=_nonnegative_float, default=_DEFAULTS.per_file_seconds, help="per-file seconds (default: 300); 0 means unlimited")
    repair_command.add_argument("--max-bytes", type=_positive_int, default=_DEFAULTS.max_bytes)
    repair_command.add_argument("--max-candidates", type=_nonnegative_int, default=_DEFAULTS.max_candidates, help="candidate cap for every format (default: 1024); 0 means unlimited")
    repair_command.add_argument("--jpeg-prior-library", type=Path, action="append", default=[])
    repair_command.add_argument("--jpeg-prior-pack", type=Path, action="append", default=[])

    batch_command = commands.add_parser("batch")
    batch_command.add_argument("path", type=Path)
    batch_command.add_argument("--output", type=Path, required=True)
    batch_command.add_argument("--audit", type=Path, required=True)
    batch_command.add_argument("--workers", type=_positive_int, default=_DEFAULTS.workers)
    batch_command.add_argument("--timeout", type=_nonnegative_float, default=_DEFAULTS.per_file_seconds, help="per-file seconds (default: 300); 0 means unlimited")
    batch_command.add_argument("--batch-seconds", type=_nonnegative_float, default=_DEFAULTS.batch_seconds)
    batch_command.add_argument("--max-bytes", type=_positive_int, default=_DEFAULTS.max_bytes)
    batch_command.add_argument("--max-candidates", type=_nonnegative_int, default=_DEFAULTS.max_candidates, help="candidate cap for every format (default: 1024); 0 means unlimited")
    batch_command.add_argument("--jpeg-prior-library", type=Path, action="append", default=[])
    batch_command.add_argument("--jpeg-prior-pack", type=Path, action="append", default=[])

    ceiling_command = commands.add_parser("content-ceiling")
    ceiling_command.add_argument("path", type=Path)
    ceiling_command.add_argument("--audit", type=Path, required=True)
    ceiling_command.add_argument("--output", type=Path, required=True)
    ceiling_command.add_argument("--reference", type=Path)
    ceiling_command.add_argument("--report", type=Path, required=True)

    preview_command = commands.add_parser("compile-submission-preview")
    preview_command.add_argument("--audit", type=Path, required=True)
    preview_command.add_argument("--output", type=Path, required=True)
    preview_command.add_argument("--destination", type=Path, required=True)
    preview_command.add_argument("--workbook", type=Path, required=True)
    preview_command.add_argument("--manifest", type=Path, required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    if arguments.command == "build-jpeg-prior-pack":
        pack = build_jpeg_prior_pack(
            (arguments.path,), arguments.output, origin=arguments.origin,
            license_name=arguments.license_name, source_name=arguments.source_name,
        )
        print(serialize_audit({"command": "build-jpeg-prior-pack", "pack_id": pack.pack_id, "record_count": len(pack.priors), "output_path": arguments.output}))
        return 0
    if arguments.command == "inspect":
        payload = inspect_path(arguments.path, RecoveryConfig(max_bytes=arguments.max_bytes))
        print(serialize_audit({"command": "inspect", **payload}))
        return 0
    if arguments.command == "repair":
        config = RecoveryConfig(
            per_file_seconds=arguments.timeout,
            max_bytes=arguments.max_bytes,
            max_candidates=arguments.max_candidates,
            jpeg_prior_libraries=tuple(arguments.jpeg_prior_library),
            jpeg_prior_packs=tuple(arguments.jpeg_prior_pack),
        )
        outcome = recover_one(arguments.path, arguments.output, config)
        print(serialize_audit({"command": "repair", "outcome": _outcome_payload(outcome)}))
        return 0 if outcome.output_path is not None else 1
    if arguments.command == "content-ceiling":
        scanned_roots = (
            arguments.path,
            arguments.audit,
            arguments.output,
            arguments.reference,
        )
        if any(
            root is not None and arguments.report.resolve().is_relative_to(root.resolve())
            for root in scanned_roots
        ):
            raise ValueError("report path must not be beneath a scanned directory")
        analyzer = importlib.import_module("recover_tool.evaluation.content_ceiling")
        manifest = analyzer.analyze_content_ceiling(
            arguments.path,
            arguments.audit,
            arguments.output,
            arguments.reference,
        )
        write_audit(arguments.report, manifest)
        print(
            serialize_audit(
                {
                    "command": "content-ceiling",
                    "entry_count": len(manifest["entries"]),
                    "report_path": arguments.report,
                }
            )
        )
        return 0
    if arguments.command == "jpeg-long-search":
        source = arguments.path.read_bytes()
        config = RecoveryConfig(
            jpeg_prior_libraries=tuple(arguments.jpeg_prior_library),
            jpeg_prior_packs=tuple(arguments.jpeg_prior_pack),
        )
        priors = _load_configured_jpeg_priors(config)
        result = run_prior_search(
            source,
            priors=priors,
            store_path=arguments.store,
            max_candidates=arguments.prior_candidates,
        )
        if result.best_output is None:
            print(serialize_audit({"command": "jpeg-long-search", "tested_states": result.tested_states, "completed_shards": result.completed_shards, "output_path": None}))
            return 3
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_bytes(result.best_output)
        print(serialize_audit({"command": "jpeg-long-search", "tested_states": result.tested_states, "completed_shards": result.completed_shards, "output_path": arguments.output, "best_evidence": result.best_evidence}))
        return 0
    if arguments.command == "compile-submission-preview":
        compiler = importlib.import_module("recover_tool.submission")
        preview = compiler.compile_submission_preview(
            arguments.audit,
            arguments.output,
            arguments.destination,
            arguments.workbook,
            arguments.manifest,
        )
        print(
            serialize_audit(
                {
                    "command": "compile-submission-preview",
                    "row_count": len(preview["rows"]),
                    "destination": arguments.destination,
                    "workbook": arguments.workbook,
                }
            )
        )
        return 0

    config = RecoveryConfig(
        per_file_seconds=arguments.timeout,
        max_bytes=arguments.max_bytes,
        max_candidates=arguments.max_candidates,
        workers=arguments.workers,
        batch_seconds=arguments.batch_seconds,
        jpeg_prior_libraries=tuple(arguments.jpeg_prior_library),
        jpeg_prior_packs=tuple(arguments.jpeg_prior_pack),
    )
    outcomes = _recover_batch(arguments.path, arguments.output, config, arguments.audit)
    print(
        serialize_audit(
            {
                "command": "batch",
                "outcomes": tuple(_outcome_payload(outcome) for outcome in outcomes),
            }
        )
    )
    return 0 if all(outcome.output_path is not None for outcome in outcomes) else 1


if __name__ == "__main__":
    raise SystemExit(main())
