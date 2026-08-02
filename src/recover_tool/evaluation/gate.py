from __future__ import annotations

import argparse
import ast
from dataclasses import asdict, dataclass
from email import policy
from email.parser import BytesParser
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from time import monotonic
from typing import Any, Callable, Iterable

from pypdf import PdfReader

from recover_tool.core.model import DetectionResult, FileType, FormatEvidence, ValidationResult
from recover_tool.detection.fusion import ThresholdConfig, fuse_evidence
from recover_tool.evaluation.corpus import CorpusPair, iter_training_pairs
from recover_tool.evaluation.metrics import normalized_lcs, pixel_match
from recover_tool.evaluation.mutations import MutationSpec, apply_mutation
from recover_tool.formats.eml.validate import validate_eml
from recover_tool.formats.jpeg.validate import validate_jpeg
from recover_tool.formats.pdf.validate import validate_pdf
from recover_tool.pipeline import RecoveryConfig, _detect, recover_one


_SEED = 20260731
_FILE_TYPES = (FileType.JPEG, FileType.PDF, FileType.EML)
_VALIDATORS: dict[FileType, Callable[[Path], ValidationResult]] = {
    FileType.JPEG: validate_jpeg,
    FileType.PDF: validate_pdf,
    FileType.EML: validate_eml,
}
_DEFAULT_NEGATIVES = {
    "png": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    "zip": b"PK\x03\x04\x14\x00\x00\x00",
    "docx": b"PK\x03\x04[Content_Types].xmlword/document.xml",
    "mp4": b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom",
    "text": b"This is ordinary plain text without a MIME header block.",
    "random": Random(_SEED).randbytes(256),
}


@dataclass(frozen=True, slots=True)
class _SyntheticSample:
    sample_id: str
    group_id: str
    file_type: FileType
    data: bytes


def _evidence(detection: DetectionResult) -> list[dict[str, Any]]:
    return [
        {
            "code": item.code,
            "weight": item.weight,
            "offset": item.offset,
            "detail": item.detail,
        }
        for item in (*detection.evidence, *detection.conflicts)
    ]


def _decision(detection: DetectionResult) -> str:
    return detection.selected.value if detection.selected is not None else detection.state.value


def _mutations(data: bytes, seed: int) -> tuple[bytes, ...]:
    if not data:
        return (data,) * 5
    middle = len(data) // 2
    quarter = len(data) // 4
    spans = (
        MutationSpec(seed, (), (), ((middle, min(len(data), middle + 1)),)),
        MutationSpec(seed + 1, (), ((quarter, min(len(data), quarter + 1)),), ()),
        MutationSpec(seed + 2, ((max(0, len(data) - 1), len(data)),), (), ()),
        MutationSpec(
            seed + 3,
            (),
            (),
            (((3 * quarter), min(len(data), (3 * quarter) + 1)),),
        ),
    )
    return (
        data,
        data + b"\x00",
        *(apply_mutation(data, spec) for spec in spans),
    )


def _synthetic_samples(pairs: Iterable[CorpusPair]) -> tuple[_SyntheticSample, ...]:
    samples: list[_SyntheticSample] = []
    for pair in pairs:
        data = pair.reference_path.read_bytes()
        for variant, mutated in enumerate(_mutations(data, _SEED + int(pair.file_id) * 17)):
            samples.append(
                _SyntheticSample(
                    f"synthetic:{pair.file_id}:{variant}",
                    pair.file_id,
                    pair.file_type,
                    mutated,
                )
            )
    return tuple(samples)


def _grouped_folds(samples: Iterable[_SyntheticSample]) -> tuple[tuple[str, ...], ...]:
    groups_by_type: dict[FileType, list[str]] = {file_type: [] for file_type in _FILE_TYPES}
    seen: set[tuple[FileType, str]] = set()
    for sample in samples:
        key = (sample.file_type, sample.group_id)
        if key not in seen:
            seen.add(key)
            groups_by_type[sample.file_type].append(sample.group_id)
    folds: list[list[str]] = [[] for _ in range(5)]
    random = Random(_SEED)
    for file_type in _FILE_TYPES:
        groups = sorted(groups_by_type[file_type])
        random.shuffle(groups)
        for index, group in enumerate(groups):
            folds[index % 5].append(group)
    return tuple(tuple(sorted(fold)) for fold in folds)


def _detect_bytes(data: bytes, config: ThresholdConfig) -> DetectionResult:
    return _detect(data, threshold_config=config)[0]


def _negative_samples(root: Path) -> tuple[tuple[str, bytes], ...]:
    negative_root = root / "negative"
    if negative_root.is_dir():
        return tuple(
            (f"negative:{path.name}", path.read_bytes())
            for path in sorted(negative_root.iterdir(), key=lambda path: path.name)
            if path.is_file()
        )
    return tuple((f"negative:{name}", data) for name, data in _DEFAULT_NEGATIVES.items())


def _calibrate(
    samples: tuple[_SyntheticSample, ...],
    development_groups: set[str],
    negatives: tuple[tuple[str, bytes], ...],
) -> ThresholdConfig:
    candidates = (
        ThresholdConfig(),
        *(
            ThresholdConfig(
                confident_threshold=confident,
                unknown_threshold=unknown,
                margin=margin,
            )
            for confident in (0.55, 0.60, 0.65, 0.70)
            for unknown in (0.20, 0.25, 0.30, 0.35)
            for margin in (0.05, 0.10, 0.15)
            if unknown <= confident
        ),
    )
    best = ThresholdConfig()
    best_key = (-1.0, -1.0, -1.0, -1.0)
    development = tuple(sample for sample in samples if sample.group_id in development_groups)
    baseline = ThresholdConfig()
    detected_development = tuple(
        (sample, _detect_bytes(sample.data, baseline)) for sample in development
    )
    detected_negatives = tuple(
        (sample_id, _detect_bytes(data, baseline)) for sample_id, data in negatives
    )

    def refusion(detection: DetectionResult, config: ThresholdConfig) -> DetectionResult:
        return fuse_evidence(
            tuple(
                FormatEvidence(
                    file_type,
                    detection.scores.get(file_type, 0.0),
                    (),
                    (),
                    detection.coverage,
                )
                for file_type in _FILE_TYPES
            ),
            threshold_config=config,
        )

    for config in candidates:
        known_correct = sum(
            refusion(detection, config).selected is sample.file_type
            for sample, detection in detected_development
        )
        false_positives = sum(
            refusion(detection, config).selected in _FILE_TYPES
            for _, detection in detected_negatives
        )
        known_rate = known_correct / max(1, len(development))
        negative_rate = false_positives / max(1, len(negatives))
        key = (known_rate, -negative_rate, config.confident_threshold, config.unknown_threshold)
        if key > best_key:
            best_key = key
            best = config
    return best


def _is_evaluation_module(module: str) -> bool:
    return module == "recover_tool.evaluation" or module.startswith("recover_tool.evaluation.")


def _imports_evaluation(node: ast.AST, path: Path, source_root: Path) -> bool:
    if isinstance(node, ast.Import):
        return any(_is_evaluation_module(alias.name) for alias in node.names)
    if isinstance(node, ast.ImportFrom):
        if node.level == 0:
            if node.module and _is_evaluation_module(node.module):
                return True
            return node.module == "recover_tool" and any(
                alias.name == "evaluation" or alias.name.startswith("evaluation.")
                for alias in node.names
            )
        package_parts = (source_root.name, *path.relative_to(source_root).parent.parts)
        if node.level > len(package_parts):
            return False
        base_parts = package_parts[: len(package_parts) - node.level + 1]
        if node.module:
            return _is_evaluation_module(".".join((*base_parts, node.module)))
        return any(
            _is_evaluation_module(".".join((*base_parts, alias.name)))
            for alias in node.names
        )
    if not isinstance(node, ast.Call) or not node.args:
        return False
    imported_module = node.args[0]
    if not isinstance(imported_module, ast.Constant) or not isinstance(imported_module.value, str):
        return False
    function = node.func
    is_import = isinstance(function, ast.Name) and function.id == "__import__"
    is_import_module = isinstance(function, ast.Attribute) and function.attr == "import_module"
    return (is_import or is_import_module) and _is_evaluation_module(imported_module.value)


def _runtime_isolation_violations() -> list[str]:
    source_root = Path(__file__).resolve().parents[1]
    violations: list[str] = []
    for path in source_root.rglob("*.py"):
        if path.is_relative_to(source_root / "evaluation"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        if any(_imports_evaluation(node, path, source_root) for node in ast.walk(tree)):
            violations.append(str(path.relative_to(source_root)))
    return violations


def _extract_text(path: Path, file_type: FileType) -> str:
    try:
        if file_type is FileType.PDF:
            return "\n".join(page.extract_text() or "" for page in PdfReader(path).pages)[:4096]
        if file_type is FileType.EML:
            message = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
            parts: list[str] = []
            for part in message.walk():
                if part.is_multipart():
                    continue
                payload = part.get_payload(decode=True)
                if payload:
                    parts.append(payload.decode(part.get_content_charset() or "utf-8", "replace"))
            return "\n".join(parts)[:4096]
    except Exception:
        return ""
    return ""


def _official_like_score(reference: Path, candidate: Path, file_type: FileType) -> float:
    try:
        if file_type is FileType.JPEG:
            return pixel_match(reference, candidate)
        return normalized_lcs(_extract_text(reference, file_type), _extract_text(candidate, file_type))
    except Exception:
        return 0.0


def _validation_record(validation: ValidationResult) -> dict[str, Any]:
    return {
        "loadable": validation.loadable,
        "structural_score": validation.structural_score,
        "content_yield": validation.content_yield,
        "warnings": list(validation.warnings),
    }


def _rate(successes: int, total: int) -> float:
    return successes / total if total else 1.0


def _artifact_root(report_path: Path) -> Path:
    resolved = report_path.resolve()
    for parent in (resolved.parent, *resolved.parents):
        if parent.name == ".artifacts":
            return parent
    raise ValueError("gate reports and temporary outputs must be under .artifacts")


def run_gate(root: Path, report_path: Path) -> dict[str, Any]:
    started = monotonic()
    root = Path(root)
    report_path = Path(report_path)
    artifact_root = _artifact_root(report_path)
    artifact_root.mkdir(parents=True, exist_ok=True)
    pairs = tuple(iter_training_pairs(root))
    synthetic = _synthetic_samples(pairs)
    folds = _grouped_folds(synthetic)
    holdout_groups = set(folds[4])
    development_groups = set().union(*(set(fold) for fold in folds[:4]))
    negatives = _negative_samples(root)
    thresholds = _calibrate(synthetic, development_groups, negatives)

    files: list[dict[str, Any]] = []
    training_failures: list[str] = []
    name_failures: list[str] = []
    easy_failures: list[str] = []
    medium_failures: list[str] = []
    hard_failures: list[str] = []
    easy_total = medium_total = hard_total = 0

    with TemporaryDirectory(prefix="recover-gate-", dir=artifact_root) as temporary_name:
        temporary = Path(temporary_name)
        for pair in pairs:
            data = pair.damaged_path.read_bytes()
            detection = _detect_bytes(data, thresholds)
            correct = detection.selected is pair.file_type
            if not correct:
                training_failures.append(pair.file_id)

            renamed = temporary / f"renamed-{len(files):04d}.bin"
            renamed.write_bytes(data)
            renamed_detection = _detect_bytes(renamed.read_bytes(), thresholds)
            if (detection.selected, detection.state) != (renamed_detection.selected, renamed_detection.state):
                name_failures.append(pair.file_id)

            validation = _VALIDATORS[pair.file_type](pair.damaged_path)
            candidate_path = pair.damaged_path
            recovery = None
            difficulty = int(pair.difficulty) if pair.difficulty.isdigit() else 20
            if not validation.loadable or difficulty > 6:
                output_dir = temporary / f"output-{pair.file_id}"
                recovery = recover_one(
                    pair.damaged_path,
                    output_dir,
                    RecoveryConfig(per_file_seconds=90.0, threshold_config=thresholds),
                )
                if recovery.output_path is not None:
                    candidate_path = recovery.output_path
                    validation = _VALIDATORS[pair.file_type](candidate_path)

            if difficulty <= 6:
                easy_total += 1
                if not validation.loadable:
                    easy_failures.append(pair.file_id)
            elif difficulty <= 12:
                medium_total += 1
                if not validation.loadable or validation.structural_score < 0.80:
                    medium_failures.append(pair.file_id)
            else:
                hard_total += 1
                baseline = _official_like_score(pair.reference_path, pair.damaged_path, pair.file_type)
                recovered = _official_like_score(pair.reference_path, candidate_path, pair.file_type)
                if recovered + 1e-12 < baseline:
                    hard_failures.append(pair.file_id)

            files.append(
                {
                    "sample_id": pair.file_id,
                    "expected": pair.file_type.value,
                    "decision": _decision(detection),
                    "state": detection.state.value,
                    "scores": {key.value: value for key, value in detection.scores.items()},
                    "evidence": _evidence(detection),
                    "difficulty": pair.difficulty,
                    "validation": _validation_record(validation),
                    "recovered": recovery is not None and recovery.output_path is not None,
                }
            )

    holdout = tuple(sample for sample in synthetic if sample.group_id in holdout_groups)
    holdout_failures: list[str] = []
    for sample in holdout:
        detection = _detect_bytes(sample.data, thresholds)
        if detection.selected is not sample.file_type:
            holdout_failures.append(sample.sample_id)
        files.append(
            {
                "sample_id": sample.sample_id,
                "expected": sample.file_type.value,
                "decision": _decision(detection),
                "state": detection.state.value,
                "scores": {key.value: value for key, value in detection.scores.items()},
                "evidence": _evidence(detection),
                "fold": 4,
            }
        )

    unknown_failures: list[str] = []
    for sample_id, data in negatives:
        detection = _detect_bytes(data, thresholds)
        if detection.selected in _FILE_TYPES:
            unknown_failures.append(sample_id)
        files.append(
            {
                "sample_id": sample_id,
                "expected": FileType.UNKNOWN.value,
                "decision": _decision(detection),
                "state": detection.state.value,
                "scores": {key.value: value for key, value in detection.scores.items()},
                "evidence": _evidence(detection),
            }
        )

    isolation_failures = _runtime_isolation_violations()
    elapsed = monotonic() - started
    metrics = {
        "known_recall": _rate(len(pairs) - len(training_failures), len(pairs)),
        "synthetic_holdout_known_recall": _rate(len(holdout) - len(holdout_failures), len(holdout)),
        "unknown_false_positive_rate": _rate(len(unknown_failures), len(negatives)),
        "easy_load_rate": _rate(easy_total - len(easy_failures), easy_total),
        "medium_structure_rate": _rate(medium_total - len(medium_failures), medium_total),
        "hard_non_regression_rate": _rate(hard_total - len(hard_failures), hard_total),
        "randomized_name_decision_mismatch_count": len(name_failures),
        "reference_isolation_violation_count": len(isolation_failures),
        "elapsed_seconds": elapsed,
    }
    gate_definitions = (
        ("training_known_recall", metrics["known_recall"] == 1.0, training_failures),
        ("synthetic_holdout_known_recall", metrics["synthetic_holdout_known_recall"] >= 0.98, holdout_failures),
        ("unknown_false_positive_rate", metrics["unknown_false_positive_rate"] <= 0.01, unknown_failures),
        ("easy_compatibility_load_rate", metrics["easy_load_rate"] == 1.0, easy_failures),
        ("medium_structural_repair_rate", metrics["medium_structure_rate"] == 1.0, medium_failures),
        ("hard_official_like_non_regression_rate", metrics["hard_non_regression_rate"] == 1.0, hard_failures),
        ("randomized_name_decision_mismatch_count", not name_failures, name_failures),
        ("reference_isolation_violation_count", not isolation_failures, isolation_failures),
        ("batch_elapsed_seconds", elapsed < 6600.0, [] if elapsed < 6600.0 else ["batch"]),
    )
    gates = {
        name: {"passed": passed, "failed_sample_ids": sorted(failures)}
        for name, passed, failures in gate_definitions
    }
    report: dict[str, Any] = {
        "passed": all(item["passed"] for item in gates.values()),
        "threshold_config": asdict(thresholds),
        "calibration": {
            "seed": _SEED,
            "fold_count": 5,
            "development_fold_indices": [0, 1, 2, 3],
            "holdout_fold_index": 4,
            "grouped_by_original_identity": True,
        },
        "counts": {
            "training": len(pairs),
            "synthetic_holdout": len(holdout),
            "negative": len(negatives),
            "easy": easy_total,
            "medium": medium_total,
            "hard": hard_total,
        },
        "metrics": metrics,
        "gates": gates,
        "files": files,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate recovery competition gates")
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args(argv)
    report = run_gate(args.root, args.report)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
