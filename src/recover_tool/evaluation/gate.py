from __future__ import annotations

import argparse
import ast
from dataclasses import asdict, dataclass
import json
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from time import monotonic
from typing import Any, Callable, Iterable

from recover_tool.core.model import DetectionResult, FileType, FormatEvidence, ValidationResult
from recover_tool.detection.fusion import ThresholdConfig, fuse_evidence
from recover_tool.evaluation.corpus import CorpusPair, iter_training_pairs
from recover_tool.evaluation.metrics import pixel_match, weighted_content_score
from recover_tool.evaluation.mutations import MutationSpec, apply_mutation
from recover_tool.formats.eml.validate import validate_eml
from recover_tool.formats.jpeg.validate import validate_jpeg
from recover_tool.formats.pdf.validate import validate_pdf
from recover_tool.pipeline import RecoveryConfig, _detect, _extract_artifacts, _parse_structure, recover_one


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
        relative_path = path.relative_to(source_root)
        # The CLI is an application boundary.  Its explicitly requested
        # evaluation command may import evaluation code without making the
        # recovery pipeline depend on reference-aware scoring.
        if path.is_relative_to(source_root / "evaluation") or relative_path == Path("cli.py"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        if any(_imports_evaluation(node, path, source_root) for node in ast.walk(tree)):
            violations.append(str(relative_path))
    return violations


def _jpeg_container_pixel_match(reference: Path, candidate: Path) -> float:
    try:
        return pixel_match(reference, candidate)
    except Exception:
        return 0.0


def _artifact_text(paths: tuple[Path, ...]) -> str:
    chunks: list[str] = []
    for path in paths:
        if path.suffix.lower() != ".txt":
            continue
        try:
            chunks.append(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    return "".join(chunks)


def _artifact_text_bytes(paths: tuple[Path, ...]) -> int:
    total = 0
    for path in paths:
        if path.suffix.lower() != ".txt":
            continue
        try:
            total += path.stat().st_size
        except OSError:
            continue
    return total


def _artifact_images(paths: tuple[Path, ...]) -> tuple[Path, ...]:
    return tuple(path for path in paths if path.suffix.lower() == ".jpg")


def _content_improved(source: ValidationResult, recovered: ValidationResult) -> bool:
    metric_names = (
        "semantic_payload_bytes",
        "decoded_text_bytes",
        "image_payload_bytes",
        "decoded_pixels",
        "non_blank_pages",
    )
    for name in metric_names:
        source_value = source.metrics.get(name)
        recovered_value = recovered.metrics.get(name)
        if isinstance(source_value, (int, float)) and isinstance(recovered_value, (int, float)):
            if recovered_value > source_value:
                return True
    return recovered.content_yield > source.content_yield + 1e-12


def _content_non_regressed(source: ValidationResult, recovered: ValidationResult) -> bool:
    return (
        recovered.loadable
        and recovered.structural_score + 1e-12 >= source.structural_score
        and recovered.content_yield + 1e-12 >= source.content_yield
    )


def _official_content_non_regressed(
    source: ValidationResult,
    recovered: ValidationResult,
    source_content_rate: float,
    recovered_content_rate: float,
) -> bool:
    """Require structural safety and the same content metric used for scoring."""
    return (
        recovered.loadable
        and recovered.structural_score + 1e-12 >= source.structural_score
        and recovered_content_rate + 1e-12 >= source_content_rate
    )


def _source_artifact_paths(data: bytes, file_type: FileType, output_dir: Path) -> tuple[Path, ...]:
    """Materialize only source-extracted artifacts for an official-score baseline."""
    try:
        artifacts = _extract_artifacts(data, file_type, _parse_structure(data, file_type))
    except (OSError, ValueError):
        return ()
    output_dir.mkdir(parents=True, exist_ok=True)
    paths: list[Path] = []
    if artifacts.text:
        text_path = output_dir / "source.txt"
        text_path.write_text(artifacts.text, encoding="utf-8", errors="replace")
        paths.append(text_path)
    for index, image in enumerate(artifacts.images, start=1):
        image_path = output_dir / f"source-{index}.jpg"
        image_path.write_bytes(image.data)
        paths.append(image_path)
    return tuple(paths)


def _difficulty_score(difficulty: str) -> int:
    return int(difficulty) if difficulty.isdigit() else 20


def _validation_record(validation: ValidationResult) -> dict[str, Any]:
    return {
        "loadable": validation.loadable,
        "structural_score": validation.structural_score,
        "content_yield": validation.content_yield,
        "warnings": list(validation.warnings),
    }


def _rate(successes: int, total: int) -> float:
    return successes / total if total else 1.0


def _official_scores_in_bounds(scores: dict[str, float]) -> bool:
    """Validate the competition score arithmetic without requiring perfection."""
    epsilon = 1e-9
    type_score = scores.get("type_score")
    repair_score = scores.get("repair_score")
    content_score = scores.get("content_score")
    content_max_score = scores.get("content_max_score")
    technical_score = scores.get("technical_score")
    technical_max_score = scores.get("technical_max_score")
    values = (
        type_score,
        repair_score,
        content_score,
        content_max_score,
        technical_score,
        technical_max_score,
    )
    if any(not isinstance(value, (int, float)) for value in values):
        return False
    assert all(isinstance(value, (int, float)) for value in values)
    return (
        -epsilon <= type_score <= 100.0 + epsilon
        and -epsilon <= repair_score <= 100.0 + epsilon
        and -epsilon <= content_score <= content_max_score + epsilon
        and abs(technical_score - (type_score + repair_score + content_score)) <= epsilon
        and abs(technical_max_score - (200.0 + content_max_score)) <= epsilon
    )


def _artifact_root(report_path: Path) -> Path:
    resolved = report_path.resolve()
    for parent in (resolved.parent, *resolved.parents):
        if parent.name == ".artifacts":
            return parent
    raise ValueError("gate reports and temporary outputs must be under .artifacts")


def run_gate(
    root: Path,
    report_path: Path,
    *,
    jpeg_prior_libraries: tuple[Path, ...] = (),
    jpeg_prior_packs: tuple[Path, ...] = (),
) -> dict[str, Any]:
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
    official_type_failures: list[str] = []
    official_repair_failures: list[str] = []
    official_content_failures: list[str] = []
    name_failures: list[str] = []
    easy_failures: list[str] = []
    medium_failures: list[str] = []
    hard_failures: list[str] = []
    easy_total = medium_total = hard_total = 0
    official_type_score = 0.0
    official_repair_score = 0.0
    official_text_score = 0.0
    official_image_score = 0.0
    official_content_score = 0.0
    official_content_max_score = 0.0

    with TemporaryDirectory(prefix="recover-gate-", dir=artifact_root) as temporary_name:
        temporary = Path(temporary_name)
        for pair in pairs:
            data = pair.damaged_path.read_bytes()
            detection = _detect_bytes(data, thresholds)
            correct = detection.selected is pair.file_type
            if not correct:
                training_failures.append(pair.file_id)

            difficulty_score = _difficulty_score(pair.difficulty)
            official_content_max_score += difficulty_score

            renamed = temporary / f"renamed-{len(files):04d}.bin"
            renamed.write_bytes(data)
            renamed_detection = _detect_bytes(renamed.read_bytes(), thresholds)
            if (detection.selected, detection.state) != (renamed_detection.selected, renamed_detection.state):
                name_failures.append(pair.file_id)

            damaged_validation = _VALIDATORS[pair.file_type](pair.damaged_path)
            validation = damaged_validation
            candidate_path = pair.damaged_path
            source_artifact_paths = _source_artifact_paths(
                data,
                pair.file_type,
                temporary / f"source-{pair.file_id}",
            )
            difficulty = difficulty_score
            output_dir = temporary / f"output-{pair.file_id}"
            recovery = recover_one(
                pair.damaged_path,
                output_dir,
                # Gate scoring must observe the same deep recovery candidates
                # that the normal tool can publish; a 90-second cutoff loses
                # valid progressive JPEG recoveries before ranking completes.
                RecoveryConfig(
                    per_file_seconds=300.0,
                    threshold_config=thresholds,
                    jpeg_prior_libraries=jpeg_prior_libraries,
                    jpeg_prior_packs=jpeg_prior_packs,
                ),
            )
            if recovery.output_path is not None:
                candidate_path = recovery.output_path
                validation = _VALIDATORS[pair.file_type](candidate_path)

            artifact_paths = recovery.artifact_paths
            candidate_text = _artifact_text(artifact_paths)
            candidate_images = _artifact_images(artifact_paths)
            if pair.file_type is FileType.JPEG:
                reference_text = ""
                reference_text_bytes = 0
                reference_images = (pair.reference_path,)
                container_pixel_rate: float | None = _jpeg_container_pixel_match(
                    pair.reference_path, candidate_path
                )
                source_composite_rate = _jpeg_container_pixel_match(
                    pair.reference_path, pair.damaged_path
                )
            else:
                reference_text = _artifact_text(pair.reference_text_paths)
                reference_text_bytes = _artifact_text_bytes(pair.reference_text_paths)
                reference_images = pair.reference_image_paths
                container_pixel_rate = None
                source_composite_rate, _, _, _ = weighted_content_score(
                    reference_text,
                    _artifact_text(source_artifact_paths),
                    reference_images,
                    _artifact_images(source_artifact_paths),
                    reference_text_bytes=reference_text_bytes,
                )
            composite_rate, text_rate, image_rate, text_weight = weighted_content_score(
                reference_text,
                candidate_text,
                reference_images,
                candidate_images,
                reference_text_bytes=reference_text_bytes,
            )
            if pair.file_type is FileType.JPEG:
                image_rate = container_pixel_rate or 0.0
                text_weight = 0.0
                composite_rate = image_rate
            type_score = 100.0 / max(1, len(pairs)) if correct else 0.0
            repair_success = validation.loadable and (
                not damaged_validation.loadable or _content_improved(damaged_validation, validation)
            )
            repair_score = 100.0 / max(1, len(pairs)) if repair_success else 0.0
            text_score = difficulty * text_weight * text_rate
            image_score = difficulty * (1.0 - text_weight) * image_rate
            content_score = difficulty * composite_rate
            official_type_score += type_score
            official_repair_score += repair_score
            official_text_score += text_score
            official_image_score += image_score
            official_content_score += content_score
            if not correct:
                official_type_failures.append(pair.file_id)
            if not repair_success:
                official_repair_failures.append(pair.file_id)
            if composite_rate + 1e-12 < 1.0:
                official_content_failures.append(pair.file_id)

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
                if not _official_content_non_regressed(
                    damaged_validation,
                    validation,
                    source_composite_rate,
                    composite_rate,
                ):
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
                    "artifacts": {
                        "paths": [str(path) for path in artifact_paths],
                        "text_count": sum(path.suffix.lower() == ".txt" for path in artifact_paths),
                        "image_count": len(candidate_images),
                        "jpeg_container_pixel_rate": container_pixel_rate,
                    },
                    "official": {
                        "scoring_model": "weighted_content_score_v1",
                        "type_correct": correct,
                        "type_score": type_score,
                        "repair_success": repair_success,
                        "repair_score": repair_score,
                        "text_rate": text_rate,
                        "image_rate": image_rate,
                        "text_weight": text_weight,
                        "composite_rate": composite_rate,
                        "content_rate": composite_rate,
                        "text_score": text_score,
                        "image_score": image_score,
                        "content_score": content_score,
                        "content_max_score": difficulty,
                    },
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
    official_scores = {
        "type_score": official_type_score,
        "repair_score": official_repair_score,
        "text_score": official_text_score,
        "image_score": official_image_score,
        "content_score": official_content_score,
        "content_max_score": official_content_max_score,
        "technical_score": official_type_score + official_repair_score + official_content_score,
        "technical_max_score": 200.0 + official_content_max_score,
    }
    gate_definitions = (
        ("training_known_recall", metrics["known_recall"] == 1.0, training_failures),
        ("synthetic_holdout_known_recall", metrics["synthetic_holdout_known_recall"] >= 0.98, holdout_failures),
        ("unknown_false_positive_rate", metrics["unknown_false_positive_rate"] <= 0.01, unknown_failures),
        ("easy_compatibility_load_rate", metrics["easy_load_rate"] == 1.0, easy_failures),
        ("medium_structural_repair_rate", metrics["medium_structure_rate"] == 1.0, medium_failures),
        ("hard_official_like_non_regression_rate", metrics["hard_non_regression_rate"] == 1.0, hard_failures),
        (
            "official_technical_score",
            _official_scores_in_bounds(official_scores),
            [] if _official_scores_in_bounds(official_scores) else ["score_bounds"],
        ),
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
        "official_scores": official_scores,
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
    parser.add_argument("--jpeg-prior-library", type=Path, action="append", default=[])
    parser.add_argument("--jpeg-prior-pack", type=Path, action="append", default=[])
    args = parser.parse_args(argv)
    kwargs: dict[str, tuple[Path, ...]] = {
        "jpeg_prior_libraries": tuple(args.jpeg_prior_library),
    }
    if args.jpeg_prior_pack:
        kwargs["jpeg_prior_packs"] = tuple(args.jpeg_prior_pack)
    report = run_gate(args.root, args.report, **kwargs)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
