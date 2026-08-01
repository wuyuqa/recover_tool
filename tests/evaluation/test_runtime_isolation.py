from __future__ import annotations

import ast
from pathlib import Path


def test_runtime_modules_do_not_import_evaluation_package() -> None:
    source_root = Path(__file__).resolve().parents[2] / "src" / "recover_tool"
    violations: list[Path] = []

    for path in source_root.rglob("*.py"):
        if path.is_relative_to(source_root / "evaluation"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import) and any(
                alias.name == "recover_tool.evaluation"
                or alias.name.startswith("recover_tool.evaluation.")
                for alias in node.names
            ):
                violations.append(path)
            if isinstance(node, ast.ImportFrom) and node.module and (
                node.module == "recover_tool.evaluation"
                or node.module.startswith("recover_tool.evaluation.")
            ):
                violations.append(path)

    assert not violations, f"runtime imports evaluation package: {violations}"
