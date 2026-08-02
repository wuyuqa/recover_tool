from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from recover_tool.core.model import ValidationResult

_CHILD_TIMEOUT_SECONDS = 20

_PIKEPDF_SCRIPT = r"""
import json, sys, warnings
import pikepdf
result = {"opened": False, "page_count": 0, "object_count": 0, "warnings": []}
with warnings.catch_warnings(record=True) as caught:
    warnings.simplefilter("always")
    try:
        with pikepdf.Pdf.open(sys.argv[1], suppress_warnings=False) as pdf:
            result["opened"] = True
            result["page_count"] = len(pdf.pages)
            result["object_count"] = len(pdf.objects)
            result["warnings"].extend(str(item) for item in pdf.get_warnings())
    except Exception as exc:
        result["error"] = type(exc).__name__
    result["warnings"].extend(f"{item.category.__name__}: {item.message}" for item in caught)
print(json.dumps(result, sort_keys=True))
"""

_PYPDF_SCRIPT = r"""
import json, sys, warnings
from pypdf import PdfReader
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject
result = {"opened": False, "page_count": 0, "dangling_refs": 0, "warnings": []}
with warnings.catch_warnings(record=True) as caught:
    warnings.simplefilter("always")
    try:
        reader = PdfReader(sys.argv[1], strict=False)
        result["opened"] = True
        result["page_count"] = len(reader.pages)
        seen = set()
        def walk(value):
            if isinstance(value, IndirectObject):
                key = (value.idnum, value.generation)
                if key in seen:
                    return
                seen.add(key)
                try:
                    resolved = value.get_object()
                    if resolved is None:
                        result["dangling_refs"] += 1
                        return
                    walk(resolved)
                except Exception:
                    result["dangling_refs"] += 1
            elif isinstance(value, DictionaryObject):
                for child in value.raw_get_values():
                    walk(child)
            elif isinstance(value, ArrayObject):
                for child in value:
                    walk(child)
        walk(reader.trailer)
    except Exception as exc:
        result["error"] = type(exc).__name__
    result["warnings"].extend(f"{item.category.__name__}: {item.message}" for item in caught)
print(json.dumps(result, sort_keys=True))
"""

_PDFIUM_SCRIPT = r"""
import json, sys
import pypdfium2 as pdfium
result = {"opened": False, "rendered_pages": 0, "non_blank_pages": 0, "warnings": []}
try:
    document = pdfium.PdfDocument(sys.argv[1])
    result["opened"] = True
    for index in range(len(document)):
        page = document[index]
        bitmap = page.render(scale=0.5, rev_byteorder=True)
        image = bitmap.to_pil().convert("RGBA")
        pixels = image.getdata()
        non_white = sum(1 for red, green, blue, alpha in pixels if alpha and (red < 250 or green < 250 or blue < 250))
        result["rendered_pages"] += 1
        if non_white:
            result["non_blank_pages"] += 1
        bitmap.close()
        page.close()
    document.close()
except Exception as exc:
    result["error"] = type(exc).__name__
print(json.dumps(result, sort_keys=True))
"""


def _run_child(script: str, path: Path, name: str) -> tuple[dict[str, Any], tuple[str, ...]]:
    try:
        completed = subprocess.run(
            [sys.executable, "-I", "-c", script, str(path.resolve())],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=_CHILD_TIMEOUT_SECONDS,
            check=False,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        return {"opened": False}, (f"{name}:timeout",)
    warnings = tuple(
        f"{name}:{line.strip()}"
        for line in completed.stderr.splitlines()
        if line.strip()
    )
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    if completed.returncode != 0 or not lines:
        return {"opened": False}, warnings + (f"{name}:subprocess_exit_{completed.returncode}",)
    try:
        result = json.loads(lines[-1])
    except json.JSONDecodeError:
        return {"opened": False}, warnings + (f"{name}:invalid_output",)
    child_warnings = tuple(f"{name}:{item}" for item in result.get("warnings", ()) if item)
    if result.get("error"):
        child_warnings += (f"{name}:{result['error']}",)
    return result, warnings + child_warnings


def validate_pdf(path: Path) -> ValidationResult:
    metrics: dict[str, float | int | str | bool] = {
        "page_count": 0,
        "rendered_pages": 0,
        "non_blank_pages": 0,
        "object_count": 0,
        "dangling_refs": 0,
        "warning_count": 0,
    }
    pike, pike_warnings = _run_child(_PIKEPDF_SCRIPT, path, "pikepdf")
    pypdf, pypdf_warnings = _run_child(_PYPDF_SCRIPT, path, "pypdf")
    rendered, render_warnings = _run_child(_PDFIUM_SCRIPT, path, "pypdfium2")
    warning_messages = tuple(sorted(set(pike_warnings + pypdf_warnings + render_warnings)))
    metrics.update(
        page_count=min(int(pike.get("page_count", 0)), int(pypdf.get("page_count", 0))),
        rendered_pages=int(rendered.get("rendered_pages", 0)),
        non_blank_pages=int(rendered.get("non_blank_pages", 0)),
        object_count=int(pike.get("object_count", 0)),
        dangling_refs=int(pypdf.get("dangling_refs", 0)),
        warning_count=len(warning_messages),
    )
    both_open = bool(pike.get("opened")) and bool(pypdf.get("opened"))
    loadable = (
        both_open
        and metrics["rendered_pages"] == metrics["page_count"]
        and metrics["non_blank_pages"] > 0
        and metrics["dangling_refs"] == 0
    )
    structural_score = 1.0 if both_open and not warning_messages and metrics["dangling_refs"] == 0 else 0.5 if both_open else 0.0
    page_count = int(metrics["page_count"])
    content_yield = int(metrics["non_blank_pages"]) / page_count if page_count else 0.0
    return ValidationResult(loadable, structural_score, content_yield, warning_messages, metrics)
