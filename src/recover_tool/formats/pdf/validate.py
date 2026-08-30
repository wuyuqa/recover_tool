from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from recover_tool.core.model import ValidationResult
from recover_tool.formats.pdf.parse import parse_pdf

_CHILD_TIMEOUT_SECONDS = 20
_MAX_RENDER_PAGES = 256
_MAX_RENDER_DIMENSION = 8192
_MAX_RENDER_PIXELS_PER_PAGE = 32_000_000
_MAX_RENDER_TOTAL_PIXELS = 128_000_000
_MAX_ORPHAN_OBJECTS = 256

_PIKEPDF_SCRIPT = r"""
import json, sys, warnings
import pikepdf
result = {"opened": False, "completed": False, "page_count": 0, "object_count": 0, "warnings": []}
with warnings.catch_warnings(record=True) as caught:
    warnings.simplefilter("always")
    try:
        with pikepdf.Pdf.open(sys.argv[1], suppress_warnings=False) as pdf:
            result["page_count"] = len(pdf.pages)
            result["object_count"] = len(pdf.objects)
            result["warnings"].extend(str(item) for item in pdf.get_warnings())
            result["opened"] = True
            result["completed"] = True
    except Exception as exc:
        result["error"] = type(exc).__name__
    result["warnings"].extend(f"{item.category.__name__}: {item.message}" for item in caught)
print(json.dumps(result, sort_keys=True))
"""

_PYPDF_SCRIPT = r"""
import json, sys, warnings
from pypdf import PdfReader
from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject
result = {"opened": False, "completed": False, "page_count": 0, "dangling_refs": 0, "visible_text_payload_bytes": 0, "warnings": []}
with warnings.catch_warnings(record=True) as caught:
    warnings.simplefilter("always")
    try:
        reader = PdfReader(sys.argv[1], strict=False)
        result["page_count"] = len(reader.pages)
        for page in reader.pages:
            text = page.extract_text() or ""
            result["visible_text_payload_bytes"] += len(text.encode("utf-8"))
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
                for key in value:
                    walk(value.raw_get(key))
            elif isinstance(value, ArrayObject):
                for child in value:
                    walk(child)
        walk(reader.trailer)
        result["opened"] = True
        result["completed"] = True
    except Exception as exc:
        result["error"] = type(exc).__name__
    result["warnings"].extend(f"{item.category.__name__}: {item.message}" for item in caught)
print(json.dumps(result, sort_keys=True))
"""

_PDFIUM_SCRIPT = r"""
import json, math, sys
import pypdfium2 as pdfium
class RenderLimitError(Exception):
    pass
result = {"opened": False, "completed": False, "page_count": 0, "rendered_pages": 0, "non_blank_pages": 0, "warnings": []}
document = None
try:
    document = pdfium.PdfDocument(sys.argv[1])
    result["opened"] = True
    result["page_count"] = len(document)
    if len(document) > __MAX_RENDER_PAGES__:
        raise RenderLimitError()
    total_pixels = 0
    for index in range(len(document)):
        page = document[index]
        try:
            width_points, height_points = page.get_size()
            if not math.isfinite(width_points) or not math.isfinite(height_points) or width_points <= 0 or height_points <= 0:
                raise RenderLimitError()
            width = math.ceil(width_points * 0.5)
            height = math.ceil(height_points * 0.5)
            page_pixels = width * height
            if width > __MAX_RENDER_DIMENSION__ or height > __MAX_RENDER_DIMENSION__ or page_pixels > __MAX_RENDER_PIXELS_PER_PAGE__:
                raise RenderLimitError()
            total_pixels += page_pixels
            if total_pixels > __MAX_RENDER_TOTAL_PIXELS__:
                raise RenderLimitError()
            bitmap = page.render(scale=0.5, rev_byteorder=True)
            try:
                image = bitmap.to_pil().convert("RGBA")
                pixels = image.get_flattened_data() if hasattr(image, "get_flattened_data") else image.getdata()
                non_white = sum(1 for red, green, blue, alpha in pixels if alpha and (red < 250 or green < 250 or blue < 250))
                result["rendered_pages"] += 1
                if non_white:
                    result["non_blank_pages"] += 1
            finally:
                bitmap.close()
        finally:
            page.close()
    result["completed"] = True
except Exception as exc:
    result["error"] = type(exc).__name__
finally:
    if document is not None:
        document.close()
print(json.dumps(result, sort_keys=True))
""".replace("__MAX_RENDER_PAGES__", str(_MAX_RENDER_PAGES)).replace(
    "__MAX_RENDER_DIMENSION__", str(_MAX_RENDER_DIMENSION)
).replace("__MAX_RENDER_PIXELS_PER_PAGE__", str(_MAX_RENDER_PIXELS_PER_PAGE)).replace(
    "__MAX_RENDER_TOTAL_PIXELS__", str(_MAX_RENDER_TOTAL_PIXELS)
)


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
        return {"opened": False, "completed": False}, (f"{name}:timeout",)
    warnings = tuple(
        f"{name}:{line.strip()}"
        for line in completed.stderr.splitlines()
        if line.strip()
    )
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    if completed.returncode != 0 or not lines:
        return {"opened": False, "completed": False}, warnings + (f"{name}:subprocess_exit_{completed.returncode}",)
    try:
        result = json.loads(lines[-1])
    except json.JSONDecodeError:
        return {"opened": False, "completed": False}, warnings + (f"{name}:invalid_output",)
    child_warnings = tuple(f"{name}:{item}" for item in result.get("warnings", ()) if item)
    if result.get("error"):
        child_warnings += (f"{name}:{result['error']}",)
    result["completed"] = bool(result.get("completed", True)) and not bool(result.get("error"))
    return result, warnings + child_warnings


def _reconstruction_metrics(path: Path) -> tuple[int, int]:
    try:
        graph = parse_pdf(path.read_bytes())
    except (OSError, ValueError):
        return 0, 0
    catalog = next(
        (
            obj
            for obj in graph.objects
            if obj.standalone and dict(obj.dictionary).get(b"Type") == b"Catalog"
        ),
        None,
    )
    if catalog is None:
        return 0, 0
    entries = dict(catalog.dictionary)
    orphan_count = entries.get(b"RecoverToolOrphanObjectCount", 0)
    page_count = entries.get(b"RecoverToolResynchronizedPageCount", 0)
    if not isinstance(orphan_count, int) or isinstance(orphan_count, bool):
        orphan_count = 0
    if not isinstance(page_count, int) or isinstance(page_count, bool):
        page_count = 0
    return (
        min(_MAX_ORPHAN_OBJECTS, max(0, orphan_count)),
        min(_MAX_RENDER_PAGES, max(0, page_count)),
    )


def validate_pdf(path: Path) -> ValidationResult:
    metrics: dict[str, float | int | str | bool] = {
        "page_count": 0,
        "rendered_pages": 0,
        "non_blank_pages": 0,
        "object_count": 0,
        "dangling_refs": 0,
        "warning_count": 0,
        "orphan_object_count": 0,
        "resynchronized_page_count": 0,
        "rendered_nonblank_pages": 0,
        "visible_text_payload_bytes": 0,
    }
    pike, pike_warnings = _run_child(_PIKEPDF_SCRIPT, path, "pikepdf")
    pypdf, pypdf_warnings = _run_child(_PYPDF_SCRIPT, path, "pypdf")
    rendered, render_warnings = _run_child(_PDFIUM_SCRIPT, path, "pypdfium2")
    orphan_object_count, resynchronized_page_count = _reconstruction_metrics(path)
    warning_messages = tuple(sorted(pike_warnings + pypdf_warnings + render_warnings))
    metrics.update(
        page_count=min(int(pike.get("page_count", 0)), int(pypdf.get("page_count", 0))),
        rendered_pages=int(rendered.get("rendered_pages", 0)),
        non_blank_pages=int(rendered.get("non_blank_pages", 0)),
        rendered_nonblank_pages=int(rendered.get("non_blank_pages", 0)),
        visible_text_payload_bytes=max(0, int(pypdf.get("visible_text_payload_bytes", 0))),
        object_count=int(pike.get("object_count", 0)),
        dangling_refs=int(pypdf.get("dangling_refs", 0)),
        warning_count=len(warning_messages),
        orphan_object_count=orphan_object_count,
        resynchronized_page_count=resynchronized_page_count,
    )
    parsers_completed = all(
        bool(result.get("opened")) and bool(result.get("completed", not result.get("error"))) and not result.get("error")
        for result in (pike, pypdf)
    )
    renderer_completed = (
        bool(rendered.get("opened"))
        and bool(rendered.get("completed", not rendered.get("error")))
        and not rendered.get("error")
    )
    loadable = (
        parsers_completed
        and renderer_completed
        and metrics["rendered_pages"] == metrics["page_count"]
        and metrics["non_blank_pages"] > 0
        and metrics["dangling_refs"] == 0
    )
    structural_score = (
        1.0
        if parsers_completed and not warning_messages and metrics["dangling_refs"] == 0
        else 0.5
        if parsers_completed
        else 0.0
    )
    page_count = int(metrics["page_count"])
    content_yield = int(metrics["non_blank_pages"]) / page_count if page_count else 0.0
    return ValidationResult(loadable, structural_score, content_yield, warning_messages, metrics)
