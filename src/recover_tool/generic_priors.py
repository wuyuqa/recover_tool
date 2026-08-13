"""Versioned, source-independent format knowledge used by normal recovery."""

from __future__ import annotations

from typing import Any


_GENERIC_PRIOR_CATALOG: dict[str, tuple[dict[str, Any], ...]] = {
    "JPEG": (
        {
            "id": "jpeg.itu_t81_annex_k_huffman",
            "version": "ITU-T.81/Annex-K",
            "mode": "generic_prior",
            "content_completion": False,
            "verification": "source entropy must decode with no synthetic MCU before publication",
        },
        {
            "id": "jpeg.progressive_sos_topology",
            "version": "1",
            "mode": "generic_prior",
            "content_completion": False,
            "verification": "surviving SOS chain and entropy slices must reparse byte-for-byte",
        },
    ),
    "EML": (
        {
            "id": "eml.rfc_2045_2046_transfer_and_multipart",
            "version": "RFC-2045/RFC-2046",
            "mode": "generic_prior",
            "content_completion": False,
            "verification": "reparsed MIME tree and strict transfer decoding of source-retained payloads",
        },
        {
            "id": "eml.common_mime_boundary_recovery",
            "version": "1",
            "mode": "generic_prior",
            "content_completion": False,
            "verification": "boundary evidence must be source-derived and unique",
        },
    ),
    "PDF": (
        {
            "id": "pdf.iso_32000_classic_xref_and_streams",
            "version": "ISO-32000",
            "mode": "generic_prior",
            "content_completion": False,
            "verification": "object graph, xref offsets, and stream boundaries must reparse",
        },
        {
            "id": "pdf.reportlab_header_signature",
            "version": "1",
            "mode": "generic_prior",
            "content_completion": False,
            "verification": "ReportLab binary comment and generated-document marker must survive in source",
        },
    ),
}

_PRIOR_POLICY = {
    "mode": "source_only_plus_generic",
    "network_access": "disabled",
    "same_content_completion": "disabled",
}


def generic_prior_catalog() -> dict[str, tuple[dict[str, Any], ...]]:
    """Return a defensive copy of the built-in generic-prior manifest."""
    return {file_type: tuple(dict(item) for item in entries) for file_type, entries in _GENERIC_PRIOR_CATALOG.items()}


def generic_prior_policy() -> dict[str, str]:
    """Return the fixed policy that governs all normal recovery runs."""
    return dict(_PRIOR_POLICY)


def generic_prior_ids_for_plan(plan_name: str, assumptions: tuple[str, ...]) -> tuple[str, ...]:
    """Return only built-in knowledge that a concrete candidate actually used."""
    used: list[str] = []
    joined = "\n".join(assumptions).lower()
    if plan_name.startswith("jpeg."):
        if "annex k" in joined:
            used.append("jpeg.itu_t81_annex_k_huffman")
        if "progressive sos" in joined or "progressive scan" in joined:
            used.append("jpeg.progressive_sos_topology")
    elif plan_name.startswith("eml."):
        if "boundary" in joined or "base64" in joined or "transfer" in joined:
            used.extend(
                (
                    "eml.rfc_2045_2046_transfer_and_multipart",
                    "eml.common_mime_boundary_recovery",
                )
            )
    elif plan_name.startswith("pdf."):
        used.append("pdf.iso_32000_classic_xref_and_streams")
        if plan_name == "pdf.reportlab_header_repair" or "reportlab" in joined:
            used.append("pdf.reportlab_header_signature")
    return tuple(dict.fromkeys(used))
