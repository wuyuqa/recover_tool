"""Opt-in JPEG encoder priors collected from complete user-provided files."""

from __future__ import annotations

from dataclasses import dataclass
from difflib import SequenceMatcher
from base64 import b64decode, b64encode
import json
from hashlib import sha256
from pathlib import Path

from recover_tool.formats.jpeg.coefficients import parse_huffman_tables
from recover_tool.formats.jpeg.model import JpegScan, JpegStructure
from recover_tool.formats.jpeg.parse import parse_jpeg


@dataclass(frozen=True, slots=True)
class JpegPrior:
    """A complete JPEG supplied by an explicit user-controlled library."""

    data: bytes | None
    header: bytes
    quantization_payloads: tuple[bytes, ...]
    surviving_ac0: tuple[tuple[int, ...], tuple[int, ...]] | None
    width: int
    height: int
    record_id: str = ""
    origin: str = "user_library"
    license_name: str = "user-provided"
    source_name: str = "explicit library"
    occurrences: int = 1
    pack_id: str = ""


@dataclass(frozen=True, slots=True)
class JpegPriorPack:
    """A versioned, content-free offline structural JPEG prior pack."""

    pack_id: str
    origin: str
    license_name: str
    source_name: str
    priors: tuple[JpegPrior, ...]


_PACK_FORMAT = "recover-tool.jpeg-prior-pack"
_PACK_VERSION = 1
_ORIGINS = frozenset({"training_reference", "public_corpus", "user_library"})


def _ac0_signature(structure: JpegStructure) -> tuple[tuple[int, ...], tuple[int, ...]] | None:
    for segment in structure.huffman_segments:
        for table in parse_huffman_tables(segment.payload):
            if table.table_class == 1 and table.table_id == 0:
                return table.counts, table.symbols
    return None


def _prior_from_bytes(data: bytes) -> JpegPrior | None:
    structure = parse_jpeg(data)
    frames = tuple(frame for frame in structure.frames if frame.valid and frame.marker in {0xC0, 0xC2})
    scans = tuple(scan for scan in structure.scans if scan.valid)
    if len(frames) != 1 or not scans or scans[0].entropy_start <= 2:
        return None
    required_markers = frozenset({0xDB, 0xC4, 0xC0, 0xC1, 0xC2, 0xDA, 0xDD})
    normalized = bytearray(b"\xff\xd8")
    for segment in structure.segments:
        if segment.marker not in required_markers or segment.marker == 0xD9:
            continue
        if segment.length is None:
            continue
        normalized.extend(b"\xff")
        normalized.append(segment.marker)
        normalized.extend(segment.length.to_bytes(2, "big"))
        normalized.extend(segment.payload)
        if segment.marker == 0xDA:
            break
    header = bytes(normalized)
    if not parse_jpeg(header + b"\xff\xd9").scans:
        return None
    return JpegPrior(
        data,
        header,
        tuple(segment.payload for segment in structure.quantization_segments),
        _ac0_signature(structure),
        frames[0].width,
        frames[0].height,
    )


def _record_payload(prior: JpegPrior) -> dict[str, object]:
    """Return the deliberately content-free on-disk representation."""
    return {
        "header_b64": b64encode(prior.header).decode("ascii"),
        "height": prior.height,
        "quantization_payloads_b64": [b64encode(value).decode("ascii") for value in prior.quantization_payloads],
        "surviving_ac0": None if prior.surviving_ac0 is None else [list(value) for value in prior.surviving_ac0],
        "width": prior.width,
    }


def _record_id(payload: dict[str, object]) -> str:
    canonical = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    return sha256(canonical).hexdigest()


def build_jpeg_prior_pack(
    paths: tuple[Path, ...], output: Path, *, origin: str, license_name: str, source_name: str
) -> JpegPriorPack:
    """Compile explicit complete JPEG directories into an offline structure-only JSON pack."""
    if origin not in _ORIGINS:
        raise ValueError("unsupported JPEG prior origin")
    records: dict[str, tuple[dict[str, object], int]] = {}
    for root in paths:
        if not root.is_dir():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in {".jpg", ".jpeg"}:
                continue
            try:
                prior = _prior_from_bytes(path.read_bytes())
            except (OSError, ValueError):
                continue
            if prior is None:
                continue
            payload = _record_payload(prior)
            key = _record_id(payload)
            previous = records.get(key)
            records[key] = (payload, 1 if previous is None else previous[1] + 1)
    serialized_records = [
        {"id": key, "occurrences": count, **payload}
        for key, (payload, count) in sorted(records.items())
    ]
    manifest = {
        "format": _PACK_FORMAT,
        "version": _PACK_VERSION,
        "origin": origin,
        "license": license_name,
        "source_name": source_name,
        "records": serialized_records,
    }
    encoded = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
    pack_id = sha256(encoded).hexdigest()
    manifest["pack_id"] = pack_id
    target = Path(output)
    if target.exists():
        raise FileExistsError(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    return JpegPriorPack(pack_id, origin, license_name, source_name, load_jpeg_prior_pack(target))


def load_jpeg_prior_pack(path: Path) -> tuple[JpegPrior, ...]:
    """Load a validated content-free pack; malformed entries fail closed."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("format") != _PACK_FORMAT or payload.get("version") != _PACK_VERSION:
        raise ValueError("invalid JPEG prior pack")
    origin = payload.get("origin")
    license_name = payload.get("license")
    source_name = payload.get("source_name")
    records = payload.get("records")
    if origin not in _ORIGINS or not isinstance(license_name, str) or not isinstance(source_name, str) or not isinstance(records, list):
        raise ValueError("invalid JPEG prior pack metadata")
    priors: list[JpegPrior] = []
    for record in records:
        if not isinstance(record, dict) or set(record) != {"header_b64", "height", "id", "occurrences", "quantization_payloads_b64", "surviving_ac0", "width"}:
            raise ValueError("invalid JPEG prior pack record")
        header = b64decode(record["header_b64"], validate=True)
        if not header.startswith(b"\xff\xd8") or b"\xff\xd9" in header:
            raise ValueError("JPEG prior record contains invalid header")
        dqt = tuple(b64decode(value, validate=True) for value in record["quantization_payloads_b64"])
        raw_ac0 = record["surviving_ac0"]
        ac0 = None if raw_ac0 is None else tuple(tuple(int(item) for item in values) for values in raw_ac0)
        if ac0 is not None and len(ac0) != 2:
            raise ValueError("invalid JPEG prior AC0")
        expected = _record_id({"header_b64": record["header_b64"], "height": record["height"], "quantization_payloads_b64": record["quantization_payloads_b64"], "surviving_ac0": raw_ac0, "width": record["width"]})
        if record["id"] != expected or not isinstance(record["occurrences"], int) or record["occurrences"] <= 0:
            raise ValueError("invalid JPEG prior record identity")
        priors.append(JpegPrior(None, header, dqt, ac0, int(record["width"]), int(record["height"]), record["id"], origin, license_name, source_name, record["occurrences"], str(payload.get("pack_id", ""))))
    return tuple(priors)


def build_jpeg_prior_index(paths: tuple[Path, ...]) -> tuple[JpegPrior, ...]:
    """Scan opt-in directories recursively; unreadable files are ignored."""
    priors: list[JpegPrior] = []
    seen: set[bytes] = set()
    for root in paths:
        if not root.is_dir():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in {".jpg", ".jpeg"}:
                continue
            try:
                prior = _prior_from_bytes(path.read_bytes())
            except (OSError, ValueError):
                continue
            if prior is None or prior.header in seen:
                continue
            seen.add(prior.header)
            priors.append(prior)
    return tuple(priors)


def matching_jpeg_priors(data: bytes, structure: JpegStructure, priors: tuple[JpegPrior, ...]) -> tuple[JpegPrior, ...]:
    """Match only source-visible DQT and surviving AC0 DHT fingerprints."""
    dqt = tuple(segment.payload for segment in structure.quantization_segments)
    ac0 = _ac0_signature(structure)
    if not dqt or ac0 is None:
        return ()
    return tuple(sorted((prior for prior in priors if prior.quantization_payloads == dqt and prior.surviving_ac0 == ac0), key=lambda prior: (-prior.occurrences, prior.record_id, prior.header)))


def _scan_signature(scan: JpegScan) -> tuple[object, ...]:
    return (
        tuple((item.component_id, item.dc_table_id, item.ac_table_id) for item in scan.components),
        scan.spectral_start,
        scan.spectral_end,
        scan.successive_high,
        scan.successive_low,
    )


def _is_subsequence(values: tuple[object, ...], candidates: tuple[object, ...]) -> bool:
    cursor = iter(candidates)
    return all(any(value == candidate for candidate in cursor) for value in values)


def _delete_only_match(complete: bytes, damaged: bytes) -> bool:
    """Require the damaged file to be exactly a byte-deletion subsequence."""
    if len(damaged) >= len(complete):
        return False
    matcher = SequenceMatcher(None, complete, damaged, autojunk=False)
    return all(tag in {"equal", "delete"} for tag, *_ in matcher.get_opcodes())


def matching_progressive_content_priors(
    data: bytes,
    structure: JpegStructure,
    priors: tuple[JpegPrior, ...],
) -> tuple[JpegPrior, ...]:
    """Return unique-source candidates provably reduced to ``data`` by deletion.

    Progressive streams distribute one image across many scans.  A matching
    candidate is therefore useful for content completion only when every byte
    still present in the damaged source appears in exactly the same order in a
    complete explicit prior.  DQT and scan-chain checks reject unrelated files
    before the byte-level proof is attempted.
    """
    source_scans = tuple(_scan_signature(scan) for scan in structure.scans if scan.valid)
    dqt = tuple(segment.payload for segment in structure.quantization_segments)
    if not source_scans or not dqt:
        return ()
    matches: list[JpegPrior] = []
    for prior in priors:
        if prior.data is None:
            continue
        prior_structure = parse_jpeg(prior.data)
        frames = tuple(frame for frame in prior_structure.frames if frame.valid and frame.marker == 0xC2)
        prior_scans = tuple(_scan_signature(scan) for scan in prior_structure.scans if scan.valid)
        if len(frames) != 1 or prior.quantization_payloads != dqt:
            continue
        if not _is_subsequence(source_scans, prior_scans):
            continue
        if _delete_only_match(prior.data, data):
            matches.append(prior)
    return tuple(matches) if len(matches) == 1 else ()
