"""Opt-in JPEG encoder priors collected from complete user-provided files."""

from __future__ import annotations

from dataclasses import dataclass
from difflib import SequenceMatcher
from base64 import b64decode, b64encode
from io import BytesIO
import json
from hashlib import sha256
from itertools import product
from pathlib import Path
from typing import Mapping

from recover_tool.formats.jpeg.coefficients import HuffmanTable, parse_huffman_tables
from recover_tool.formats.jpeg.model import JpegFrame, JpegScan, JpegStructure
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


@dataclass(frozen=True, slots=True)
class JpegTableCandidate:
    """A structural topology and DHT set awaiting source-entropy validation."""

    topology: JpegPrior
    frame: JpegFrame
    scan: JpegScan
    tables: tuple[HuffmanTable, ...]


_PACK_FORMAT = "recover-tool.jpeg-prior-pack"
_PACK_VERSION = 1
_ORIGINS = frozenset({"training_reference", "public_corpus", "user_library"})
_JPEG_LEADING_MARKERS = frozenset({0xD8, 0xE0, 0xE1, 0xE2, 0xDB, 0xC4, 0xFE})


def _is_jpeg_candidate(path: Path) -> bool:
    """Accept conventional JPEG names and competition-style extensionless files."""
    if path.suffix.lower() in {".jpg", ".jpeg"}:
        return True
    try:
        with path.open("rb") as source:
            prefix = source.read(2)
            return len(prefix) == 2 and prefix[0] == 0xFF and prefix[1] in _JPEG_LEADING_MARKERS
    except OSError:
        return False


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
            if not path.is_file() or not _is_jpeg_candidate(path):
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


def build_optimized_jpeg_prior_pack(
    paths: tuple[Path, ...],
    output: Path,
    *,
    quality: int,
    origin: str,
    license_name: str,
    source_name: str,
) -> JpegPriorPack:
    """Derive a content-free optimized-DHT corpus from explicit source images."""
    if origin not in _ORIGINS or isinstance(quality, bool) or not 1 <= quality <= 100:
        raise ValueError("invalid optimized JPEG prior configuration")
    from PIL import Image, ImageEnhance, ImageOps

    records: dict[str, tuple[dict[str, object], int]] = {}
    for root in paths:
        if not root.is_dir():
            continue
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            try:
                with Image.open(path) as opened:
                    image = opened.convert("RGB")
                    width, height = image.size
                    if width < 8 or height < 8:
                        continue
                    crop_width = max(8, width * 4 // 5)
                    crop_height = max(8, height * 4 // 5)
                    left = (width - crop_width) // 2
                    top = (height - crop_height) // 2
                    variants = (
                        image,
                        image.crop((left, top, left + crop_width, top + crop_height)),
                        image.crop((0, 0, crop_width, crop_height)),
                        image.resize((max(8, width * 3 // 4), max(8, height * 3 // 4))),
                        ImageOps.mirror(image),
                        ImageEnhance.Contrast(image).enhance(0.75),
                        ImageEnhance.Contrast(image).enhance(1.25),
                        ImageEnhance.Color(image).enhance(0.65),
                    )
                    for variant in variants:
                        encoded = BytesIO()
                        variant.save(
                            encoded,
                            format="JPEG",
                            quality=quality,
                            optimize=True,
                            subsampling=2,
                        )
                        prior = _prior_from_bytes(encoded.getvalue())
                        if prior is None:
                            continue
                        payload = _record_payload(prior)
                        key = _record_id(payload)
                        previous = records.get(key)
                        records[key] = (payload, 1 if previous is None else previous[1] + 1)
            except (OSError, ValueError):
                continue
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


def build_jpeg_prior_index(
    paths: tuple[Path, ...],
    *,
    recursive: bool = True,
) -> tuple[JpegPrior, ...]:
    """Scan opt-in JPEG sources; unreadable files are ignored.

    Batch-local learning uses only immediate input files so a submission
    directory nested below its input cannot feed a previous repair back as a
    structural prior.  Explicit user libraries retain recursive discovery.
    """
    priors: list[JpegPrior] = []
    seen: set[bytes] = set()
    for root in paths:
        if not root.is_dir():
            continue
        entries = root.rglob("*") if recursive else root.iterdir()
        for path in entries:
            if not path.is_file() or not _is_jpeg_candidate(path):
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


def _huffman_signatures(structure: JpegStructure) -> dict[tuple[int, int], tuple[tuple[int, ...], tuple[int, ...]]]:
    """Return every valid DHT definition visible before a headerless entropy stream."""
    signatures: dict[tuple[int, int], tuple[tuple[int, ...], tuple[int, ...]]] = {}
    for segment in structure.huffman_segments:
        try:
            tables = parse_huffman_tables(segment.payload)
        except ValueError:
            # A corrupted declared segment length can make entropy bytes look
            # like a DHT.  It is not usable prior evidence, but it also must
            # not prevent grammar-verified structural recovery later on.
            continue
        for table in tables:
            signatures[(table.table_class, table.table_id)] = table.counts, table.symbols
    return signatures


def _quantization_signature(payloads: tuple[bytes, ...]) -> tuple[tuple[int, int, bytes], ...] | None:
    """Normalize DQT definitions independently of legal segment grouping."""
    tables: dict[int, tuple[int, bytes]] = {}
    for payload in payloads:
        offset = 0
        while offset < len(payload):
            selector = payload[offset]
            precision, table_id = selector >> 4, selector & 0x0F
            if precision not in {0, 1} or table_id > 3:
                return None
            value_bytes = 64 * (precision + 1)
            end = offset + 1 + value_bytes
            if end > len(payload) or table_id in tables:
                return None
            values = payload[offset + 1 : end]
            if not values or all(value == 0 for value in values):
                return None
            tables[table_id] = precision, values
            offset = end
    if not tables:
        return None
    return tuple((table_id, precision, values) for table_id, (precision, values) in sorted(tables.items()))


def headerless_encoder_fingerprint(structure: JpegStructure) -> tuple[object, ...] | None:
    """Identify sibling headerless streams without trusting damaged DHT bytes."""
    if structure.frames or structure.scans:
        return None
    quantization = _quantization_signature(
        tuple(segment.payload for segment in structure.quantization_segments)
    )
    if quantization is None:
        return None
    app_segments = tuple(
        (segment.marker, segment.payload)
        for segment in structure.segments
        if 0xE0 <= segment.marker <= 0xEF
    )
    # Sibling damaged files may retain complementary DHT selectors. Keep those
    # definitions as per-source hard constraints during candidate validation,
    # not as a prerequisite for discovering the sibling group.
    return app_segments, quantization


def group_headerless_sources(
    sources: Mapping[str, bytes],
) -> tuple[tuple[str, ...], ...]:
    groups: dict[tuple[object, ...], list[str]] = {}
    for name, data in sorted(sources.items()):
        fingerprint = headerless_encoder_fingerprint(parse_jpeg(data))
        if fingerprint is not None:
            groups.setdefault(fingerprint, []).append(name)
    return tuple(
        sorted(
            (tuple(names) for names in groups.values() if len(names) >= 2),
            key=lambda names: names,
        )
    )


def _same_quantization(prior: JpegPrior, payloads: tuple[bytes, ...]) -> bool:
    target = _quantization_signature(payloads)
    return target is not None and _quantization_signature(prior.quantization_payloads) == target


def matching_headerless_jpeg_priors(
    data: bytes,
    structure: JpegStructure,
    priors: tuple[JpegPrior, ...],
) -> tuple[JpegPrior, ...]:
    """Match a headerless source using every surviving DHT as a hard constraint.

    The prior supplies only its structural header.  Its entropy payload is never
    consulted, and callers must still decode the damaged source entropy before
    publishing a candidate.
    """
    del data
    if structure.frames or structure.scans:
        return ()
    dqt = tuple(segment.payload for segment in structure.quantization_segments)
    surviving = _huffman_signatures(structure)
    if not dqt or not surviving:
        return ()
    matches: list[JpegPrior] = []
    for prior in priors:
        if not _same_quantization(prior, dqt):
            continue
        prior_tables = _huffman_signatures(parse_jpeg(prior.header + b"\xff\xd9"))
        if all(prior_tables.get(selector) == signature for selector, signature in surviving.items()):
            matches.append(prior)
    return tuple(sorted(matches, key=lambda prior: (-prior.occurrences, prior.record_id, prior.header)))


def _serialize_huffman_table(table: object) -> bytes:
    return bytes([(table.table_class << 4) | table.table_id, *table.counts, *table.symbols])


def _header_with_huffman_tables(
    prior: JpegPrior,
    tables: tuple[object, ...],
) -> bytes | None:
    parsed = parse_jpeg(prior.header + b"\xff\xd9")
    scan = next((item for item in parsed.scans if item.valid), None)
    if scan is None:
        return None
    payload = b"".join(_serialize_huffman_table(table) for table in tables)
    if not payload or len(payload) + 2 > 0xFFFF:
        return None
    dht = b"\xff\xc4" + (len(payload) + 2).to_bytes(2, "big") + payload
    rebuilt = bytearray(b"\xff\xd8")
    inserted = False
    for segment in parsed.segments:
        if segment.marker in {0xD8, 0xD9, 0xC4}:
            continue
        if segment.marker == 0xDA and not inserted:
            rebuilt.extend(dht)
            inserted = True
        rebuilt.extend(prior.header[segment.offset : segment.end_offset])
        if segment.marker == 0xDA:
            break
    header = bytes(rebuilt)
    return header if inserted and parse_jpeg(header + b"\xff\xd9").scans else None


def composite_headerless_jpeg_table_candidates(
    structure: JpegStructure,
    priors: tuple[JpegPrior, ...],
    *,
    max_candidates: int,
) -> tuple[JpegTableCandidate, ...]:
    """Enumerate DHT/topology candidates without serializing JPEG headers."""
    if max_candidates <= 0 or structure.frames or structure.scans:
        return ()
    dqt = tuple(segment.payload for segment in structure.quantization_segments)
    surviving = _huffman_signatures(structure)
    if not dqt or not surviving:
        return ()
    compatible = tuple(prior for prior in priors if _same_quantization(prior, dqt))
    source_tables = {
        (table.table_class, table.table_id): table
        for segment in structure.huffman_segments
        for table in parse_huffman_tables(segment.payload)
    }
    table_pools: dict[tuple[int, int], dict[tuple[tuple[int, ...], tuple[int, ...]], object]] = {}
    for prior in compatible:
        parsed = parse_jpeg(prior.header + b"\xff\xd9")
        for segment in parsed.huffman_segments:
            for table in parse_huffman_tables(segment.payload):
                signature = table.counts, table.symbols
                table_pools.setdefault((table.table_class, table.table_id), {}).setdefault(signature, table)
    for selector, signature in surviving.items():
        source_table = source_tables.get(selector)
        if source_table is None:
            return ()
        table_pools[selector] = {signature: source_table}

    candidates: list[JpegTableCandidate] = []
    seen: set[tuple[object, ...]] = set()

    def append_candidate(
        topology: JpegPrior,
        frame: JpegFrame,
        scan: JpegScan,
        selected: tuple[HuffmanTable, ...],
    ) -> bool:
        signature = (
            topology.header,
            tuple((table.table_class, table.table_id, table.counts, table.symbols) for table in selected),
        )
        if signature in seen:
            return False
        seen.add(signature)
        candidates.append(JpegTableCandidate(topology, frame, scan, selected))
        return len(candidates) >= max_candidates

    # Preserve real encoder table correlations before exploring independent
    # cross-record combinations. Source-visible definitions always override a
    # prior table with the same selector.
    for topology in compatible:
        parsed = parse_jpeg(topology.header + b"\xff\xd9")
        frame = next((item for item in parsed.frames if item.valid and item.marker == 0xC0), None)
        scan = next((item for item in parsed.scans if item.valid), None)
        if frame is None or scan is None:
            continue
        prior_tables = {
            (table.table_class, table.table_id): table
            for segment in parsed.huffman_segments
            for table in parse_huffman_tables(segment.payload)
        }
        selectors = tuple(dict.fromkeys(
            selector
            for component in scan.components
            for selector in ((0, component.dc_table_id), (1, component.ac_table_id))
        ))
        selected = tuple(source_tables.get(selector, prior_tables.get(selector)) for selector in selectors)
        if any(table is None for table in selected):
            continue
        if append_candidate(topology, frame, scan, selected):
            return tuple(candidates)

    # Change one missing table at a time while retaining the other tables from
    # a real encoder record. This broadens coverage without immediately
    # destroying joint-table correlations.
    for topology in compatible:
        parsed = parse_jpeg(topology.header + b"\xff\xd9")
        frame = next((item for item in parsed.frames if item.valid and item.marker == 0xC0), None)
        scan = next((item for item in parsed.scans if item.valid), None)
        if frame is None or scan is None:
            continue
        prior_tables = {
            (table.table_class, table.table_id): table
            for segment in parsed.huffman_segments
            for table in parse_huffman_tables(segment.payload)
        }
        selectors = tuple(dict.fromkeys(
            selector
            for component in scan.components
            for selector in ((0, component.dc_table_id), (1, component.ac_table_id))
        ))
        base = {
            selector: source_tables.get(selector, prior_tables.get(selector))
            for selector in selectors
        }
        if any(table is None for table in base.values()):
            continue
        for selector in selectors:
            if selector in surviving:
                continue
            for replacement in table_pools[selector].values():
                current = base[selector]
                if (replacement.counts, replacement.symbols) == (current.counts, current.symbols):
                    continue
                selected = tuple(replacement if item == selector else base[item] for item in selectors)
                if append_candidate(topology, frame, scan, selected):
                    return tuple(candidates)

    for topology in compatible:
        parsed = parse_jpeg(topology.header + b"\xff\xd9")
        frame = next((item for item in parsed.frames if item.valid and item.marker == 0xC0), None)
        scan = next((item for item in parsed.scans if item.valid), None)
        if frame is None or scan is None:
            continue
        selectors = tuple(dict.fromkeys(
            selector
            for component in scan.components
            for selector in ((0, component.dc_table_id), (1, component.ac_table_id))
        ))
        if any(selector not in table_pools for selector in selectors):
            continue
        pools = tuple(tuple(table_pools[selector].values()) for selector in selectors)
        for selected in product(*pools):
            if append_candidate(topology, frame, scan, selected):
                return tuple(candidates)
    return tuple(candidates)


def composite_headerless_jpeg_priors(
    structure: JpegStructure,
    priors: tuple[JpegPrior, ...],
    *,
    max_candidates: int,
) -> tuple[JpegPrior, ...]:
    """Materialize the legacy prior objects for callers that need headers."""
    candidates: list[JpegPrior] = []
    for candidate in composite_headerless_jpeg_table_candidates(
        structure, priors, max_candidates=max_candidates
    ):
        header = _header_with_huffman_tables(candidate.topology, candidate.tables)
        if header is None:
            continue
        topology = candidate.topology
        candidates.append(JpegPrior(
            None,
            header,
            topology.quantization_payloads,
            _ac0_signature(parse_jpeg(header + b"\xff\xd9")),
            candidate.frame.width,
            candidate.frame.height,
            sha256(header).hexdigest(),
            topology.origin,
            topology.license_name,
            topology.source_name,
            topology.occurrences,
            topology.pack_id,
        ))
    return tuple(candidates)


def materialize_jpeg_table_candidate(candidate: JpegTableCandidate) -> JpegPrior | None:
    """Build a JPEG header only after a table candidate passes entropy checks."""
    header = _header_with_huffman_tables(candidate.topology, candidate.tables)
    if header is None:
        return None
    topology = candidate.topology
    return JpegPrior(
        None,
        header,
        topology.quantization_payloads,
        _ac0_signature(parse_jpeg(header + b"\xff\xd9")),
        candidate.frame.width,
        candidate.frame.height,
        sha256(header).hexdigest(),
        topology.origin,
        topology.license_name,
        topology.source_name,
        topology.occurrences,
        topology.pack_id,
    )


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
