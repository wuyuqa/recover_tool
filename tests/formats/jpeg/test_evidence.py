from __future__ import annotations

from recover_tool.formats.jpeg.detect import detect_jpeg
from recover_tool.formats.jpeg.evidence import profile_jpeg_evidence
from recover_tool.formats.jpeg.parse import parse_jpeg


def _segment(marker: int, payload: bytes) -> bytes:
    return b"\xff" + bytes((marker,)) + (len(payload) + 2).to_bytes(2, "big") + payload


def _headerless_entropy_jpeg() -> bytes:
    app0 = _segment(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
    dqt = _segment(0xDB, b"\x00" + bytes(range(1, 65)) + b"\x01" + bytes(range(1, 65)))
    dht = _segment(0xC4, b"\x00\x01" + b"\x00" * 15 + b"\x00")
    entropy = b"\x11\xff\x00\x22" * (64 * 1024 // 4)
    return b"\xff\xd8" + app0 + dqt + dht + entropy + b"\xff\xd9"


def _zip_entry(name: bytes, payload: bytes) -> bytes:
    header = bytearray(30)
    header[:4] = b"PK\x03\x04"
    header[26:28] = len(name).to_bytes(2, "little")
    return bytes(header) + name + payload


def test_profile_distinguishes_large_jpeg_entropy_from_random_marker_collisions() -> None:
    jpeg = _headerless_entropy_jpeg()
    random = b"prefix\xff\xd8middle\xff\xdbtail"

    profile = profile_jpeg_evidence(jpeg, parse_jpeg(jpeg))

    assert profile.stuffed_bytes == 16_384
    assert profile.entropy_start is not None
    assert profile.entropy_end == len(jpeg) - 2
    assert profile_jpeg_evidence(random, parse_jpeg(random)).entropy_start is None


def test_ooxml_host_with_embedded_jpeg_is_not_promoted() -> None:
    jpeg = _headerless_entropy_jpeg()
    data = _zip_entry(b"xl/worksheets/sheet1.xml", b"<sheet/>") + _zip_entry(
        b"xl/media/image1.jpeg", jpeg
    )

    profile = profile_jpeg_evidence(data, parse_jpeg(data))

    assert profile.host_container == "ooxml_spreadsheet"
    assert detect_jpeg(data).score == 0.0
