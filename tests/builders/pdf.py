from __future__ import annotations


def minimal_pdf(
    *,
    text: str = "hello",
    stream_payload: bytes | None = None,
    eol: bytes = b"\n",
) -> bytes:
    payload = stream_payload if stream_payload is not None else f"BT ({text}) Tj ET".encode("ascii")
    objects = (
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>",
        b"<< /Length "
        + str(len(payload)).encode("ascii")
        + b" >>"
        + eol
        + b"stream"
        + eol
        + payload
        + eol
        + b"endstream",
    )
    data = bytearray(b"%PDF-1.7" + eol)
    offsets = [0]
    for number, body in enumerate(objects, 1):
        offsets.append(len(data))
        data.extend(f"{number} 0 obj".encode("ascii") + eol)
        data.extend(body + eol + b"endobj" + eol)
    xref_offset = len(data)
    data.extend(b"xref" + eol + b"0 5" + eol)
    data.extend(b"0000000000 65535 f " + eol)
    for offset in offsets[1:]:
        data.extend(f"{offset:010d} 00000 n ".encode("ascii") + eol)
    data.extend(b"trailer" + eol + b"<< /Size 5 /Root 1 0 R >>" + eol)
    data.extend(b"startxref" + eol + str(xref_offset).encode("ascii") + eol + b"%%EOF" + eol)
    return bytes(data)
