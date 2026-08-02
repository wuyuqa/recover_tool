from __future__ import annotations


def minimal_pdf(
    *,
    text: str = "hello",
    stream_payload: bytes | None = None,
    eol: bytes = b"\n",
) -> bytes:
    payload = (
        stream_payload
        if stream_payload is not None
        else f"0 0 0 rg 10 10 50 50 re f BT ({text}) Tj ET".encode("ascii")
    )
    objects = (
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>",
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


def two_page_pdf() -> bytes:
    payloads = (
        b"0 0 0 rg 10 10 50 50 re f BT (first page) Tj ET",
        b"0 0 0 rg 20 20 50 50 re f BT (second page) Tj ET",
    )
    objects = (
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 5 0 R] /Count 2 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>",
        b"<< /Length " + str(len(payloads[0])).encode() + b" >>\nstream\n" + payloads[0] + b"\nendstream",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 6 0 R >>",
        b"<< /Length " + str(len(payloads[1])).encode() + b" >>\nstream\n" + payloads[1] + b"\nendstream",
    )
    data = bytearray(b"%PDF-1.7\n")
    offsets = [0]
    for number, body in enumerate(objects, 1):
        offsets.append(len(data))
        data.extend(f"{number} 0 obj\n".encode() + body + b"\nendobj\n")
    xref_offset = len(data)
    data.extend(b"xref\n0 7\n0000000000 65535 f \n")
    for offset in offsets[1:]:
        data.extend(f"{offset:010d} 00000 n \n".encode())
    data.extend(b"trailer\n<< /Size 7 /Root 1 0 R >>\nstartxref\n")
    data.extend(str(xref_offset).encode() + b"\n%%EOF\n")
    return bytes(data)
