from __future__ import annotations


def multipart_eml() -> bytes:
    return (
        b"From: sender@example.test\r\n"
        b"To: recipient@example.test\r\n"
        b"Date: Tue, 01 Jan 2030 00:00:00 +0000\r\n"
        b"Message-ID: <example@example.test>\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=outer\r\n"
        b"\r\n"
        b"--outer\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Transfer-Encoding: quoted-printable\r\n"
        b"\r\n"
        b"Hello=20world\r\n"
        b"--outer\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Transfer-Encoding: base64\r\n"
        b"\r\n"
        b"QUJDRA==\r\n"
        b"--outer--\r\n"
    )
