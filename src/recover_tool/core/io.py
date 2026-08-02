from __future__ import annotations

import ctypes
import errno
import hashlib
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4


@dataclass(frozen=True, slots=True)
class SourceArtifact:
    path: Path
    size: int
    sha256: str
    data: bytes


def read_source(path: Path, max_bytes: int) -> SourceArtifact:
    source = Path(path)
    with source.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("source exceeds maximum size")
    return SourceArtifact(source, len(data), hashlib.sha256(data).hexdigest(), data)


def atomic_publish(data: bytes, target: Path) -> None:
    destination = Path(target)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.{uuid4().hex}.tmp")
    try:
        with temporary.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()


def _windows_extended_path(path: Path) -> str:
    value = os.path.abspath(str(path)).replace("/", "\\")
    if value.startswith("\\\\?\\"):
        return value
    if value.startswith("\\\\"):
        return f"\\\\?\\UNC\\{value[2:]}"
    return f"\\\\?\\{value}"


def _move_new_windows(source: Path, destination: Path) -> None:
    move_file_ex = ctypes.WinDLL("kernel32", use_last_error=True).MoveFileExW
    move_file_ex.argtypes = (ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32)
    move_file_ex.restype = ctypes.c_int
    ctypes.set_last_error(0)
    moved = move_file_ex(
        _windows_extended_path(source),
        _windows_extended_path(destination),
        0x00000008,  # MOVEFILE_WRITE_THROUGH; intentionally no replace flag.
    )
    if moved:
        return
    error_code = ctypes.get_last_error()
    message = ctypes.FormatError(error_code)
    if error_code in {80, 183} or destination.exists():
        raise FileExistsError(error_code, message, str(destination))
    error = ctypes.WinError(error_code)
    error.filename = str(source)
    error.filename2 = str(destination)
    raise error


def _move_new_linux(source: Path, destination: Path) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    renameat2 = getattr(libc, "renameat2", None)
    if renameat2 is None:
        raise OSError(errno.ENOTSUP, "renameat2 is unavailable", str(destination))
    renameat2.argtypes = (
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    )
    renameat2.restype = ctypes.c_int
    ctypes.set_errno(0)
    result = renameat2(
        -100,  # AT_FDCWD
        os.fsencode(source),
        -100,
        os.fsencode(destination),
        1,  # RENAME_NOREPLACE
    )
    if result == 0:
        return
    error_code = ctypes.get_errno()
    if error_code == errno.EEXIST:
        raise FileExistsError(error_code, os.strerror(error_code), str(destination))
    raise OSError(error_code, os.strerror(error_code), str(source), None, str(destination))


def _move_new_darwin(source: Path, destination: Path) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    renamex_np = getattr(libc, "renamex_np", None)
    if renamex_np is None:
        raise OSError(errno.ENOTSUP, "renamex_np is unavailable", str(destination))
    renamex_np.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
    renamex_np.restype = ctypes.c_int
    ctypes.set_errno(0)
    result = renamex_np(
        os.fsencode(source),
        os.fsencode(destination),
        0x00000004,  # RENAME_EXCL
    )
    if result == 0:
        return
    error_code = ctypes.get_errno()
    if error_code == errno.EEXIST:
        raise FileExistsError(error_code, os.strerror(error_code), str(destination))
    raise OSError(error_code, os.strerror(error_code), str(source), None, str(destination))


def atomic_move_new(source: Path, target: Path) -> None:
    """Atomically move a file to a destination that must not already exist."""
    source_path = Path(source)
    destination = Path(target)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        _move_new_windows(source_path, destination)
        return
    if sys.platform.startswith("linux"):
        _move_new_linux(source_path, destination)
        return
    if sys.platform == "darwin":
        _move_new_darwin(source_path, destination)
        return
    raise OSError(errno.ENOTSUP, "atomic no-replace move is unavailable", str(destination))


def atomic_publish_new(data: bytes, target: Path) -> None:
    """Atomically publish to a destination that must not already exist."""
    destination = Path(target)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.{uuid4().hex}.tmp")
    try:
        with temporary.open("xb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        atomic_move_new(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()
