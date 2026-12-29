"""Secure token file reading, 0600-equivalent pairing JSON storage, and clipboard helper."""

from __future__ import annotations

import csv
import ctypes
import io
import os
import subprocess
from pathlib import Path

from .protocol import MusePairingRecord, validate_sdk_token


def read_sdk_token_file(path: str | Path) -> str:
    """Read and validate SDK token from a local file path (never from CLI args)."""
    file_path = Path(path)
    raw = file_path.read_text(encoding="utf-8")
    return validate_sdk_token(raw)


def _current_windows_user_sid() -> str | None:
    try:
        proc = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        rows = list(csv.reader(io.StringIO(proc.stdout.strip())))
        if rows and len(rows[0]) >= 2 and rows[0][1].startswith("S-"):
            return rows[0][1].strip()
    except Exception:
        return None
    return None


def _restrict_windows_acl(path: Path) -> bool:
    """Restrict NTFS ACL to the current user only (Windows equivalent of chmod 0600)."""
    sid = _current_windows_user_sid()
    if sid:
        principal = f"*{sid}"
    else:
        user = os.environ.get("USERNAME", "")
        domain = os.environ.get("USERDOMAIN", "")
        if not user:
            return False
        principal = f"{domain}\\{user}" if domain else user

    try:
        proc = subprocess.run(
            [
                "icacls",
                str(path),
                "/inheritance:r",
                "/grant:r",
                f"{principal}:(R,W)",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        return proc.returncode == 0
    except Exception:
        return False


def save_pairing_record(record: MusePairingRecord, out_path: str | Path) -> tuple[Path, bool]:
    """Save pairing JSON with 0600-equivalent permissions.

    Returns `(resolved_path, permissions_restricted)`.
    """
    target = Path(out_path)
    if target.parent and str(target.parent) not in ("", "."):
        target.parent.mkdir(parents=True, exist_ok=True)

    payload_bytes = record.to_json().encode("utf-8")

    if os.name == "nt":
        target.write_bytes(payload_bytes)
        restricted = _restrict_windows_acl(target)
        return target, restricted

    # POSIX: create/open directly with 0o600 and enforce chmod 0o600.
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(target, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(payload_bytes)
        written = 0
        while written < len(payload_bytes):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)
    return target, True


def copy_text_to_clipboard(text: str) -> bool:
    """Copy text directly to the Windows clipboard without printing to stdout or CLI args."""
    if os.name != "nt":
        return False

    CF_UNICODETEXT = 13
    GMEM_MOVEABLE = 0x0002

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32

    kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = ctypes.c_void_p
    kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    kernel32.GlobalUnlock.restype = ctypes.c_int
    kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
    kernel32.GlobalFree.restype = ctypes.c_void_p

    user32.OpenClipboard.argtypes = [ctypes.c_void_p]
    user32.OpenClipboard.restype = ctypes.c_int
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = ctypes.c_int
    user32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    user32.SetClipboardData.restype = ctypes.c_void_p
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = ctypes.c_int

    encoded = text.encode("utf-16-le") + b"\x00\x00"
    if not user32.OpenClipboard(None):
        return False

    h_mem = None
    try:
        if not user32.EmptyClipboard():
            return False
        h_mem = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(encoded))
        if not h_mem:
            return False
        ptr = kernel32.GlobalLock(h_mem)
        if not ptr:
            return False
        try:
            ctypes.memmove(ptr, encoded, len(encoded))
        finally:
            kernel32.GlobalUnlock(h_mem)
        if not user32.SetClipboardData(CF_UNICODETEXT, h_mem):
            return False
        # Clipboard now owns h_mem.
        h_mem = None
        return True
    finally:
        if h_mem:
            kernel32.GlobalFree(h_mem)
        user32.CloseClipboard()
