"""Best-effort owner-only permissions for local files holding trading data or secrets.

Windows ACLs normally already limit files inside the user's profile; Python cannot express those
ACLs portably. On POSIX the modes below are real permission bits, so the app creates sensitive
files private from the start instead of creating them world-readable and fixing them later.
"""
from __future__ import annotations

import os
from pathlib import Path


def private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def private_file(path: Path) -> None:
    """Create `path` owner-only if it does not exist; tighten it best-effort if it does."""
    private_dir(path.parent)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        pass
    else:
        os.close(fd)
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
