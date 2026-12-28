r"""Durable state writes with an actionable message when permissions block them.

State files (vaults.json, config.json, journal/state.json) hold registration
bookkeeping only - never key material - but they live under %PROGRAMDATA% and
are usually written by the SYSTEM enforcer or an elevated installer. Windows
then grants BUILTIN\Users read-only on those files, so a normal desktop session
could not replace them and every vault action failed with WinError 5.
"""
import os
import time
from pathlib import Path
from typing import Any, Callable

from .errors import PermissionProblem

REMEDY = (
    "The state folder is not writable by this account. Run this once from an "
    "Administrator prompt:  usbkey-setup repair-permissions"
)


def discard(tmp: Path) -> None:
    """Remove a half-written temp file; never raises."""
    try:
        os.unlink(tmp)
    except OSError:
        pass


def permission_error(path: Path, exc: OSError) -> PermissionProblem:
    return PermissionProblem(f"cannot update {path}: access denied. {REMEDY}")


def save(path: Path, payload: Any, writer: Callable[[Path, Any], None]) -> None:
    """Write `payload` through `writer` to a temp file, then replace `path`.

    Any permission failure becomes a PermissionProblem carrying the remedy,
    and the temp file is removed so no stale `.tmp` is left behind.
    """
    tmp = path.with_name(path.name + ".tmp")
    try:
        writer(tmp, payload)
        os.replace(tmp, path)
    except PermissionError as exc:
        discard(tmp)
        raise permission_error(path, exc) from exc


def _write_text_durable(path: Path, text: Any) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_BINARY, 0o600)
    with open(fd, "wb") as f:
        f.write(text.encode("utf-8"))
        f.flush()
        os.fsync(f.fileno())


def save_text(path: Path, text: str) -> None:
    """Replace a text file in one step, so a crash keeps the old or the new one."""
    save(path, text, _write_text_durable)


def keep_corrupt_copy(path: Path) -> Path | None:
    """Save a copy of an unreadable state file, once per distinct content.

    The service retries for as long as it runs, so a copy per attempt would
    slowly fill the disk.
    """
    try:
        data = path.read_bytes()
        for old in path.parent.glob(path.name + ".corrupt-*"):
            if old.read_bytes() == data:
                return old
        saved = path.with_name(path.name + ".corrupt-" + time.strftime("%Y%m%d-%H%M%S"))
        saved.write_bytes(data)
        return saved
    except OSError:
        return None
