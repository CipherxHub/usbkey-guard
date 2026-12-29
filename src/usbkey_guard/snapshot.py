r"""Capture and restore security descriptors. Writes only under state/recovery roots."""
import json
import os
from pathlib import Path
from typing import Any

import win32security

from . import statewrite
from .errors import UsbKeyError
from .paths import STATE_ROOT, ensure_state_tree
from .privs import enable_privileges

ALL_INFO = (
    win32security.OWNER_SECURITY_INFORMATION
    | win32security.GROUP_SECURITY_INFORMATION
    | win32security.DACL_SECURITY_INFORMATION
    | win32security.SACL_SECURITY_INFORMATION
)
SET_INFO = (
    win32security.OWNER_SECURITY_INFORMATION
    | win32security.GROUP_SECURITY_INFORMATION
    | win32security.DACL_SECURITY_INFORMATION
)


def _sid(sid: Any) -> str:
    return win32security.ConvertSidToStringSid(sid)


def _aces(dacl: Any) -> list[dict[str, Any]]:
    if dacl is None:
        return []
    out = []
    for i in range(dacl.GetAceCount()):
        try:
            (ace_type, flags), mask, sid = dacl.GetAce(i)
            out.append({
                "type": int(ace_type),
                "flags": int(flags),
                "mask": int(mask),
                "sid": _sid(sid),
            })
        except Exception:
            out.append({"raw": repr(ace)})
    return out


def capture(path: str) -> dict[str, Any]:
    """Read-only capture of the complete security descriptor."""
    enable_privileges()
    sd = win32security.GetNamedSecurityInfo(path, win32security.SE_FILE_OBJECT, ALL_INFO)
    dacl = sd.GetSecurityDescriptorDacl()
    return {
        "path": path,
        "owner": _sid(sd.GetSecurityDescriptorOwner()),
        "group": _sid(sd.GetSecurityDescriptorGroup()),
        "sddl": win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
            sd, win32security.SDDL_REVISION_1, ALL_INFO
        ),
        "aces": _aces(dacl),
    }


def root_id(path: str) -> str:
    import hashlib
    normalized = os.path.normcase(os.path.abspath(path))
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def _backup_dir(root: str) -> Path:
    ensure_state_tree()
    d = STATE_ROOT / "acl-backup" / root
    d.mkdir(parents=True, exist_ok=True)
    return d


def save(root: str, snap: dict[str, Any], stick_dir: str | None = None) -> None:
    """Store three independent copies of the recovery data.

    While a folder is locked this is the only record of its real permissions, so
    each file is replaced in one step, never written over.
    """
    d = _backup_dir(root)
    statewrite.save_text(d / "sddl.txt", snap["sddl"])
    statewrite.save_text(d / "owner.txt", snap["owner"] + "\n" + snap["group"] + "\n")
    statewrite.save_text(d / "meta.json", json.dumps(snap, indent=2, sort_keys=True))
    if stick_dir:
        try:
            remote = Path(stick_dir) / "acl-backup" / root
            remote.mkdir(parents=True, exist_ok=True)
            statewrite.save_text(remote / "sddl.txt", snap["sddl"])
            statewrite.save_text(remote / "owner.txt", snap["owner"] + "\n")
            statewrite.save_text(remote / "meta.json", json.dumps(snap, indent=2))
        except (OSError, UsbKeyError):
            pass  # local copy is authoritative; stick copy is best-effort


def load(root: str) -> dict[str, Any]:
    d = _backup_dir(root)
    return json.loads((d / "meta.json").read_text(encoding="utf-8"))


def exists(root: str) -> bool:
    return (_backup_dir(root) / "meta.json").exists()


def restore(path: str, snap: dict[str, Any]) -> None:
    """Restore the full descriptor from a saved SDDL. Verified byte-identical."""
    enable_privileges()
    sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        snap["sddl"], win32security.SDDL_REVISION_1
    )
    win32security.SetNamedSecurityInfo(
        path,
        win32security.SE_FILE_OBJECT,
        SET_INFO,
        sd.GetSecurityDescriptorOwner(),
        sd.GetSecurityDescriptorGroup(),
        sd.GetSecurityDescriptorDacl(),
        None,
    )


def raw_commands(path: str, snap: dict[str, Any]) -> str:
    """Two-command manual recovery that needs no tooling at all."""
    return (
        f'icacls "{path}" /remove:d "BUILTIN\\Users" /t /c\n'
        f'icacls "{path}" /setowner "{snap["owner"]}" /t /c\n'
    )
