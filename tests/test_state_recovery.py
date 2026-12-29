r"""Crash and corruption cases in the journal, snapshots, key file and purge."""
import json
import os
from pathlib import Path

import pytest

from usbkey_guard import acl, enforce, journal, keystore, setup_app, snapshot


def test_records_after_a_torn_line_are_still_read(isolated_state):
    """A power cut mid-write used to hide every later record, so nothing written
    after it could ever be recovered."""
    j = journal.Journal()
    first = j.intent("lock", "r1", "C:\\x", {}, {})
    j.done(first["rid"], {})
    with open(journal.WAL, "ab") as f:
        f.write(b'{"phase":"intent","crc":"dead')
    j.intent("unlock", "r2", "C:\\y", {}, {})
    assert [r["root"] for r in j.unreconciled()] == ["r2"]


@pytest.fixture
def locked_root(isolated_state, monkeypatch):
    """A locked ACL root, with the ACL calls faked: no Administrator needed."""
    state = {"locked": True, "restored": []}
    monkeypatch.setattr(acl, "is_locked", lambda path: state["locked"])
    monkeypatch.setattr(acl, "matches_snapshot", lambda path, snap: True)
    monkeypatch.setattr(acl, "apply_unlock",
                        lambda path, snap, dry_run=False: state["restored"].append(snap))
    monkeypatch.setattr(snapshot, "capture", lambda path: {
        "path": path, "owner": "S-1-5-18", "group": "g", "sddl": "LOCKED", "aces": []})
    snapshot.save("r1", {"path": "C:\\x", "owner": "me", "group": "g",
                         "sddl": "ORIGINAL", "aces": []})
    enforce.save_config({"roots": [{"id": "r1", "path": "C:\\x", "locked": True}]})
    return state


def test_unlock_refuses_when_the_saved_permissions_are_unreadable(locked_root):
    """It used to capture the LOCKED permissions, save those as the original and
    report the folder as unlocked."""
    meta = snapshot._backup_dir("r1") / "meta.json"
    meta.write_text("{ torn", encoding="utf-8")
    lines = enforce.unlock_all(force=True)
    assert lines and "FAILED" in lines[0]
    assert locked_root["restored"] == []
    assert enforce.load_config()["roots"][0]["locked"] is True
    assert "LOCKED" not in meta.read_text(encoding="utf-8")


def test_a_crash_while_saving_a_snapshot_keeps_the_old_one(locked_root, monkeypatch):
    with monkeypatch.context() as patch:
        def power_cut(*args, **kwargs):
            raise OSError("power cut")
        patch.setattr(os, "replace", power_cut)
        real = Path.write_text

        def torn(self, *args, **kwargs):
            if self.name != "meta.json":
                return real(self, *args, **kwargs)
            self.write_bytes(b"{ torn")
            power_cut()

        patch.setattr(Path, "write_text", torn)
        with pytest.raises(OSError):
            snapshot.save("r1", {"path": "C:\\x", "owner": "me", "group": "g",
                                 "sddl": "NEW", "aces": []})
    assert snapshot.load("r1")["sddl"] == "ORIGINAL"


@pytest.fixture
def stick(isolated_state, tmp_path, monkeypatch):
    folder = tmp_path / "stick"
    folder.mkdir()
    monkeypatch.setattr(keystore, "drive_identity", lambda drive: {
        "drive": str(folder) + "\\", "volume_guid": "g", "serial": "42"})
    monkeypatch.setattr(keystore.win32api, "GetLogicalDriveStrings",
                        lambda: str(folder) + "\x00")
    keystore.enroll("X:\\")
    return folder


def test_replace_checks_the_key_backup_before_overwriting(stick, monkeypatch):
    before = (stick / "key.dat").read_bytes()
    real = Path.write_bytes

    def short_write(self, data):
        return real(self, data[:5] if "keystore-backup" in str(self) else data)

    monkeypatch.setattr(Path, "write_bytes", short_write)
    real_write = os.write

    def short_os_write(fd, data):
        real_write(fd, bytes(data)[:5])
        return len(data)

    monkeypatch.setattr(keystore.os, "write", short_os_write)
    with pytest.raises(PermissionError, match="refusing to overwrite"):
        keystore.enroll("X:\\", replace=True)
    assert (stick / "key.dat").read_bytes() == before


def test_pulling_the_stick_during_replace_keeps_the_old_key(stick, monkeypatch):
    before = (stick / "key.dat").read_bytes()
    real_write, seen = os.write, []

    def pulled(fd, data):
        if b'"verifier"' in bytes(data) and bytes(data) != before:
            seen.append(1)
            real_write(fd, bytes(data)[:20])
            raise OSError("device removed")
        return real_write(fd, data)

    monkeypatch.setattr(keystore.os, "write", pulled)
    with pytest.raises(OSError, match="device removed"):
        keystore.enroll("X:\\", replace=True)
    assert seen and (stick / "key.dat").read_bytes() == before


def test_purge_keeps_old_key_files(tmp_path, monkeypatch, capsys):
    """keystore-backup is the only way back into vaults made with a replaced key."""
    state = tmp_path / "ProgramData" / "usbkey"
    saved = state / "keystore-backup" / "key-20260101-000000.dat"
    saved.parent.mkdir(parents=True)
    saved.write_text("old key", encoding="utf-8")
    (state / "vaults.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(setup_app.config, "STATE_ROOT", state)
    assert setup_app._purge_state() == 0
    assert saved.read_text(encoding="utf-8") == "old key"
    assert not (state / "vaults.json").exists()
    assert str(saved.parent) in capsys.readouterr().out


def test_an_unchanged_key_file_is_not_derived_again(stick, monkeypatch):
    """The service checks the stick every second; scrypt once is enough."""
    calls = []
    real = keystore._verifier
    monkeypatch.setattr(keystore, "_verifier",
                        lambda *a: calls.append(1) or real(*a))
    expected = {"serial": "42"}
    assert all(keystore.find_key(expected) for _ in range(5))
    assert len(calls) <= 1

    doc = json.loads((stick / "key.dat").read_text(encoding="utf-8"))
    doc["secret"] = "00" * 32
    (stick / "key.dat").write_text(json.dumps(doc), encoding="utf-8")
    assert keystore.find_key(expected) is None, "a changed key file is checked again"
