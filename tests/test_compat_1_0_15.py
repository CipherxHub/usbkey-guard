r"""A key file, vault, registration and journal made by 1.0.15 must still work."""
import json
import shutil
from pathlib import Path

import pytest

from usbkey_guard import enforce, journal, keystore, vault

FIXTURE = Path(__file__).parent / "fixtures" / "vault-1.0.15"
SERIAL = "1122334455"
PASSPHRASE = "fixture-passphrase"
EXPECTED = {
    "empty.bin": b"",
    "hello.txt": b"hello from 1.0.15\r\n",
    "sub/binary.dat": bytes(range(256)) * 300,
    "sub/b\u00fccher-\u65e5\u672c.txt": "unicode name \u2713".encode(),
}


@pytest.fixture
def old_pc(isolated_state, tmp_path, monkeypatch):
    """The 1.0.15 state on disk, with a folder standing in for the stick."""
    stick = tmp_path / "stick"
    stick.mkdir()
    shutil.copy(FIXTURE / "key.dat", stick / "key.dat")
    vdir = tmp_path / "old.vault"
    shutil.copytree(FIXTURE / "vault", vdir)
    work = tmp_path / "work"

    monkeypatch.setattr(keystore, "drive_identity", lambda drive: {
        "drive": str(stick) + "\\", "volume_guid": "another-pc", "serial": SERIAL})
    monkeypatch.setattr(keystore.win32api, "GetLogicalDriveStrings",
                        lambda: str(stick) + "\x00")

    shutil.copy(FIXTURE / "config.json", enforce.CONFIG)
    registrations = json.loads((FIXTURE / "vaults.json").read_text(encoding="utf-8"))
    registrations["vaults"][0]["vault_dir"] = str(vdir)
    registrations["vaults"][0]["work_dir"] = str(work)
    vault.CONFIG.write_text(json.dumps(registrations), encoding="utf-8")
    return registrations["vaults"][0]["id"], work, vdir


def _contents(work: Path) -> dict[str, bytes]:
    return {p.relative_to(work).as_posix(): p.read_bytes()
            for p in work.rglob("*") if p.is_file()}


def test_old_vault_verifies_unlocks_and_locks(old_pc):
    vault_id, work, _ = old_pc
    assert vault.verify() == []
    assert sorted(vault.unlock(vault_id, passphrase=PASSPHRASE)) == sorted(EXPECTED)
    assert _contents(work) == EXPECTED
    assert (work / "sub" / "empty").is_dir()
    assert sorted(vault.lock(vault_id)) == sorted(EXPECTED)
    assert _contents(work) == {}


def test_old_vault_still_refuses_a_wrong_passphrase(old_pc):
    vault_id, work, _ = old_pc
    with pytest.raises(RuntimeError, match="wrong passphrase"):
        vault.unlock(vault_id, passphrase="not it")
    assert _contents(work) == {}


def test_old_vault_can_be_attached_and_removed(old_pc, tmp_path):
    vault_id, _, vdir = old_pc
    vault.CONFIG.unlink()
    elsewhere = tmp_path / "laptop"
    assert vault.attach(str(vdir), work_dir=str(elsewhere))["id"] == vault_id
    vault.remove(vault_id, passphrase=PASSPHRASE, yes=True)
    assert _contents(elsewhere) == EXPECTED
    assert not vdir.exists()


def test_old_key_file_and_config_are_accepted(old_pc):
    identity = enforce.load_config()["identity"]
    assert identity["serial"] == SERIAL
    assert keystore.find_key(identity)
    assert keystore.adopt("X:\\")["identity"]["serial"] == SERIAL


def test_old_journal_is_read(isolated_state):
    journal.WAL.parent.mkdir(parents=True)
    shutil.copy(FIXTURE / "wal.log", journal.WAL)
    j = journal.Journal()
    assert [r["phase"] for r in j.records()] == ["intent", "done", "intent"]
    assert [r["root"] for r in j.unreconciled()] == ["r2"]
