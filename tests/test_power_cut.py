r"""Stop every vault operation at every single disk change, as a power cut would.

After the cut no cleanup runs either: every further change fails too. Then the
"PC restarts" and each file must still be available, complete and correct.
"""
import os
import shutil
from pathlib import Path

import pytest

from usbkey_guard import fileops, vault

FILES = {"a.txt": b"alpha", "empty.bin": b"", "sub/b.bin": b"bravo" * 1000}
EDITED = {**FILES, "a.txt": b"alpha, edited", "sub/new.txt": b"added"}


class PowerCut(OSError):
    pass


class Power:
    """Counts disk changes and cuts the power at number `at`."""

    def __init__(self, patch, at: int) -> None:
        self.at, self.count = at, 0
        for name in ("write", "fsync", "replace", "rename", "unlink", "remove",
                     "rmdir", "mkdir"):
            patch.setattr(os, name, self._wrap(name, getattr(os, name)))
        patch.setattr(fileops.win32file, "SetFileInformationByHandle", self._wrap(
            "delete", fileops.win32file.SetFileInformationByHandle))
        patch.setattr(fileops, "WORKERS", 1)
        patch.setattr(fileops, "RETRIES", 1)

    def _wrap(self, name, real):
        def call(*args, **kwargs):
            self.count += 1
            if self.count == self.at and name == "write":
                real(args[0], bytes(args[1])[:len(args[1]) // 2])  # a torn write
            if self.count >= self.at:
                raise PowerCut("power cut")
            return real(*args, **kwargs)
        return call


@pytest.fixture
def pc(isolated_state, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_usb_material",
                        lambda: (b"s", {"volume_guid": "g", "serial": "1"}))
    monkeypatch.setattr(vault, "KDF_NEW", dict(vault.KDF_DEFAULT))  # quick
    return tmp_path


def _put(work: Path, files: dict[str, bytes]) -> None:
    for rel, data in files.items():
        (work / rel).parent.mkdir(parents=True, exist_ok=True)
        (work / rel).write_bytes(data)


def _get(work: Path) -> dict[str, bytes]:
    return {p.relative_to(work).as_posix(): p.read_bytes()
            for p in work.rglob("*") if p.is_file() and not p.name.startswith("~uk")}


def _every_cut(pc, monkeypatch, prepare, operation, check, at_least=10) -> None:
    """Repeat with the cut one change later each time, until nothing is cut."""
    at = 1
    while True:
        work, vdir = pc / f"w{at}", pc / f"v{at}"
        vault.CONFIG.unlink(missing_ok=True)
        vault_id = prepare(work, vdir)
        with monkeypatch.context() as patch:
            power = Power(patch, at)
            try:
                operation(vault_id, work, vdir)
            except Exception:
                assert power.count >= at, "failed for another reason"
        check(vault_id, work, vdir)
        if power.count < at:
            assert at > at_least, "the operation was hardly exercised"
            return
        at += 1


def _converted(work, vdir) -> str:
    _put(work, FILES)
    return vault.convert(str(work), str(vdir), passphrase="p", yes=True)["id"]


def _unlocked(work, vdir) -> str:
    vault_id = _converted(work, vdir)
    vault.unlock(vault_id, passphrase="p")
    return vault_id


def test_convert(pc, monkeypatch):
    def check(_, work, vdir):
        registered = vault.list_vaults()
        if registered:
            assert vault.verify() == []
            vault.unlock(registered[0]["id"], passphrase="p")
        assert _get(work) == FILES

    _every_cut(pc, monkeypatch, lambda work, vdir: _put(work, FILES),
               lambda _, work, vdir: vault.convert(str(work), str(vdir),
                                                   passphrase="p", yes=True), check)


def test_unlock(pc, monkeypatch):
    def check(vault_id, work, vdir):
        for rel, data in _get(work).items():
            assert data == FILES[rel], "a partial file under its real name"
        vault.unlock(vault_id, passphrase="p")
        assert _get(work) == FILES
        vault.lock(vault_id)
        assert _get(work) == {}

    _every_cut(pc, monkeypatch, _converted,
               lambda vault_id, *_: vault.unlock(vault_id, passphrase="p"), check)


def test_lock(pc, monkeypatch):
    def check(vault_id, work, vdir):
        vault.unlock(vault_id, passphrase="p")
        assert _get(work) == FILES

    _every_cut(pc, monkeypatch, _unlocked,
               lambda vault_id, *_: vault.lock(vault_id), check, at_least=len(FILES))


def test_update(pc, monkeypatch):
    seen = set()

    def prepare(work, vdir):
        vault_id = _unlocked(work, vdir)
        _put(work, EDITED)
        return vault_id

    def check(vault_id, work, vdir):
        assert _get(work) == EDITED, "update must not touch the plaintext"
        shutil.rmtree(work)
        assert vault.verify() == []
        vault.unlock(vault_id, passphrase="p")
        content = _get(work)
        assert content in (FILES, EDITED), "must be the old or the new version, never a mix"
        seen.add(len(content))

    _every_cut(pc, monkeypatch, prepare,
               lambda vault_id, *_: vault.update(vault_id, passphrase="p"), check)
    assert seen == {len(FILES), len(EDITED)}


def test_remove(pc, monkeypatch):
    def check(vault_id, work, vdir):
        if vault.list_vaults():
            vault.unlock(vault_id, passphrase="p")
        assert _get(work) == FILES

    _every_cut(pc, monkeypatch, _converted,
               lambda vault_id, *_: vault.remove(vault_id, passphrase="p", yes=True), check)
