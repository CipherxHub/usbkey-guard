r"""Failure cases that used to lose data, or leave it readable without saying so."""
import json
import os
from pathlib import Path

import pytest
import win32con
import win32file

from usbkey_guard import vault


@pytest.fixture
def keyed(isolated_state, monkeypatch):
    monkeypatch.setattr(
        vault, "_usb_material",
        lambda: (b"test-secret", {"volume_guid": "guid", "serial": "serial"}),
    )
    return vault


def _folder(base: Path, **files: str) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (base / (name + ".txt")).write_text(text, encoding="utf-8")
    return base


def _long(path: Path) -> str:
    """Reach names the normal Win32 path rules would rewrite."""
    return "\\\\?\\" + str(path)


# ------------------------------------------------------------------- convert
def test_convert_keeps_the_originals_when_the_ciphertext_on_disk_is_bad(
        keyed, tmp_path, monkeypatch):
    data = _folder(tmp_path / "data", a="only copy", b="second")
    vdir = tmp_path / "v"
    write = keyed._write_json_durable

    def bad_disk(path, payload):
        if Path(path).name == "manifest.json" and (vdir / "data" / "00000.enc").exists():
            (vdir / "data" / "00000.enc").write_bytes(b"garbage")
        write(path, payload)

    monkeypatch.setattr(keyed, "_write_json_durable", bad_disk)
    with pytest.raises(Exception):
        keyed.convert(str(data), str(vdir), passphrase="p", yes=True)
    assert (data / "a.txt").read_text(encoding="utf-8") == "only copy"
    assert (data / "b.txt").exists()
    assert keyed.list_vaults() == []


def test_convert_handles_read_only_files(keyed, tmp_path):
    data = _folder(tmp_path / "data", a="one", b="two")
    os.chmod(data / "a.txt", 0o444)
    m = keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    assert m["kept"] == []
    assert not (data / "a.txt").exists() and not (data / "b.txt").exists()


def test_convert_finishes_around_a_file_that_is_in_use(keyed, tmp_path):
    data = _folder(tmp_path / "data", a="one", b="two")
    with open(data / "a.txt", "rb"):
        m = keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    assert m["kept"] == ["a.txt"]
    assert not (data / "b.txt").exists(), "one busy file must not leave the rest readable"
    assert keyed.lock(m["id"]) == ["a.txt"]


def test_convert_refuses_a_name_that_unlock_would_reject(keyed, tmp_path):
    """Accepting it made a vault that could never be unlocked again."""
    data = _folder(tmp_path / "data", a="one")
    with open(_long(data / "aux.txt"), "w", encoding="utf-8") as f:
        f.write("x")
    try:
        with pytest.raises(ValueError, match="aux.txt"):
            keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
        assert (data / "a.txt").exists()
        assert keyed.list_vaults() == []
    finally:
        os.remove(_long(data / "aux.txt"))


def test_convert_does_not_silently_skip_a_file(keyed, tmp_path):
    data = _folder(tmp_path / "data", a="one")
    odd = _long(data / "report.")
    with open(odd, "w", encoding="utf-8") as f:
        f.write("x")
    try:
        with pytest.raises(ValueError, match="report"):
            keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
        assert (data / "a.txt").exists()
    finally:
        os.remove(odd)


def test_convert_refuses_to_drop_alternate_data_streams(keyed, tmp_path):
    data = _folder(tmp_path / "data", a="one")
    with open(str(data / "a.txt") + ":notes", "w", encoding="utf-8") as f:
        f.write("hidden notes")
    with pytest.raises(ValueError, match="notes"):
        keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    with open(str(data / "a.txt") + ":notes", encoding="utf-8") as f:
        assert f.read() == "hidden notes"


def test_convert_ignores_the_download_marker_stream(keyed, tmp_path):
    data = _folder(tmp_path / "data", a="one")
    with open(str(data / "a.txt") + ":Zone.Identifier", "w", encoding="utf-8") as f:
        f.write("[ZoneTransfer]\nZoneId=3\n")
    keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    assert not (data / "a.txt").exists()


def test_a_failed_convert_can_simply_be_run_again(keyed, tmp_path, monkeypatch):
    data = _folder(tmp_path / "data", a="one")

    def denied(cfg):
        raise PermissionError("state folder is read-only")

    with monkeypatch.context() as patch:
        patch.setattr(keyed, "_write_config", denied)
        with pytest.raises(PermissionError):
            keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    assert (data / "a.txt").exists()
    keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)


def test_convert_keeps_a_registration_made_while_it_was_running(keyed, tmp_path,
                                                                monkeypatch):
    data = _folder(tmp_path / "data", a="one")
    material = keyed._usb_material

    def another_window_registers_a_vault():
        keyed.CONFIG.write_text(json.dumps({"vaults": [
            {"id": "other", "work_dir": "D:\\x", "vault_dir": "D:\\y"}]}), encoding="utf-8")
        return material()

    monkeypatch.setattr(keyed, "_usb_material", another_window_registers_a_vault)
    m = keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    assert [v["id"] for v in keyed.list_vaults()] == ["other", m["id"]]


def test_convert_refuses_a_folder_that_holds_another_vault(keyed, tmp_path):
    outer = tmp_path / "outer"
    inner = _folder(tmp_path / "inner", a="one")
    m = keyed.convert(str(inner), str(outer / "inner.vault"), passphrase="p", yes=True)
    with pytest.raises(ValueError, match=m["id"]):
        keyed.convert(str(outer), str(tmp_path / "v2"), passphrase="p", yes=True)
    assert (outer / "inner.vault" / "manifest.json").exists()


# ---------------------------------------------------------------- passphrase
def test_a_new_passphrase_is_asked_for_twice(keyed, tmp_path, monkeypatch):
    """One typo used to encrypt everything with a passphrase nobody knows."""
    data = _folder(tmp_path / "data", a="one")
    typed = iter(["correct horse", "correct hrose"])
    monkeypatch.setattr(keyed.getpass, "getpass", lambda prompt: next(typed))
    with pytest.raises(ValueError, match="do not match"):
        keyed.convert(str(data), str(tmp_path / "v"), yes=True)
    assert (data / "a.txt").exists()


def test_an_empty_passphrase_is_refused(keyed, tmp_path, monkeypatch):
    data = _folder(tmp_path / "data", a="one")
    monkeypatch.setattr(keyed.getpass, "getpass", lambda prompt: "")
    with pytest.raises(ValueError, match="empty"):
        keyed.convert(str(data), str(tmp_path / "v"), yes=True)
    assert (data / "a.txt").exists()


# ---------------------------------------------------------------------- lock
@pytest.mark.parametrize("damage", ["corrupt", "delete"])
def test_lock_keeps_the_file_when_its_ciphertext_is_damaged(keyed, tmp_path, damage):
    data = _folder(tmp_path / "data", a="one", b="two")
    m = keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    keyed.unlock(m["id"], passphrase="p")
    enc = tmp_path / "v" / "data" / "00000.enc"
    if damage == "delete":
        enc.unlink()
    else:
        enc.write_bytes(b"\0" * enc.stat().st_size)

    with pytest.raises(RuntimeError, match="missing or damaged"):
        keyed.lock(m["id"])
    assert (data / "a.txt").read_text(encoding="utf-8") == "one", "the last good copy"
    assert not (data / "b.txt").exists()


def test_lock_continues_past_a_file_that_is_in_use(keyed, tmp_path):
    data = _folder(tmp_path / "data", a="one", b="two")
    m = keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    keyed.unlock(m["id"], passphrase="p")
    with open(data / "a.txt", "rb"):
        with pytest.raises(RuntimeError, match="in use"):
            keyed.lock(m["id"])
        assert not (data / "b.txt").exists()
    assert keyed.lock(m["id"]) == ["a.txt"]


def test_lock_does_not_delete_a_file_another_program_can_still_write(keyed, tmp_path):
    """Otherwise a save between the hash check and the delete is lost."""
    data = _folder(tmp_path / "data", a="one")
    m = keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    keyed.unlock(m["id"], passphrase="p")
    share = (win32con.FILE_SHARE_READ | win32con.FILE_SHARE_WRITE
             | win32con.FILE_SHARE_DELETE)
    handle = win32file.CreateFile(str(data / "a.txt"), win32con.GENERIC_WRITE, share,
                                  None, win32con.OPEN_EXISTING, 0, None)
    try:
        with pytest.raises(RuntimeError, match="in use"):
            keyed.lock(m["id"])
        assert (data / "a.txt").exists()
    finally:
        handle.Close()


def test_lock_removes_a_file_that_was_made_read_only(keyed, tmp_path):
    data = _folder(tmp_path / "data", a="one")
    m = keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    keyed.unlock(m["id"], passphrase="p")
    os.chmod(data / "a.txt", 0o444)
    assert keyed.lock(m["id"]) == ["a.txt"]


def test_lock_reports_new_files_that_stay_readable(keyed, tmp_path):
    data = _folder(tmp_path / "data", a="one")
    m = keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    keyed.unlock(m["id"], passphrase="p")
    _folder(data, new="written after unlocking")
    lines = keyed.lock_all()
    assert any("new.txt" in line and "not in the vault" in line for line in lines)
    assert not any("FAILED" in line for line in lines)
    assert (data / "new.txt").exists()


# -------------------------------------------------------------------- unlock
def test_an_interrupted_unlock_leaves_no_partial_file(keyed, tmp_path, monkeypatch):
    """A truncated file looked like an edit, so lock and unlock both refused it."""
    data = _folder(tmp_path / "data", a="one" * 100)
    m = keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    real_write = os.write

    def disk_full(fd, chunk):
        real_write(fd, bytes(chunk)[:10])
        raise OSError(28, "No space left on device")

    with monkeypatch.context() as patch:
        patch.setattr(keyed.os, "write", disk_full)
        with pytest.raises(OSError):
            keyed.unlock(m["id"], passphrase="p")
    assert list(data.iterdir()) == []
    assert keyed.unlock(m["id"], passphrase="p") == ["a.txt"]


def test_unlock_checks_free_space_before_writing(keyed, tmp_path, monkeypatch):
    data = _folder(tmp_path / "data", a="one" * 100)
    m = keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    import shutil
    monkeypatch.setattr(shutil, "disk_usage", lambda p: (100, 90, 10))
    with pytest.raises(OSError, match="free space"):
        keyed.unlock(m["id"], passphrase="p")
    assert list(data.iterdir()) == []


# -------------------------------------------------------------------- remove
def test_remove_rereads_the_files_before_deleting_the_ciphertext(keyed, tmp_path,
                                                                 monkeypatch):
    data = _folder(tmp_path / "data", a="one")
    m = keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    unlock = keyed.unlock

    def bad_disk(*args, **kwargs):
        result = unlock(*args, **kwargs)
        (data / "a.txt").write_bytes(b"\0\0\0")
        return result

    monkeypatch.setattr(keyed, "unlock", bad_disk)
    with pytest.raises(RuntimeError):
        keyed.remove(m["id"], passphrase="p", yes=True)
    assert (tmp_path / "v" / "data" / "00000.enc").exists()
    assert len(keyed.list_vaults()) == 1


def test_a_hostile_vault_id_cannot_delete_other_files(keyed, tmp_path):
    """`remove` cleans up vault-backup\\<id>, and the id comes from the manifest."""
    victim = _folder(tmp_path / "victim", precious="keep me")
    vdir = tmp_path / "hostile"
    vdir.mkdir()
    (vdir / "manifest.json").write_text(json.dumps({
        "v": 1, "id": "..\\victim", "work_dir": str(tmp_path / "w"),
        "vault_dir": str(vdir), "salt": "00" * 16, "files": [],
    }), encoding="utf-8")
    try:
        keyed.attach(str(vdir))
        keyed.remove("..\\victim", passphrase="p", yes=True)
    except ValueError:
        pass
    assert (victim / "precious.txt").exists()


def test_remove_reports_the_folder_the_files_are_really_in(keyed, tmp_path):
    data = _folder(tmp_path / "data", a="one")
    m = keyed.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    keyed.CONFIG.unlink()
    keyed.attach(str(tmp_path / "v"), work_dir=str(tmp_path / "elsewhere"))
    result = keyed.remove(m["id"], passphrase="p", yes=True)
    assert result["work_dir"] == str(tmp_path / "elsewhere")


# --------------------------------------------------------------------- state
def test_repeated_reads_of_a_corrupt_file_make_one_copy(keyed, tmp_path, monkeypatch):
    """The service retries for as long as it runs; it must not fill the disk."""
    keyed.CONFIG.write_text("{ broken", encoding="utf-8")
    stamps = iter(f"20260101-00000{i}" for i in range(9))
    monkeypatch.setattr(keyed.time, "strftime", lambda *a: next(stamps))
    for _ in range(3):
        with pytest.raises(Exception):
            keyed.list_vaults()
    assert len(list(tmp_path.glob("vaults.json.corrupt-*"))) == 1
