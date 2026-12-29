r"""Putting edited and new files back into a vault."""
import json
import shutil

import pytest

from usbkey_guard import vault


@pytest.fixture
def opened(isolated_state, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_usb_material",
                        lambda: (b"s", {"volume_guid": "g", "serial": "1"}))
    data = tmp_path / "data"
    data.mkdir()
    (data / "a.txt").write_bytes(b"one")
    (data / "b.txt").write_bytes(b"two")
    m = vault.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    vault.unlock(m["id"], passphrase="p")
    return m["id"], data, tmp_path / "v"


def test_edited_and_new_files_can_be_locked_after_an_update(opened):
    vault_id, data, _ = opened
    (data / "a.txt").write_bytes(b"edited")
    (data / "sub").mkdir()
    (data / "sub" / "c.txt").write_bytes(b"new")

    result = vault.update(vault_id, passphrase="p")
    assert (result["updated"], result["added"]) == (["a.txt"], ["sub/c.txt"])
    assert vault.verify() == []
    assert sorted(vault.lock(vault_id)) == ["a.txt", "b.txt", "sub/c.txt"]

    shutil.rmtree(data)
    vault.unlock(vault_id, passphrase="p")
    assert (data / "a.txt").read_bytes() == b"edited"
    assert (data / "b.txt").read_bytes() == b"two"
    assert (data / "sub" / "c.txt").read_bytes() == b"new"


def test_replaced_ciphertext_is_removed_and_nonces_are_fresh(opened):
    vault_id, data, vdir = opened
    before = json.loads((vdir / "manifest.json").read_text(encoding="utf-8"))
    (data / "a.txt").write_bytes(b"edited")
    vault.update(vault_id, passphrase="p")
    after = json.loads((vdir / "manifest.json").read_text(encoding="utf-8"))
    assert {p.name for p in (vdir / "data").iterdir()} == {f["enc"] for f in after["files"]}
    assert before["files"][0]["nonce"] != after["files"][0]["nonce"]
    assert before["files"][1] == after["files"][1]
    assert before["salt"] == after["salt"]
    backup = vault.BACKUP / vault_id / "manifest.json"
    assert json.loads(backup.read_text(encoding="utf-8")) == after


def test_a_wrong_passphrase_changes_nothing(opened):
    vault_id, data, vdir = opened
    before = {p.name: p.read_bytes() for p in vdir.rglob("*") if p.is_file()}
    (data / "a.txt").write_bytes(b"edited")
    with pytest.raises(RuntimeError, match="wrong passphrase"):
        vault.update(vault_id, passphrase="typo")
    assert {p.name: p.read_bytes() for p in vdir.rglob("*") if p.is_file()} == before


def test_a_missing_file_stays_in_the_vault(opened):
    vault_id, data, _ = opened
    (data / "b.txt").unlink()
    (data / "a.txt").write_bytes(b"edited")
    assert vault.update(vault_id, passphrase="p")["not_in_folder"] == ["b.txt"]
    vault.unlock(vault_id, passphrase="p")
    assert (data / "b.txt").read_bytes() == b"two"


def test_nothing_to_do_needs_no_stick_and_writes_nothing(opened, monkeypatch):
    vault_id, _, vdir = opened
    before = (vdir / "manifest.json").stat().st_mtime_ns

    def no_stick():
        raise PermissionError("USB key not present")

    monkeypatch.setattr(vault, "_usb_material", no_stick)
    result = vault.update(vault_id, passphrase="p")
    assert result["updated"] == result["added"] == []
    assert (vdir / "manifest.json").stat().st_mtime_ns == before


def test_a_renamed_file_in_other_case_is_the_same_file(opened):
    vault_id, data, _ = opened
    (data / "a.txt").rename(data / "A.TXT")
    (data / "A.TXT").write_bytes(b"edited")
    result = vault.update(vault_id, passphrase="p")
    assert result["updated"] == ["A.TXT"] and result["added"] == []
    assert len(vault.lock(vault_id)) == 2


def test_a_leftover_of_an_interrupted_unlock_is_not_added(opened):
    vault_id, data, _ = opened
    (data / "~uk12ab.tmp").write_bytes(b"half a fi")
    assert vault.update(vault_id, passphrase="p")["added"] == []
    assert any("~uk12ab.tmp" in line for line in vault.lock_all())


def test_a_single_file_vault_ignores_its_neighbours(isolated_state, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_usb_material",
                        lambda: (b"s", {"volume_guid": "g", "serial": "1"}))
    folder = tmp_path / "docs"
    folder.mkdir()
    (folder / "secret.txt").write_bytes(b"one")
    (folder / "unrelated.txt").write_bytes(b"x")
    m = vault.convert(str(folder / "secret.txt"), str(tmp_path / "v"),
                      passphrase="p", yes=True)
    vault.unlock(m["id"], passphrase="p")
    (folder / "secret.txt").write_bytes(b"edited")
    result = vault.update(m["id"], passphrase="p")
    assert (result["updated"], result["added"]) == (["secret.txt"], [])
    assert vault.lock_all() == [m["id"] + ": secret.txt"]
    assert (folder / "unrelated.txt").exists()
