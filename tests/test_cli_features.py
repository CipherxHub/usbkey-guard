r"""Dry run, info, JSON output, progress and the passphrase check."""
import io
import json
import os
import sys

import pytest

from usbkey_guard import cli, fileops, keystore, progress, tui, vault
from usbkey_guard.passphrase import weakness


@pytest.fixture
def data(isolated_state, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_usb_material",
                        lambda: (b"s", {"volume_guid": "g", "serial": "1"}))
    folder = tmp_path / "data"
    (folder / "sub").mkdir(parents=True)
    (folder / "a.txt").write_bytes(b"one")
    (folder / "sub" / "b.txt").write_bytes(b"two")
    return folder


def _convert(data, tmp_path, *extra):
    return cli.main(["vault", "convert", "--work-dir", str(data), "--vault-dir",
                     str(tmp_path / "v"), "--passphrase", "a long passphrase", *extra])


def test_dry_run_checks_everything_and_writes_nothing(data, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(vault, "_usb_material", None)  # must not need the stick
    assert _convert(data, tmp_path, "--dry-run") == 0
    out = capsys.readouterr().out
    assert "2 (0.0 MB)" in out and "Nothing was written" in out
    assert (data / "a.txt").exists() and not (tmp_path / "v").exists()
    assert vault.list_vaults() == []


def test_dry_run_reports_what_convert_would_refuse(data, tmp_path, capsys):
    (data / "big.bin").write_bytes(b"x")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(vault, "MAX_FILE_BYTES", 0)
        assert _convert(data, tmp_path, "--dry-run") == 1
    assert "too large" in capsys.readouterr().out


def test_dry_run_is_refused_where_it_would_be_ignored(data, capsys):
    """`vault lock --dry-run` must not really lock."""
    assert cli.main(["vault", "lock", "--dry-run"]) == 1


def test_info_and_json(data, tmp_path, capsys):
    assert _convert(data, tmp_path, "--yes") == 0
    vault_id = vault.list_vaults()[0]["id"]
    (data / "new.txt").write_bytes(b"n")
    capsys.readouterr()

    assert cli.main(["vault", "info", "--vault-id", vault_id]) == 0
    text = capsys.readouterr().out
    assert "LOCKED (0/2 files present)" in text and "new.txt" in text

    assert cli.main(["vault", "info", "--vault-id", vault_id, "--json"]) == 0
    info = json.loads(capsys.readouterr().out)
    assert info["bytes"] == 6 and info["not_in_vault"] == ["new.txt"]

    assert cli.main(["vault", "status", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == [{
        "id": vault_id, "state": "LOCKED", "present": 0, "files": 2, "path": str(data)}]

    (tmp_path / "v" / "data" / "00000.enc").unlink()
    assert cli.main(["vault", "verify", "--json"]) == 6
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False and "missing ciphertext" in report["problems"][0]


def test_status_json(data, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(keystore, "find_key", lambda identity: None)
    assert _convert(data, tmp_path, "--yes") == 0
    capsys.readouterr()
    assert cli.main(["status", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["key_present"] is False and len(report["vaults"]) == 1


def test_errors_are_json_too(isolated_state, capsys):
    vault.CONFIG.write_text("{ broken", encoding="utf-8")
    assert cli.main(["vault", "status", "--json"]) == 9
    assert json.loads(capsys.readouterr().out)["code"] == 9


def test_update_command(data, tmp_path, capsys):
    _convert(data, tmp_path, "--yes")
    vault_id = vault.list_vaults()[0]["id"]
    vault.unlock(vault_id, passphrase="a long passphrase")
    (data / "a.txt").write_bytes(b"edited")
    assert cli.main(["vault", "update", "--vault-id", vault_id,
                     "--passphrase", "a long passphrase"]) == 0
    assert "updated: a.txt" in capsys.readouterr().out
    assert cli.main(["vault", "lock"]) == 0


def test_menu_update(data, tmp_path, monkeypatch, capsys):
    _convert(data, tmp_path, "--yes")
    vault_id = vault.list_vaults()[0]["id"]
    vault.unlock(vault_id, passphrase="a long passphrase")
    (data / "a.txt").write_bytes(b"edited")
    monkeypatch.setattr(tui, "pause", lambda: None)
    monkeypatch.setattr(tui, "key_drive", lambda: "X:\\")
    monkeypatch.setattr(tui, "ask", lambda prompt: "1")
    monkeypatch.setattr(tui.getpass, "getpass", lambda prompt: "a long passphrase")
    tui.do_update()
    assert "1 updated, 0 added" in capsys.readouterr().out
    assert len(vault.lock(vault_id)) == 2


def test_a_file_above_the_old_64_mb_limit(data, tmp_path):
    big = os.urandom(1024) * 1024 * 65
    (data / "big.bin").write_bytes(big)
    m = vault.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    vault.unlock(m["id"], passphrase="p")
    assert (data / "big.bin").read_bytes() == big


@pytest.mark.parametrize("names", [["a.txt", "A.txt"], ["sub", "SUB/x"], ["bad\udc80.txt"],
                                   ["nul"], ["sub/COM1.log"]])
def test_names_that_could_not_be_restored(tmp_path, names):
    if names == ["sub", "SUB/x"]:
        names = ["sub/x", "SUB/x"]
    with pytest.raises(ValueError):
        vault._check_names(tmp_path, names)


def test_unlock_never_overwrites_a_file_that_just_appeared(tmp_path):
    key = b"k" * 32
    src, enc, target = tmp_path / "s", tmp_path / "e", tmp_path / "t"
    src.write_bytes(b"vaulted")
    entry = fileops.encrypt_file(key, src, enc, "t", 100)
    target.write_bytes(b"just saved by the user")
    with pytest.raises(FileExistsError):
        fileops.restore_file(key, enc, entry, target, replace=False)
    assert target.read_bytes() == b"just saved by the user"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["e", "s", "t"]


@pytest.mark.parametrize("weak", ["short", "aaaaaaaaaa", "12345678", "Password123!",
                                  "qwertyuiop", "20261231"])
def test_weak_passphrases_are_noticed(weak):
    assert weakness(weak)


@pytest.mark.parametrize("fine", ["correct horse battery", "Tr0ub4dor&3", "394857203948571"])
def test_other_passphrases_are_not(fine):
    assert weakness(fine) == ""


class _Terminal(io.StringIO):
    def isatty(self):
        return True


def test_progress_is_shown_on_a_terminal_only(monkeypatch):
    monkeypatch.setattr(progress, "INTERVAL", 0)
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    with progress.shown() as show:
        assert show is None
    monkeypatch.setattr(sys, "stderr", _Terminal())
    with progress.shown() as show:
        show("Encrypting", 1, 2)
    assert "Encrypting: 1/2 files" in sys.stderr.getvalue()
    monkeypatch.setattr(sys, "stderr", None)  # the service runs without a console
    with progress.shown() as show:
        assert show is None


def test_output_survives_a_console_that_cannot_show_a_name(monkeypatch):
    out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(cli.vault, "status", lambda: ["\u65e5\u672c"])
    assert cli.main(["vault", "status"]) == 0
