r"""Two windows working on the same vault must not delete each other's files."""
import pytest

from usbkey_guard import vault


@pytest.fixture
def data(isolated_state, tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "_usb_material",
                        lambda: (b"s", {"volume_guid": "g", "serial": "1"}))
    folder = tmp_path / "data"
    folder.mkdir()
    (folder / "a.txt").write_bytes(b"one")
    return folder


def test_a_second_convert_into_the_same_folder(data, tmp_path, monkeypatch):
    other = tmp_path / "other"
    other.mkdir()
    (other / "x.txt").write_bytes(b"other data")
    done = []

    def passphrase_prompt():  # the first window finishes while this one waits
        done.append(vault.convert(str(other), str(tmp_path / "v"), passphrase="p", yes=True))
        return "p"

    monkeypatch.setattr(vault, "_new_passphrase", passphrase_prompt)
    with pytest.raises(OSError):
        vault.convert(str(data), str(tmp_path / "v"), yes=True)
    assert (data / "a.txt").exists()
    assert vault.verify() == []
    vault.unlock(done[0]["id"], passphrase="p")
    assert (other / "x.txt").read_bytes() == b"other data"


@pytest.mark.parametrize("stage", ["Encrypting", "Verifying"])
def test_two_updates_at_once(data, tmp_path, stage):
    m = vault.convert(str(data), str(tmp_path / "v"), passphrase="p", yes=True)
    vault.unlock(m["id"], passphrase="p")
    (data / "a.txt").write_bytes(b"edited")
    started = []

    def other_window(name, done, total):
        if name == stage and not started:
            started.append(1)
            try:
                vault.update(m["id"], passphrase="p")
            except OSError:
                pass

    try:
        vault.update(m["id"], passphrase="p", progress=other_window)
    except (OSError, RuntimeError):
        pass
    assert vault.verify() == []
    vault.lock(m["id"])
    vault.unlock(m["id"], passphrase="p")
    assert (data / "a.txt").read_bytes() == b"edited"
