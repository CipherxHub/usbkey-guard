import os
import shutil
import tempfile
import uuid

# Importing the package opens a log file under the state root, so the state and
# install roots must point at a temp folder BEFORE anything imports it. Without
# this, running the tests writes to the real %PROGRAMDATA%\usbkey of this PC.
_SANDBOX = tempfile.mkdtemp(prefix="usbkey-tests-")
os.environ["USBKEY_STATE"] = os.path.join(_SANDBOX, "state")
os.environ["USBKEY_INSTALL"] = os.path.join(_SANDBOX, "usbkey")

import pytest  # noqa: E402


def pytest_unconfigure(config):
    import logging
    for handler in list(logging.getLogger("usbkey").handlers):
        handler.close()
        logging.getLogger("usbkey").removeHandler(handler)
    shutil.rmtree(_SANDBOX, ignore_errors=True)


def _is_elevated() -> bool:
    import ctypes
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "elevated: changes real ACLs in a temp folder; needs Administrator")


def pytest_collection_modifyitems(config, items):
    if _is_elevated():
        return
    skip = pytest.mark.skip(reason="needs Administrator (reads SACLs, sets owners)")
    for item in items:
        if "elevated" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def private_mutexes(monkeypatch):
    """Never share a named mutex with an enforcer that is running on this PC."""
    import usbkey_guard.enforce as enforce

    tag = uuid.uuid4().hex
    monkeypatch.setattr(enforce, "MUTEX_NAME", "Local\\usbkey-test-" + tag)
    monkeypatch.setattr(enforce, "MONITOR_MUTEX_NAME", "Local\\usbkey-test-mon-" + tag)


@pytest.fixture
def isolated_state(tmp_path, monkeypatch):
    """Redirect all tool state to a temp dir; no real config/journal is touched."""
    import usbkey_guard.config as config
    import usbkey_guard.enforce as enforce
    import usbkey_guard.journal as journal
    import usbkey_guard.paths as paths
    import usbkey_guard.snapshot as snapshot
    import usbkey_guard.vault as vault

    monkeypatch.setattr(config, "STATE_ROOT", tmp_path / "state")
    monkeypatch.setattr(config, "INSTALL_ROOT", tmp_path / "install")
    monkeypatch.setattr(paths, "STATE_ROOT", tmp_path / "state")
    monkeypatch.setattr(vault, "CONFIG", tmp_path / "vaults.json")
    monkeypatch.setattr(vault, "BACKUP", tmp_path / "vault-backup")
    monkeypatch.setattr(journal, "WAL", tmp_path / "journal" / "wal.log")
    monkeypatch.setattr(journal, "STATE", tmp_path / "journal" / "state.json")
    monkeypatch.setattr(snapshot, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(enforce, "CONFIG", tmp_path / "config.json")
    return tmp_path
