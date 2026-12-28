"""The test run itself must stay away from the state of an installed copy."""
import os
import tempfile
from pathlib import Path

from usbkey_guard import config, enforce, log


def _in_temp(path) -> bool:
    return Path(path).resolve().is_relative_to(Path(tempfile.gettempdir()).resolve())


def test_state_and_install_roots_are_temporary():
    assert _in_temp(config.STATE_ROOT)
    assert _in_temp(config.INSTALL_ROOT)
    real = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "usbkey"
    assert Path(config.STATE_ROOT) != real


def test_the_log_file_is_temporary():
    assert _in_temp(log._LOG_FILE)


def test_mutex_names_are_private():
    assert not enforce.MUTEX_NAME.startswith("Global")
    assert not enforce.MONITOR_MUTEX_NAME.startswith("Global")
