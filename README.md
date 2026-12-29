# usbkey-guard

**Your private files stay encrypted unless your USB stick is plugged in and you type your passphrase.**

[![PyPI](https://img.shields.io/pypi/v/usbkey-guard)](https://pypi.org/project/usbkey-guard/)
[![CI](https://github.com/CipherxHub/usbkey-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/CipherxHub/usbkey-guard/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Windows](https://img.shields.io/badge/platform-Windows-0078D4)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Folder permissions don't stop an administrator. Encryption does: without the stick **and** the passphrase, the files are unreadable bytes, even on another computer.

## Quick start

```powershell
pip install -U usbkey-guard
python -m usbkey_guard
```

The menu takes you through the rest:

1. Approve the Administrator step, once per PC. It adds a Start menu entry and the background service that locks folders again when the stick is pulled.
2. Choose and enroll a USB drive.
3. Choose a file or folder to encrypt.
4. Set a passphrase.
5. Later, unlock with the stick and the passphrase.
6. After editing, save the changes into the vault (option 12), then lock.

More detail: [INSTALL.md](INSTALL.md) · [QUICKSTART.md](QUICKSTART.md) · [LIMITATIONS.md](LIMITATIONS.md)

## How it works

```
passphrase + secret on the stick + stick's serial number
                      │  scrypt
                      ▼
               encryption key ──▶ AES-GCM ──▶ encrypted vault
```

- **Nothing is removed until it's safe.** Encrypted files are written and verified before the originals go.
- **Your edits win.** Locking keeps any file that changed since you unlocked it, and tells you. `vault update` puts the new version into the vault.
- **The last good copy stays.** Locking also keeps a file if its encrypted copy is missing or damaged.
- **Crashes are expected.** Files are finished and checked before they replace anything, so an interrupted run leaves the old state or the new one. Changes to folder permissions are journaled first.
- **It refuses to guess.** System folders, drive roots and suspicious vault files are rejected before anything is written.

## What it protects against

| Situation | Protected? |
|---|---|
| Someone opens your files without the stick | Yes |
| An administrator reads the files while they're locked | Yes, they only get encrypted data |
| Someone copies the encrypted folder to another PC | Yes |
| Malware or a keylogger while the folder is unlocked | **No** |
| Someone who has your stick and your passphrase | **No** |

Locking again when the stick is pulled needs the background service. Without it, an unlocked folder stays readable until you lock it yourself. [LIMITATIONS.md](LIMITATIONS.md) has the full list.

## Command line

If `usbkey` isn't on your `PATH`, use `python -m usbkey_guard` with the same arguments.

```powershell
usbkey status
usbkey vault convert --work-dir D:\Private --vault-dir D:\Private.vault --dry-run   # only check
usbkey vault convert --work-dir D:\Private --vault-dir D:\Private.vault --yes
usbkey vault unlock --vault-id <id>            # asks for the passphrase, doesn't show it
usbkey vault update --vault-id <id>            # put edited and new files into the vault
usbkey vault lock
usbkey vault info --vault-id <id>              # size, folders, files that aren't in the vault
usbkey vault verify
usbkey vault remove --vault-id <id> --yes      # decrypt for good, stop protecting
usbkey export-recovery D:\Recovery
```

**Using the same stick on a second PC**

```powershell
usbkey enroll --drive E:\ --use-existing       # never writes to the stick
usbkey vault attach --vault-dir D:\Private.vault --work-dir C:\Users\me\Private
```

> [!WARNING]
> Enrolling with `OVERWRITE` or `--replace` creates a new secret, and vaults made with the old one can't be opened with it. The old key is first saved to `%PROGRAMDATA%\usbkey\keystore-backup` on that PC.

For scripts, `--passphrase-stdin` reads one line from standard input. Avoid `--passphrase`: other users on the PC can see it in the process list. `status`, `verify`, `vault status`, `vault verify` and `vault info` accept `--json`; `verify` exits with 6 when it finds a problem.

## Remove it

Menu option 11 removes the tool in one step. It refuses while a vault is still registered, so you can't lock yourself out of your own files.

## License

[MIT](LICENSE)
