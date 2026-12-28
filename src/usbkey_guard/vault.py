r"""AES-GCM encrypted vault. Admin-proof: without the USB + passphrase the
files on disk are ciphertext, so permissions are irrelevant.

Safety ordering is strict:
  1. encrypt every file, fsync the ciphertext and the manifest to disk
  2. verify by decrypting each ciphertext from disk and comparing hashes
  3. register the vault, then remove plaintext originals that still match

A failure before step 3 removes the new vault folder again and leaves the
originals alone.

Unlocking is all-or-nothing: every ciphertext is verified before a single byte
of plaintext is written, and an existing file that differs from the vault is
never overwritten without an explicit force.

Locking likewise refuses to delete any plaintext file whose hash has changed
since unlock, so edited work is never destroyed, or whose ciphertext is missing
or damaged, because the plaintext is then the only good copy. `update` puts
edited and new files into the vault.

Removing protection (release) decrypts the vault for good: it verifies every
file onto disk first and only then drops the registration and the ciphertext,
so it can never leave the encrypted copy as the only copy of your data.
"""
import getpass
import hashlib
import json
import ntpath
import os
import re
import stat
import sys
import time
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidTag

from . import fileops, keystore, paths, statewrite
from .passphrase import weakness
from .errors import ConfigCorrupt
from .log import get_log

_log = get_log("vault")
CONFIG = paths.STATE_ROOT / "vaults.json"
BACKUP = paths.STATE_ROOT / "vault-backup"
NONCE_LEN = fileops.NONCE_LEN
# Each file is one AES-GCM message. Versions up to 1.0.15 read a whole file into
# memory, so this stays at a size they can still open.
MAX_FILE_BYTES = 1024 * 1024 * 1024
_REPARSE = stat.FILE_ATTRIBUTE_REPARSE_POINT
_DEVICE_NAMES = {"con", "prn", "aux", "nul", "conin$", "conout$"}
_DEVICE_RE = re.compile(r"^(com|lpt)[1-9]$")
_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")  # it becomes a folder name
_ENC_RE = re.compile(r"(\d+)\.enc")
_LEFTOVER_RE = re.compile(r"~uk[0-9a-f]{4}\.tmp")  # see fileops.restore_file

# progress(stage, files done, files in total)
Progress = Callable[[str, int, int], None]

# Manifests written before 1.0.2 have no "kdf" key and used n=2**14.
KDF_DEFAULT = {"n": 2 ** 14, "r": 8, "p": 1}
KDF_NEW = {"n": 2 ** 16, "r": 8, "p": 1}


# --------------------------------------------------------------------------
# durable, atomic state writes
# --------------------------------------------------------------------------
def _write_bytes_durable(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Write and fsync before returning, so a power cut cannot lose the file."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags, mode)
    try:
        fileops.write_all(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_json_durable(path: Path, payload: dict[str, Any]) -> None:
    _write_bytes_durable(
        Path(path), json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
    )


def _corrupt_message(path: Path, exc: Any) -> str:
    saved = statewrite.keep_corrupt_copy(path)
    tail = f" A copy was saved to {saved}." if saved else ""
    return (
        f"state file is corrupt: {path} ({exc}).{tail} "
        "Nothing was deleted. Restore a good copy, or re-register your encrypted "
        "folders with: usbkey vault attach <vault folder>"
    )


def _read_config() -> dict[str, Any]:
    paths.ensure_state_tree()
    if not CONFIG.exists():
        return {"vaults": []}
    try:
        cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigCorrupt(_corrupt_message(CONFIG, exc)) from exc
    if not isinstance(cfg, dict) or not isinstance(cfg.get("vaults"), list):
        raise ConfigCorrupt(_corrupt_message(CONFIG, "unexpected structure"))
    return cfg


def _write_config(cfg: dict[str, Any]) -> None:
    statewrite.save(CONFIG, cfg, _write_json_durable)


def _is_reparse(path: Path) -> bool:
    try:
        return bool(os.lstat(str(path)).st_file_attributes & _REPARSE)
    except (OSError, AttributeError):
        return False


def _reparse_below(root: Path, target: Path) -> bool:
    """True if any component strictly below `root` is a link/junction."""
    try:
        parts = target.relative_to(root).parts
    except ValueError:
        return True
    current = root
    for part in parts:
        current = current / part
        if _is_reparse(current):
            return True
    return False


def _is_device(part: str) -> bool:
    """Win32 reserved device names resolve to devices even inside a folder."""
    stem = part.split(".")[0].strip().lower()
    return stem in _DEVICE_NAMES or bool(_DEVICE_RE.match(stem))


def _safe_join(work: Path, rel: str) -> Path:
    """Resolve a manifest-relative path, refusing traversal and absolute paths."""
    cleaned = ntpath.normpath(rel)
    if ntpath.isabs(cleaned) or ntpath.splitdrive(cleaned)[0]:
        raise RuntimeError("unsafe absolute path in vault manifest: " + rel)
    if cleaned == ".." or cleaned.startswith(".." + os.sep) or cleaned.startswith("../"):
        raise RuntimeError("path escapes the work folder in vault manifest: " + rel)
    for part in Path(cleaned).parts:
        if _is_device(part):
            raise RuntimeError("reserved device name in vault manifest: " + rel)
    target = work / Path(cleaned)
    if not paths.is_under(str(target), str(work)):
        raise RuntimeError("path escapes the work folder in vault manifest: " + rel)
    return target


# --------------------------------------------------------------------------
# USB material
# --------------------------------------------------------------------------
def _identity() -> dict[str, str]:
    from . import enforce
    return enforce.load_config().get("identity") or {}


def _usb_material() -> tuple[bytes, dict[str, str]]:
    ident = dict(_identity())
    drive = keystore.find_key(ident)
    if not drive:
        raise PermissionError("USB key not present")
    try:
        payload = json.loads((Path(drive) / "key.dat").read_text(encoding="utf-8"))
        # The GUID stored in key.dat is the one the enrolling PC reported. A
        # vault made before 1.0.11 was derived with it, so keep it as a
        # fallback: the config identity is this PC's GUID, which differs.
        ident["key_guid"] = str(payload.get("volume_guid", ""))
        return payload["secret"].encode(), ident
    except (OSError, ValueError, KeyError) as exc:
        raise PermissionError("USB key unreadable; re-insert it and retry") from exc


# New manifests record this marker. Vaults without it were derived with the
# volume GUID and need the legacy material (see _candidate_keys).
KDF_BIND = "v2"


def _kdf_material(passphrase: str, secret: bytes, ident: dict[str, str],
                  bind: str | None, guid: str | None = None) -> bytes:
    if bind == KDF_BIND:
        # Passphrase + the stick's random secret + its on-disk serial. No GUID,
        # so the same vault opens on every PC the stick is verified on.
        return (passphrase.encode("utf-8") + b"|" + secret + b"|"
                + ident["serial"].encode())
    if guid is None:
        guid = ident.get("volume_guid", "")
    return (passphrase.encode("utf-8") + b"|" + secret + b"|"
            + guid.encode() + b"|" + ident["serial"].encode())


def _derive(passphrase: str, secret: bytes, ident: dict[str, str], salt: bytes,
            params: dict[str, Any] | None, bind: str | None = None,
            guid: str | None = None) -> bytes:
    material = _kdf_material(passphrase, secret, ident, bind, guid)
    n, r, p = _kdf_params(params)
    return hashlib.scrypt(
        material, salt=salt, n=n, r=r, p=p, dklen=32,
        maxmem=1024 * 1024 * 1024,  # a ceiling, not an allocation
    )


def derive_key(passphrase: str, salt: bytes,
               params: dict[str, Any] | None = None,
               bind: str | None = None) -> bytes:
    """Derive the vault key. `params` comes from the manifest so old vaults keep
    working with their original cost; new vaults use the stronger default."""
    secret, ident = _usb_material()
    return _derive(passphrase, secret, ident, salt, params, bind)


def _candidate_keys(passphrase: str, manifest: dict[str, Any]) -> list[bytes]:
    """Every key a manifest could have been made with, newest scheme first."""
    secret, ident = _usb_material()
    salt = bytes.fromhex(manifest["salt"])
    params = manifest.get("kdf")
    if manifest.get("bind") == KDF_BIND:
        return [_derive(passphrase, secret, ident, salt, params, KDF_BIND)]
    guids = [ident.get("volume_guid", "")]
    stored = ident.get("key_guid", "")
    if stored and stored not in guids:
        guids.append(stored)
    return [_derive(passphrase, secret, ident, salt, params, None, guid)
            for guid in guids]


def _kdf_params(params: dict[str, Any] | None) -> tuple[int, int, int]:
    """Clamp manifest-supplied cost parameters so a hostile manifest cannot
    turn an unlock into an out-of-memory denial of service."""
    source = params or KDF_DEFAULT
    try:
        n = int(source.get("n", KDF_DEFAULT["n"]))
        r = int(source.get("r", KDF_DEFAULT["r"]))
        p = int(source.get("p", KDF_DEFAULT["p"]))
    except (TypeError, ValueError, AttributeError):
        return KDF_DEFAULT["n"], KDF_DEFAULT["r"], KDF_DEFAULT["p"]
    n = max(2 ** 14, min(n, 2 ** 20))
    r = max(8, min(r, 32))
    p = max(1, min(p, 4))
    return n, r, p


def _prompt() -> str:
    return getpass.getpass("Vault passphrase: ")


def _new_passphrase() -> str:
    """Asked for twice: after a typo nobody could ever open the vault."""
    first = getpass.getpass("New passphrase: ")
    if not first:
        raise ValueError("the passphrase is empty; nothing was changed")
    if weak := weakness(first):
        print(f"Warning: this passphrase is easy to guess: {weak}.\n"
              "Repeat it to use it anyway, or press Enter to stop.", file=sys.stderr)
    if getpass.getpass("Confirm passphrase: ") != first:
        raise ValueError("the passphrases do not match; nothing was changed")
    return first


# --------------------------------------------------------------------------
# manifest helpers
# --------------------------------------------------------------------------
def _vault_config(vault_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    cfg = _read_config()
    for v in cfg["vaults"]:
        if v.get("id") == vault_id:
            return cfg, v
    raise ValueError(
        "unknown vault: " + str(vault_id)
        + ". Run `usbkey vault status` to list registered vaults."
    )


def _validate_manifest(m: Any) -> dict[str, Any]:
    if not isinstance(m, dict):
        raise ValueError("vault manifest is not an object")
    if not isinstance(m.get("files"), list):
        raise ValueError("vault manifest has no file list")
    work = m.get("work_dir")
    if not isinstance(work, str) or not ntpath.isabs(work):
        raise ValueError("vault manifest has an invalid work_dir")
    if not isinstance(m.get("salt"), str):
        raise ValueError("vault manifest has an invalid salt")
    if not isinstance(m.get("id"), str) or not m["id"]:
        raise ValueError("vault manifest has no id")
    if not _ID_RE.fullmatch(m["id"]):
        raise ValueError("vault manifest has an invalid id")
    return m


def _backup_hint(v: dict[str, Any]) -> str:
    vid = v.get("id")
    if isinstance(vid, str) and _ID_RE.fullmatch(vid):
        saved = BACKUP / vid / "manifest.json"
        if saved.is_file():
            return f". A copy is in {saved}"
    return ""


def _manifest(v: dict[str, Any]) -> dict[str, Any]:
    p = Path(v["vault_dir"]) / "manifest.json"
    try:
        raw = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read vault manifest {p}: {exc}{_backup_hint(v)}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"vault manifest is not valid JSON: {p}: {exc}{_backup_hint(v)}") from exc
    return _validate_manifest(data)


def _enc_path(v: dict[str, Any], name: str) -> Path:
    if not name or ntpath.basename(name) != name or _is_device(name):
        raise RuntimeError("invalid ciphertext name in manifest: " + str(name))
    return Path(v["vault_dir"]) / "data" / name


def _vault_id(source: Path, vault: Path) -> str:
    """Stable per (source, vault) pair, so re-converting cannot shadow a vault."""
    material = paths.norm(source) + "\x00" + paths.norm(vault)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


def _some(names: list[str], limit: int = 5) -> str:
    more = "" if len(names) <= limit else f" (+{len(names) - limit} more)"
    return ", ".join(names[:limit]) + more


def _stage(progress: Progress | None, name: str) -> Callable[[int, int], None] | None:
    if progress is None:
        return None
    return lambda done, total: progress(name, done, total)


def _collect(target: Path) -> tuple[list[tuple[Path, str, int]], list[str]]:
    """Every file as (path, relative name, size), plus every subdirectory.

    Anything that cannot be encrypted raises: skipping it would leave it readable
    while the user believes the whole folder is protected.
    """
    if target.is_file():
        if _is_reparse(target):
            raise ValueError("refusing to encrypt a link: " + str(target))
        return [(target, target.name, target.stat().st_size)], []
    files: list[tuple[Path, str, int]] = []
    dirs: list[str] = []
    stack = [(target, "")]
    while stack:
        folder, prefix = stack.pop()
        with os.scandir(folder) as entries:
            for entry in entries:
                path, rel = folder / entry.name, prefix + entry.name
                if entry.name != entry.name.rstrip(" ."):
                    raise ValueError(
                        "Windows cannot open a name that ends in a dot or space; "
                        "rename it first: " + str(path))
                info = entry.stat(follow_symlinks=False)
                if info.st_file_attributes & _REPARSE:
                    raise ValueError(
                        "reparse point inside the folder; refusing to follow it: " + str(path))
                if stat.S_ISDIR(info.st_mode):
                    dirs.append(rel)
                    stack.append((path, rel + "/"))
                elif path.is_file():
                    files.append((path, rel, info.st_size))
                else:
                    raise ValueError("cannot open this file, so it would stay "
                                     "unencrypted: " + str(path))
    return sorted(files, key=lambda f: f[1]), sorted(dirs)


def _check_names(work: Path, rels: list[str]) -> None:
    """Refuse names that unlock would reject later, after the originals are gone."""
    seen: dict[str, str] = {}
    for rel in rels:
        try:
            rel.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("not a valid Unicode name; rename it first: "
                             + ascii(rel)) from exc
        try:
            _safe_join(work, rel)
        except RuntimeError as exc:
            raise ValueError("this name cannot be restored later; rename it first: "
                             + rel) from exc
        other = seen.setdefault(os.path.normcase(rel), rel)
        if other != rel:
            raise ValueError("these names differ only in upper and lower case, and "
                             f"only one could be restored: {other}, {rel}")


def _check_contents(files: list[tuple[Path, str, int]], folders: list[Path],
                    drop_streams: bool) -> None:
    for path, _, size in files:
        if size > MAX_FILE_BYTES:
            raise ValueError("file too large for this vault format: " + str(path))
    if drop_streams:
        return
    found = fileops.each(fileops.extra_streams, [f[0] for f in files] + folders)
    names = [f"{path}:{name}" for path, streams in
             zip([f[0] for f in files] + folders, found) for name in streams]
    if names:
        raise ValueError(
            "alternate data streams would be lost: " + _some(names)
            + ". Copy them out first, or pass --drop-streams if you don't need them")


def _source_file(v: dict[str, Any], m: dict[str, Any]) -> str | None:
    """Set when the vault holds one file; its folder then has unrelated files."""
    return m.get("source_file") or v.get("source_file")


def _untracked(v: dict[str, Any], m: dict[str, Any]) -> list[str]:
    """Files in the work folder that the vault does not hold. Never raises."""
    if _source_file(v, m):
        return []
    known = {os.path.normcase(e["rel"]) for e in m["files"]}
    found: list[str] = []
    stack = [(str(v["work_dir"]), "")]
    while stack:
        folder, prefix = stack.pop()
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    rel = prefix + entry.name
                    if entry.stat(follow_symlinks=False).st_file_attributes & _REPARSE:
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        stack.append((entry.path, rel + "/"))
                    elif os.path.normcase(rel) not in known:
                        found.append(rel)
        except OSError:
            continue
    return sorted(found)


def _is_vaulted_version(path: Path, entry: dict[str, Any]) -> bool:
    try:
        return fileops.same_content(path, entry)
    except OSError:
        return False


def _ciphertext_ok(v: dict[str, Any], entry: dict[str, Any]) -> bool:
    try:
        return fileops.hash_file(_enc_path(v, entry["enc"])) == entry["enc_sha256"]
    except OSError:
        return False


def _write_backup(m: dict[str, Any]) -> None:
    folder = BACKUP / m["id"]
    folder.mkdir(parents=True, exist_ok=True)
    statewrite.save(folder / "manifest.json", m, _write_json_durable)


def _drop_backup(vault_id: str) -> None:
    try:
        folder = BACKUP / vault_id
        if folder.is_dir():
            for f in folder.iterdir():
                if f.is_file():
                    f.unlink()
            folder.rmdir()
    except OSError:
        pass


# --------------------------------------------------------------------------
# operations
# --------------------------------------------------------------------------
def plan_convert(work_dir: str, vault_dir: str,
                 drop_streams: bool = False) -> dict[str, Any]:
    """Everything `convert` checks before it writes. Encrypts and deletes nothing."""
    target = Path(os.path.abspath(str(work_dir)))
    vault = Path(os.path.abspath(str(vault_dir)))
    if not target.exists():
        raise ValueError("path does not exist: " + str(target))
    paths.safe_vault_source(str(target))
    paths.safe_vault_dest(str(vault), str(target), target.is_dir())
    if vault.exists():
        # An empty folder is a valid destination; a populated one is never touched.
        if not (vault.is_dir() and not any(vault.iterdir())):
            raise ValueError("vault path exists and is not empty: " + str(vault))

    vid = _vault_id(target, vault)
    for v in _read_config()["vaults"]:  # fail early if the state is corrupt
        if v.get("id") == vid:
            raise ValueError(
                "a vault for this source already exists (id " + vid + "). "
                "Use `usbkey vault status`, or choose a different vault folder."
            )
        if target.is_dir() and v.get("vault_dir") and paths.is_under(v["vault_dir"], target):
            raise ValueError(
                "this folder contains the encrypted copy of vault " + str(v.get("id"))
                + "; move it out or stop protecting that vault first")

    single = target.is_file()
    work = target.parent if single else target
    files, dirs = _collect(target)
    _check_names(work, [rel for _, rel, _ in files] + dirs)
    _check_contents(files, [work / d for d in dirs] + ([] if single else [work]),
                    drop_streams)
    fileops.require_space(vault, fileops.on_disk(size for _, _, size in files))
    return {"id": vid, "target": target, "work": work, "vault": vault,
            "source_file": str(target) if single else None,
            "files": files, "dirs": dirs, "bytes": sum(f[2] for f in files)}


def _discard_ciphertext(data: Path, names: list[str]) -> None:
    for name in names:
        fileops.discard(data / name)


def _discard_new_vault(vault: Path, names: list[str], existed: bool) -> None:
    """Undo a convert that failed before it was registered. The originals are
    untouched at that point, and only files made by this run are removed."""
    _discard_ciphertext(vault / "data", names)
    fileops.discard(vault / "manifest.json")
    for folder in (vault / "data", None if existed else vault):
        try:
            if folder is not None:
                os.rmdir(folder)  # refuses a folder that is not empty
        except OSError:
            pass


def convert(work_dir: str, vault_dir: str, passphrase: str | None = None,
            yes: bool = False, drop_streams: bool = False,
            progress: Progress | None = None) -> dict[str, Any]:
    """Encrypt a plaintext folder into the vault and verify before removing plaintext."""
    plan = plan_convert(work_dir, vault_dir, drop_streams)
    if not yes:
        raise PermissionError("pass --yes to confirm conversion")
    vid, work, vault, files = plan["id"], plan["work"], plan["vault"], plan["files"]

    salt = os.urandom(16)
    key = derive_key(passphrase or _new_passphrase(), salt, KDF_NEW, KDF_BIND)
    data = vault / "data"
    names = [f"{i:05d}.enc" for i in range(len(files))]
    existed, registered = vault.exists(), False
    vault.mkdir(parents=True, exist_ok=True)
    # Creating this folder claims the vault. It fails if another window got here
    # first, and then nothing below may run: the cleanup would hit its files.
    data.mkdir()
    try:
        entries = fileops.each(
            lambda job: fileops.encrypt_file(key, job[0][0], data / job[1], job[0][1],
                                             MAX_FILE_BYTES),
            list(zip(files, names)), _stage(progress, "Encrypting"))
        manifest: dict[str, Any] = {
            "v": 1,
            "id": vid,
            "work_dir": str(work),
            "vault_dir": str(vault),
            "salt": salt.hex(),
            "kdf": dict(KDF_NEW),
            "bind": KDF_BIND,
            "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "source_file": plan["source_file"],
            "dirs": plan["dirs"],
            "files": entries,
        }
        _write_json_durable(vault / "manifest.json", manifest)
        _verify_new(key, {"id": vid, "vault_dir": str(vault)}, manifest, entries, progress)
        _write_backup(manifest)

        # Register BEFORE deleting plaintext: a crash from here on leaves both
        # copies present and the vault already known, which is the safe direction.
        # Read the list again: another window may have changed it meanwhile.
        cfg = _read_config()
        cfg["vaults"].append({
            "id": vid, "work_dir": str(work), "vault_dir": str(vault),
            "source_file": plan["source_file"],
        })
        _write_config(cfg)
        registered = True
    except BaseException:
        if not registered:
            _discard_new_vault(vault, names, existed)
            _drop_backup(vid)
        raise

    kept: list[str] = []
    done = _stage(progress, "Removing originals")
    for i, entry in enumerate(entries, 1):
        plain = _safe_join(work, entry["rel"])
        if not _is_reparse(plain):
            outcome = fileops.delete_if_unchanged(plain, entry)
            if outcome in ("changed", "busy"):
                kept.append(entry["rel"])
                _log.warning("plaintext kept after conversion (%s): %s", outcome, plain)
        if done:
            done(i, len(entries))

    _log.info("converted %s to vault %s (%d files, %d kept)",
              work, vault, len(files), len(kept))
    result = dict(manifest)
    result["kept"] = kept
    return result


def _verify_new(key: bytes, v: dict[str, Any], m: dict[str, Any],
                entries: list[dict[str, Any]], progress: Progress | None) -> None:
    """Read the manifest and new ciphertext back from disk and decrypt it all."""
    if _manifest(v) != m:
        raise RuntimeError("the vault manifest did not read back correctly")
    fileops.each(lambda e: fileops.decrypt_file(key, _enc_path(v, e["enc"]), e),
                 entries, _stage(progress, "Verifying"))


def _working_key(keys: list[bytes], m: dict[str, Any], v: dict[str, Any]) -> bytes:
    """Pick the key that actually authenticates this vault, writing nothing."""
    if not m["files"]:
        return keys[0]
    # The smallest file answers the question fastest.
    entry = min(m["files"], key=lambda e: e["size"] if isinstance(e.get("size"), int) else 0)
    for key in keys:
        try:
            fileops.decrypt_file(key, _enc_path(v, entry["enc"]), entry)
        except InvalidTag:
            continue
        return key
    raise RuntimeError(
        "wrong passphrase, or this is not the USB key that created the vault"
    )


def _work_folder(v: dict[str, Any]) -> Path:
    paths.safe_vault_workdir(v["work_dir"])
    work = Path(v["work_dir"])
    if _is_reparse(work):
        raise RuntimeError("work folder has been replaced by a link: " + str(work))
    return work


def unlock(vault_id: str, passphrase: str | None = None, force: bool = False,
           progress: Progress | None = None) -> list[str]:
    """Restore every file, or nothing at all if any ciphertext fails."""
    _, v = _vault_config(vault_id)
    m = _manifest(v)
    work = _work_folder(v)
    targets = [(entry, _safe_join(work, entry["rel"])) for entry in m["files"]]
    key = _working_key(_candidate_keys(passphrase or _prompt(), m), m, v)

    # Pass 1: verify every ciphertext and GCM tag before writing one byte.
    fileops.each(lambda e: fileops.decrypt_file(key, _enc_path(v, e["enc"]), e),
                 m["files"], _stage(progress, "Verifying"))

    # Pass 2: refuse to clobber work that is not already the vaulted version.
    for _, target in targets:
        if _reparse_below(work, target):
            raise RuntimeError("refusing to write through a link: " + str(target))

    def look(job: tuple[dict[str, Any], Path]) -> str:
        entry, target = job
        if not target.exists():
            return "absent"
        if not target.is_file():
            # A directory (or device) is never safe to overwrite, even with force.
            return "blocked"
        return "same" if fileops.same_content(target, entry) else "differs"

    found = fileops.each(look, targets)
    blocked = [str(t) + " (not a regular file)"
               for (_, t), state in zip(targets, found) if state == "blocked"]
    conflicts = [str(t) for (_, t), state in zip(targets, found) if state == "differs"]
    if blocked:
        raise RuntimeError("refusing to replace non-file entries: " + _some(blocked))
    if conflicts and not force:
        raise RuntimeError(
            "refusing to overwrite files that differ from the vault: " + _some(conflicts)
            + ". Copy them aside, or use force if you are sure."
        )
    todo = [(entry, target, state == "differs")
            for (entry, target), state in zip(targets, found) if state != "same"]
    fileops.require_space(work, fileops.on_disk(e.get("size") or 0 for e, _, _ in todo))

    for rel in m.get("dirs", []):
        folder = _safe_join(work, rel)
        if _reparse_below(work, folder):
            raise RuntimeError("refusing to create a folder through a link: " + str(folder))
        folder.mkdir(parents=True, exist_ok=True)
    for parent in {target.parent for _, target, _ in todo}:
        parent.mkdir(parents=True, exist_ok=True)

    fileops.each(
        lambda job: fileops.restore_file(key, _enc_path(v, job[0]["enc"]), job[0],
                                         job[1], replace=job[2]),
        todo, _stage(progress, "Restoring"))
    _log.info("unlocked vault %s (%d files)", vault_id, len(targets))
    return [entry["rel"] for entry in m["files"]]


def update(vault_id: str, passphrase: str | None = None, drop_streams: bool = False,
           progress: Progress | None = None) -> dict[str, Any]:
    """Put edited and new files from the work folder into the vault.

    New ciphertext goes next to the old under a new name. The manifest is
    swapped in one step after everything is verified, and only then is the old
    ciphertext removed, so an interruption leaves either the old or the new
    version complete. The plaintext is not touched. A file that is missing from
    the folder stays in the vault: missing usually means locked, not deleted.
    """
    _, v = _vault_config(vault_id)
    m = _manifest(v)
    work = _work_folder(v)
    known = {os.path.normcase(e["rel"]): e for e in m["files"]}

    if _source_file(v, m):
        files, dirs = [], []
        for entry in m["files"]:
            path = _safe_join(work, entry["rel"])
            if path.is_file() and not _is_reparse(path):
                files.append((path, entry["rel"], path.stat().st_size))
    elif work.is_dir():
        files, dirs = _collect(work)
        files = [f for f in files if not _LEFTOVER_RE.fullmatch(f[0].name)]
    else:
        files, dirs = [], []

    def differs(item: tuple[Path, str, int]) -> bool:
        entry = known.get(os.path.normcase(item[1]))
        return entry is None or not fileops.same_content(item[0], entry)

    changed = [f for f, new in zip(files, fileops.each(differs, files)) if new]
    known_dirs = {os.path.normcase(d) for d in m.get("dirs", [])}
    new_dirs = [d for d in dirs if os.path.normcase(d) not in known_dirs]
    present = {os.path.normcase(rel) for _, rel, _ in files}
    result: dict[str, Any] = {
        "id": m["id"],
        "updated": [rel for _, rel, _ in changed if os.path.normcase(rel) in known],
        "added": [rel for _, rel, _ in changed if os.path.normcase(rel) not in known],
        "not_in_folder": [e["rel"] for e in m["files"]
                          if os.path.normcase(e["rel"]) not in present],
    }
    if not changed and not new_dirs:
        return result
    if not m["files"]:
        raise ValueError(
            "this vault is empty, so the passphrase cannot be checked against it; "
            "remove it and encrypt the folder again")
    _check_names(work, [rel for _, rel, _ in files] + dirs)
    _check_contents(changed, [work / d for d in new_dirs], drop_streams)
    vault_dir = Path(v["vault_dir"])
    fileops.require_space(vault_dir, fileops.on_disk(size for _, _, size in changed))
    key = _working_key(_candidate_keys(passphrase or _prompt(), m), m, v)

    data = vault_dir / "data"
    used = [e["enc"] for e in m["files"]] + [p.name for p in data.iterdir()]
    first = 1 + max(int(match[1]) for name in used if (match := _ENC_RE.fullmatch(name))
                    ) if any(map(_ENC_RE.fullmatch, used)) else 0
    names = [f"{first + i:05d}.enc" for i in range(len(changed))]
    jobs = []
    for (path, rel, _), name in zip(changed, names):
        old = known.get(os.path.normcase(rel))
        jobs.append((path, name, old["rel"] if old else rel))
    manifest_path = vault_dir / "manifest.json"
    swapped = False
    made: list[str] = []  # only these may be cleaned up; see encrypt_file

    def encrypt(job: tuple[Path, str, str]) -> dict[str, Any]:
        path, name, rel = job
        entry = fileops.encrypt_file(key, path, data / name, rel, MAX_FILE_BYTES)
        made.append(name)
        return entry

    try:
        entries = fileops.each(encrypt, jobs, _stage(progress, "Encrypting"))
        fileops.each(lambda e: fileops.decrypt_file(key, _enc_path(v, e["enc"]), e),
                     entries, _stage(progress, "Verifying"))
        fresh = {os.path.normcase(e["rel"]): e for e in entries}
        replaced = [e for e in m["files"] if os.path.normcase(e["rel"]) in fresh]
        new_manifest = dict(m)
        new_manifest["files"] = (
            [fresh.get(os.path.normcase(e["rel"]), e) for e in m["files"]]
            + [e for e in entries if os.path.normcase(e["rel"]) not in known])
        new_manifest["dirs"] = sorted(m.get("dirs", []) + new_dirs)
        if _manifest(v) != m:
            raise RuntimeError("another window changed this vault meanwhile; "
                               "nothing was changed, run the update again")
        tmp = vault_dir / "manifest.json.tmp"
        try:
            _write_json_durable(tmp, new_manifest)
            os.replace(tmp, manifest_path)
        except BaseException:
            fileops.discard(tmp)
            raise
        swapped = True
    except BaseException:
        if not swapped:
            _discard_ciphertext(data, made)
        raise

    if _manifest(v) != new_manifest:
        raise RuntimeError("the vault manifest did not read back correctly; "
                           "the previous ciphertext was kept")
    try:
        _write_backup(new_manifest)
    except Exception as exc:
        # The old backup copy still points at the old ciphertext, so keep both.
        _log.warning("could not refresh the manifest backup: %s", exc)
    else:
        _discard_ciphertext(data, [e["enc"] for e in replaced])
    _log.info("updated vault %s (%d changed, %d added)", vault_id,
              len(result["updated"]), len(result["added"]))
    return result


def lock(vault_id: str) -> list[str]:
    """Remove plaintext, but only when it still matches the verified ciphertext."""
    _, v = _vault_config(vault_id)
    m = _manifest(v)
    work = _work_folder(v)
    removed: list[str] = []
    kept: dict[str, list[str]] = {"changed": [], "busy": [], "unsafe": []}
    for entry in m["files"]:
        target = _safe_join(work, entry["rel"])
        if not target.is_file() or _is_reparse(target):
            continue
        outcome = fileops.delete_if_unchanged(
            target, entry, still_safe=lambda: _ciphertext_ok(v, entry))
        if outcome == "removed":
            removed.append(entry["rel"])
        elif outcome != "gone":
            _log.error("refusing to delete (%s): %s", outcome, target)
            kept[outcome].append(str(target))
    problems = []
    if kept["changed"]:
        problems.append("file changed since unlock, not deleting to avoid data loss: "
                        + ", ".join(kept["changed"])
                        + ". Save the changes with: usbkey vault update --vault-id "
                        + str(vault_id))
    if kept["unsafe"]:
        problems.append("encrypted copy missing or damaged, so this is the only good "
                        "copy: " + ", ".join(kept["unsafe"]))
    if kept["busy"]:
        problems.append("file in use, close it and lock again: " + ", ".join(kept["busy"]))
    if problems:
        raise RuntimeError("; ".join(problems))
    _log.info("locked vault %s (%d files removed)", vault_id, len(removed))
    return removed


def untracked(vault_id: str) -> list[str]:
    """Files in the work folder that are not in the vault, so locking leaves them."""
    _, v = _vault_config(vault_id)
    return _untracked(v, _manifest(v))


def lock_all() -> list[str]:
    out: list[str] = []
    try:
        vaults = _read_config()["vaults"]
    except ConfigCorrupt as exc:
        return ["FAILED: " + str(exc)]
    for v in vaults:
        try:
            out += [f"{v.get('id')}: {name}" for name in lock(v["id"])]
        except Exception as exc:
            _log.exception("lock failed for %s", v.get("id"))
            out.append(f"{v.get('id')}: FAILED {exc}")
        try:
            extra = untracked(v["id"])
        except Exception:
            continue  # already reported above
        if extra:
            out.append(f"{v.get('id')}: {len(extra)} file(s) not in the vault, still "
                       "readable: " + _some(extra))
    return out


def verify(vault_id: str | dict[str, Any] | None = None,
           progress: Progress | None = None) -> list[str]:
    problems: list[str] = []
    try:
        vaults = _read_config()["vaults"]
    except ConfigCorrupt as exc:
        return [str(exc)]
    if isinstance(vault_id, str):
        vaults = [v for v in vaults if v.get("id") == vault_id]
    elif isinstance(vault_id, dict):
        vaults = [{"id": vault_id["id"], "work_dir": vault_id["work_dir"],
                   "vault_dir": vault_id["vault_dir"]}]
    for v in vaults:
        try:
            m = _manifest(v)
        except Exception as exc:
            problems.append(f"{v.get('id')}: manifest unreadable: {exc}")
            continue
        for found in fileops.each(lambda e: _verify_entry(v, e), m["files"],
                                  _stage(progress, "Verifying")):
            problems += found
    return problems


def _verify_entry(v: dict[str, Any], entry: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    try:
        p = _enc_path(v, entry["enc"])
        if not p.is_file():
            problems.append(f"{v['id']}: missing ciphertext {entry['enc']}")
        elif fileops.hash_file(p) != entry["enc_sha256"]:
            problems.append(f"{v['id']}: ciphertext hash mismatch {entry['enc']}")
        plaintext = _safe_join(Path(v["work_dir"]), entry["rel"])
        if plaintext.is_file() and not fileops.same_content(plaintext, entry):
            problems.append(f"{v['id']}: plaintext differs from vault {entry['rel']}")
    except Exception as exc:
        problems.append(f"{v['id']}: {exc}")
    return problems


def attach(vault_dir: str, work_dir: str | None = None) -> dict[str, Any]:
    """Register an existing encrypted folder (recovery / reinstall / new PC).

    `work_dir` overrides the folder recorded in the manifest, so a vault made on
    another machine can be restored somewhere that exists here.
    """
    vd = Path(os.path.abspath(str(vault_dir)))
    if not (vd / "manifest.json").is_file():
        raise ValueError(
            "no manifest.json in " + str(vd) + "; that folder is not a vault"
        )
    m = _manifest({"vault_dir": str(vd)})
    # The manifest is only authenticated for the file contents, not for the
    # folder it restores into, so validate the chosen folder before registering.
    target = Path(os.path.abspath(str(work_dir))) if work_dir else Path(m["work_dir"])
    paths.safe_vault_workdir(str(target))
    for entry in m["files"]:
        _safe_join(target, entry["rel"])
        _enc_path({"vault_dir": str(vd)}, entry["enc"])
    cfg = _read_config()
    if any(v.get("id") == m["id"] for v in cfg["vaults"]):
        raise ValueError("vault already registered: " + m["id"])
    cfg["vaults"].append({
        "id": m["id"],
        "work_dir": str(target),
        "vault_dir": str(vd),
        # Provenance only; status() falls back to work_dir when it is absent.
        "source_file": m.get("source_file") if work_dir is None else None,
        "original_work_dir": m["work_dir"],
    })
    _write_config(cfg)
    return m


def _delete_ciphertext(v: dict[str, Any], m: dict[str, Any]) -> list[str]:
    """Delete only the files this tool wrote, never anything else in the folder."""
    vd = Path(v["vault_dir"])
    leftovers: list[str] = []
    targets = [vd / "manifest.json"]
    targets += [_enc_path(v, e["enc"]) for e in m["files"]]
    for path in targets:
        try:
            if _is_reparse(path):
                leftovers.append(str(path) + " (link, left alone)")
            elif path.is_file():
                os.remove(path)
        except OSError as exc:
            leftovers.append(f"{path}: {exc}")
    # Only remove folders that are empty: anything the user put there stays.
    for folder in (vd / "data", vd):
        try:
            if folder.is_dir() and not _is_reparse(folder) and not any(folder.iterdir()):
                os.rmdir(folder)
        except OSError:
            pass
    return leftovers


def remove(vault_id: str, passphrase: str | None = None, yes: bool = False,
           keep_ciphertext: bool = False,
           progress: Progress | None = None) -> dict[str, Any]:
    """Stop protecting a vault: decrypt it for good and unregister it.

    Needs the USB key and the passphrase. Every file is restored and verified
    on disk before the encrypted copy is deleted, so this can never destroy the
    only copy of the data. A file that was edited after unlock is not
    overwritten: removal refuses instead, and nothing is changed.
    """
    cfg, v = _vault_config(vault_id)
    m = _manifest(v)
    if not yes:
        raise PermissionError(
            "pass --yes to confirm: the files become ordinary unencrypted files"
            + ("" if keep_ciphertext else " and the encrypted copy is deleted")
        )
    restored = unlock(vault_id, passphrase=passphrase, progress=progress)
    work = Path(v["work_dir"])
    good = fileops.each(
        lambda e: _is_vaulted_version(_safe_join(work, e["rel"]), e), m["files"],
        _stage(progress, "Checking"))
    bad = [e["rel"] for e, ok in zip(m["files"], good) if not ok]
    if bad:
        raise RuntimeError(
            "restored files did not read back correctly, so the encrypted copy "
            "was kept: " + _some(bad))
    # Plaintext is complete and verified now; drop the registration first so a
    # crash cannot leave a vault pointing at half-deleted ciphertext.
    cfg = _read_config()
    cfg["vaults"] = [x for x in cfg["vaults"] if x.get("id") != vault_id]
    _write_config(cfg)
    leftovers: list[str] = []
    if not keep_ciphertext:
        leftovers = _delete_ciphertext(v, m)
        _drop_backup(m["id"])
    _log.info("removed vault %s (%d files, ciphertext kept=%s)",
              vault_id, len(restored), keep_ciphertext)
    return {
        "id": m["id"],
        "work_dir": v["work_dir"],
        "vault_dir": v["vault_dir"],
        "files": len(restored),
        "deleted_ciphertext": not keep_ciphertext,
        "leftovers": leftovers,
    }


def list_vaults() -> list[dict[str, Any]]:
    """Public read-only list of configured vaults.

    Raises ConfigCorrupt rather than pretending there are no vaults: silently
    returning an empty list would let the next write wipe every registration.
    """
    return list(_read_config()["vaults"])


def _summary(v: dict[str, Any], m: dict[str, Any]) -> dict[str, Any]:
    work = Path(v["work_dir"])
    present = 0
    for e in m["files"]:
        try:
            if _safe_join(work, e["rel"]).is_file():
                present += 1
        except RuntimeError:
            continue
    return {
        "id": v["id"], "state": "UNLOCKED" if present else "LOCKED",
        "present": present, "files": len(m["files"]),
        "path": v.get("source_file") or v["work_dir"],
    }


def status_data() -> list[dict[str, Any]]:
    """One entry per registered vault. Reads no file contents, needs no stick."""
    out = []
    for v in _read_config()["vaults"]:
        try:
            out.append(_summary(v, _manifest(v)))
        except Exception as exc:
            out.append({"id": v.get("id"), "state": "UNKNOWN",
                        "error": f"manifest unreadable: {exc}"})
    return out


def status() -> list[str]:
    try:
        vaults = status_data()
    except ConfigCorrupt as exc:
        return ["config error: " + str(exc)]
    lines = []
    for s in vaults:
        if "error" in s:
            lines.append(f"{s['id']}  UNKNOWN  {s['error']}")
        else:
            lines.append(f"{s['id']}  {s['state']}  {s['present']}/{s['files']} files  "
                         f"{s['path']}")
    return lines or ["no vaults configured"]


def info(vault_id: str) -> dict[str, Any]:
    """Details of one vault, without the stick. Reads no file contents."""
    _, v = _vault_config(vault_id)
    m = _manifest(v)
    n, r, p = _kdf_params(m.get("kdf"))
    return {
        **_summary(v, m),
        "work_dir": v["work_dir"],
        "vault_dir": v["vault_dir"],
        "created": m.get("created"),
        "bytes": sum(e["size"] for e in m["files"] if isinstance(e.get("size"), int)),
        "key": f"scrypt n={n} r={r} p={p}, "
               + ("same key on every PC" if m.get("bind") == KDF_BIND
                  else "older format that includes a per-PC volume ID"),
        "not_in_vault": _untracked(v, m),
    }
