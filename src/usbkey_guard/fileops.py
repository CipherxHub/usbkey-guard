r"""File-level work for the vault: encrypt, decrypt, compare and delete one file.

Everything is read and written in chunks, so memory use does not depend on the
file size. The bytes on disk are the same as before: a 12-byte nonce, the
AES-GCM ciphertext and the 16-byte tag, with the relative path as associated
data.
"""
import errno
import hashlib
import msvcrt
import os
import secrets
import shutil
import stat
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence, TypeVar

import pywintypes
import win32con
import win32file
import winerror
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from . import paths

CHUNK = 1024 * 1024
NONCE_LEN = 12
TAG_LEN = 16
# Opening a file is slow on Windows (antivirus checks it) and the threads mostly
# wait for that. Each file is handled by exactly one thread.
WORKERS = max(1, min(4, os.cpu_count() or 1))
RETRIES = 4

_T = TypeVar("_T")
_R = TypeVar("_R")

# Streams that Windows, browsers and sync tools add by themselves. Losing them
# loses nothing the user wrote.
IGNORED_STREAMS = {
    "zone.identifier", "smartscreen", "encryptable", "afp_afpinfo",
    "com.dropbox.attributes", "com.dropbox.attrs", "wofcompresseddata",
}


def each(fn: Callable[[_T], _R], items: Sequence[_T],
         progress: Callable[[int, int], None] | None = None) -> list[_R]:
    """Run `fn` on every item, a few at a time; results keep the item order.

    The first failure stops the rest and is raised once no thread is running
    any more, so the caller can clean up safely.
    """
    total = len(items)
    results: list[_R] = []
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = [pool.submit(fn, item) for item in items]
        try:
            for future in futures:
                results.append(future.result())
                if progress:
                    progress(len(results), total)
        except BaseException:
            for future in futures:
                future.cancel()
            raise
    return results


def write_all(fd: int, data: Any) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError(errno.EIO, "short write")
        view = view[written:]


def discard(path: Path) -> None:
    """Delete a file this process has just created; never raises."""
    try:
        os.unlink(path)
    except OSError:
        pass


def hash_file(path: Path) -> str:
    with open(path, "rb", buffering=0) as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def same_content(path: Path, entry: dict[str, Any]) -> bool:
    """True when `path` holds exactly the vaulted version of the file."""
    size = entry.get("size")
    if isinstance(size, int) and os.path.getsize(path) != size:
        return False
    return hash_file(path) == entry["sha256"]


def encrypt_file(key: bytes, src: Path, dst: Path, rel: str,
                 limit: int) -> dict[str, Any]:
    """Encrypt `src` into the new file `dst`, flushed to disk."""
    nonce = os.urandom(NONCE_LEN)
    gcm = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    gcm.authenticate_additional_data(rel.encode("utf-8"))
    plain_hash, enc_hash = hashlib.sha256(), hashlib.sha256()
    size = 0
    with open(src, "rb", buffering=0) as source:
        fd = os.open(str(dst), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_BINARY, 0o600)
        try:
            try:
                def put(block: bytes) -> None:
                    enc_hash.update(block)
                    write_all(fd, block)

                put(nonce)
                while chunk := source.read(CHUNK):
                    size += len(chunk)
                    if size > limit:
                        raise ValueError("file too large for this vault format: " + str(src))
                    plain_hash.update(chunk)
                    put(gcm.update(chunk))
                put(gcm.finalize() + gcm.tag)
                os.fsync(fd)
            finally:
                os.close(fd)
        except BaseException:
            discard(dst)
            raise
    return {"rel": rel, "enc": dst.name, "nonce": nonce.hex(), "size": size,
            "sha256": plain_hash.hexdigest(), "enc_sha256": enc_hash.hexdigest()}


def decrypt_file(key: bytes, enc: Path, entry: dict[str, Any],
                 out_fd: int | None = None) -> None:
    """Check one ciphertext completely, and write the plaintext if asked to.

    What goes to `out_fd` is not trusted until this returns: the tag is only
    known at the end. Callers write to a temporary file and rename it afterwards.
    """
    enc_hash, plain_hash = hashlib.sha256(), hashlib.sha256()
    with open(enc, "rb", buffering=0) as source:
        left = os.fstat(source.fileno()).st_size - NONCE_LEN - TAG_LEN
        if left < 0:
            raise RuntimeError("ciphertext integrity failure: " + entry["enc"])
        enc_hash.update(source.read(NONCE_LEN))
        gcm = Cipher(algorithms.AES(key),
                     modes.GCM(bytes.fromhex(entry["nonce"]))).decryptor()
        gcm.authenticate_additional_data(entry["rel"].encode("utf-8"))
        while left:
            chunk = source.read(min(CHUNK, left))
            if not chunk:
                raise RuntimeError("ciphertext integrity failure: " + entry["enc"])
            left -= len(chunk)
            enc_hash.update(chunk)
            plain = gcm.update(chunk)
            plain_hash.update(plain)
            if out_fd is not None:
                write_all(out_fd, plain)
        tag = source.read(TAG_LEN)
        enc_hash.update(tag)
    if enc_hash.hexdigest() != entry["enc_sha256"] or len(tag) != TAG_LEN:
        raise RuntimeError("ciphertext integrity failure: " + entry["enc"])
    gcm.finalize_with_tag(tag)  # raises InvalidTag
    if plain_hash.hexdigest() != entry["sha256"]:
        raise RuntimeError("plaintext hash failure: " + entry["rel"])


def _retry(action: Callable[[], None]) -> None:
    """Antivirus and the search indexer briefly hold files that were just written."""
    for attempt in range(RETRIES):
        try:
            return action()
        except PermissionError:
            if attempt == RETRIES - 1:
                raise
            time.sleep(0.05)


def restore_file(key: bytes, enc: Path, entry: dict[str, Any], target: Path,
                 replace: bool) -> None:
    """Decrypt next to `target`, then rename, so it is complete or not there.

    Without `replace`, a file that appeared in the meantime is never overwritten:
    on Windows os.rename fails when the destination exists.
    """
    for _ in range(100):
        # 11 characters: the longest name that fits in every folder Windows
        # lets us create, so a deep path cannot fail on the temporary name.
        tmp = target.parent / f"~uk{secrets.token_hex(2)}.tmp"
        try:
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_BINARY, 0o600)
            break
        except FileExistsError:
            continue
    else:
        raise OSError(errno.EEXIST, "cannot create a temporary file in " + str(target.parent))
    try:
        try:
            decrypt_file(key, enc, entry, fd)
            os.fsync(fd)
        finally:
            os.close(fd)
        _retry(lambda: (os.replace if replace else os.rename)(tmp, target))
    except BaseException:
        discard(tmp)
        raise


def _open_exclusive(path: Path) -> int:
    """Open for reading and deleting; nobody else may write or delete meanwhile."""
    for attempt in range(RETRIES):
        try:
            handle = win32file.CreateFile(
                str(path), win32con.GENERIC_READ | win32con.DELETE,
                win32con.FILE_SHARE_READ, None, win32con.OPEN_EXISTING,
                win32file.FILE_FLAG_OPEN_REPARSE_POINT, None)
            return msvcrt.open_osfhandle(handle.Detach(), os.O_RDONLY | os.O_BINARY)
        except pywintypes.error as exc:
            if exc.winerror in (winerror.ERROR_FILE_NOT_FOUND, winerror.ERROR_PATH_NOT_FOUND):
                raise FileNotFoundError(errno.ENOENT, exc.strerror, str(path)) from exc
            if attempt == RETRIES - 1:
                raise PermissionError(errno.EACCES, exc.strerror, str(path)) from exc
            time.sleep(0.05)
    raise AssertionError("unreachable")


def delete_if_unchanged(path: Path, entry: dict[str, Any],
                        still_safe: Callable[[], bool] | None = None) -> str:
    """Delete `path` only if it still holds the vaulted version.

    The file is hashed and deleted through one handle that keeps writers out, so
    a save cannot slip in between the two. Returns "removed", "gone", "changed",
    "busy", or "unsafe" when `still_safe` says the encrypted copy is not usable.
    """
    try:
        fd = _open_exclusive(path)
    except FileNotFoundError:
        return "gone"
    except PermissionError:
        return "busy"
    with open(fd, "rb", buffering=0) as f:
        info = os.fstat(f.fileno())
        size = entry.get("size")
        if isinstance(size, int) and info.st_size != size:
            return "changed"
        if hashlib.file_digest(f, "sha256").hexdigest() != entry["sha256"]:
            return "changed"
        if still_safe is not None and not still_safe():
            return "unsafe"
        read_only = not os.stat(path, follow_symlinks=False).st_mode & stat.S_IWRITE
        try:
            if read_only:
                os.chmod(path, stat.S_IWRITE)
            win32file.SetFileInformationByHandle(
                msvcrt.get_osfhandle(f.fileno()), win32file.FileDispositionInfo, True)
        except (OSError, pywintypes.error):
            if read_only:
                os.chmod(path, stat.S_IREAD)
            return "busy"
    return "removed"


def extra_streams(path: Path) -> list[str]:
    """Named NTFS streams the vault format has no place for."""
    try:
        found = win32file.FindStreams(str(path))
    except pywintypes.error:
        return []  # a folder without streams reports "end of file"
    names = [name.split(":")[1] for _, name in found]
    return [n for n in names if n and n.lower() not in IGNORED_STREAMS]


def on_disk(sizes: Iterable[int], cluster: int = 4096) -> int:
    return sum((size // cluster + 1) * cluster for size in sizes)


def require_space(folder: Path, needed: int) -> None:
    free = shutil.disk_usage(paths.nearest_existing(folder))[2]
    if needed > free:
        raise OSError(
            errno.ENOSPC,
            f"not enough free space for {folder}: needs {needed / 1e6:,.1f} MB, "
            f"{free / 1e6:,.1f} MB available. Nothing was written")
