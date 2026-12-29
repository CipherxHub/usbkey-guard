r"""usbkey command-line interface. Use `usbkey-tui` for the interactive menu."""
import argparse
import json
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag

from . import audit as audit_mod
from . import config, enforce, keystore, paths, procs, progress, setup_app, snapshot, vault
from .errors import UsbKeyError
from .journal import Journal
from .log import get_log
from .passphrase import weakness

_log = get_log("cli")


def runbook_text() -> str:
    return """USBKEY MANUAL RECOVERY
======================

Your files are encrypted with AES-GCM. Without the USB key AND your passphrase
nobody can read them - including an administrator. Keep this page offline.

1. Plug in the USB stick and open the TUI, choose Unlock, enter your passphrase.
2. If the tool is broken, reinstall it, then run:
       usbkey vault attach <path-to-your-vault-folder>
       usbkey-tui   -> Unlock
3. If the stick is lost, the vault cannot be opened, even with the passphrase.
   Stop protecting the vault (or keep an unencrypted backup) before you retire a stick.
4. For ACL-protected folders (legacy), two commands restore access as admin:
       icacls "D:\\SomeFolder" /remove:d "BUILTIN\\Users" /t /c
       icacls "D:\\SomeFolder" /setowner "%USERDOMAIN%\\%USERNAME%" /t /c

LIMITS: this is protection at rest, not against a keylogger or a copied unlocked file.
"""


def _confirm(args) -> bool:
    return args.dry_run or args.yes or input("Type YES to continue: ").strip().upper() == "YES"


def _passphrase(args) -> str | None:
    """Never require the passphrase on the command line: it leaks to the
    process list and shell history on a shared machine."""
    if getattr(args, "passphrase_stdin", False):
        return sys.stdin.readline().rstrip("\r\n")
    value = getattr(args, "passphrase", None)
    if value:
        print("WARNING: --passphrase is visible to other users; prefer the prompt "
              "or --passphrase-stdin.", file=sys.stderr)
        return value
    return None  # vault prompts with getpass


def cmd_doctor(args) -> int:
    print("usbkey doctor")
    print("  python       :", sys.version.split()[0])
    print("  state root   :", config.STATE_ROOT)
    print("  install root :", config.INSTALL_ROOT)
    print("  admin token  :", setup_app.is_admin())
    try:
        cfg = enforce.load_config()
        vaults = vault.list_vaults()
    except UsbKeyError as exc:
        print("  state        : UNREADABLE -", exc)
        return exc.code
    print("  ACL roots    :", len(cfg["roots"]))
    print("  vaults       :", len(vaults))
    print("  identity     :", "enrolled" if cfg.get("identity") else "NOT ENROLLED")
    pending = Journal().unreconciled()
    print("  journal      :", f"{len(pending)} unreconciled")
    return 4 if pending else 0


def _print_json(data) -> None:
    print(json.dumps(data, indent=2))


def cmd_status(args) -> int:
    cfg = enforce.load_config()
    identity = cfg.get("identity") or {}
    drive = keystore.find_key(identity) if identity else None
    if args.json:
        _print_json({
            "enrolled": bool(identity), "key_present": bool(drive), "key_drive": drive,
            "acl_roots": [{"id": r["id"], "locked": bool(r.get("locked")),
                           "path": r["path"]} for r in cfg["roots"]],
            "vaults": vault.status_data(),
        })
        return 0
    print("STATUS: key", ("PRESENT on " + str(drive)) if drive else "ABSENT")
    for root in cfg["roots"]:
        print(f"  ACL  {root['id']} locked={root.get('locked')} {root['path']}")
    for line in vault.status():
        print("  VAULT", line)
    return 0


def cmd_enroll(args) -> int:
    cfg = enforce.load_config()
    if cfg.get("identity") and not (args.replace or args.use_existing):
        print("Already enrolled. Use --use-existing to register the key.dat already on")
        print("this stick (keeps existing vaults readable), or --replace for a new key.")
        return 1
    result = (keystore.adopt(args.drive) if args.use_existing
              else keystore.enroll(args.drive, replace=args.replace))
    cfg["identity"] = result["identity"]
    enforce.save_config(cfg)
    if args.use_existing:
        print("Using the existing key file:", result["key_file"])
        print("Vaults made with this stick stay readable. Nothing was rewritten.")
    else:
        print("Enrolled:", result["identity"])
        print("Key file:", result["key_file"])
    if result.get("previous_key_backup"):
        print("Previous key backed up to:", result["previous_key_backup"])
    return 0


def cmd_audit(args) -> int:
    report = audit_mod.audit(args.path)
    print(audit_mod.format_report(report))
    return 0 if report["passed"] else 7


def cmd_protect(args) -> int:
    if args.action == "list":
        for r in enforce.load_config()["roots"]:
            print(r["id"], "locked=", r.get("locked"), r["path"])
        return 0
    if args.action == "remove":
        enforce.remove_root(args.target)
        print("Removed", args.target)
        return 0
    if not args.i_have_a_backup:
        print("Refusing: pass --i-have-a-backup")
        return 7
    root = enforce.add_root(args.target)
    print("Protected:", root["path"], "id=", root["id"])
    return 0


def _report(lines) -> bool:
    """Print result lines; return True if any of them failed."""
    failed = False
    for line in lines:
        print(line)
        if "FAILED" in line:
            failed = True
    return failed


def cmd_lock(args) -> int:
    if not _confirm(args):
        return 1
    cfg = enforce.load_config()
    if not args.now:
        print("Processes:", procs.stop_protected_processes(
            [r["path"] for r in cfg["roots"]], cfg["settings"]["shutdown_grace_seconds"]))
    failed = _report(enforce.lock_all(dry_run=args.dry_run))
    if not args.dry_run:
        failed = _report(["vault: " + line for line in vault.lock_all()]) or failed
    return 6 if failed else 0


def cmd_unlock(args) -> int:
    cfg = enforce.load_config()
    drive = keystore.find_key(cfg.get("identity") or {})
    if not args.force and not drive:
        print("Key absent. Insert USB or use --force as admin.")
        return 2
    if not _confirm(args):
        return 1
    failed = _report(enforce.unlock_all(dry_run=args.dry_run, force=args.force,
                                        stick_dir=drive if not args.dry_run else None))
    return 6 if failed else 0


def cmd_verify(args) -> int:
    with progress.shown() as show:
        problems = enforce.verify() + vault.verify(progress=show)
    if args.json:
        _print_json({"ok": not problems, "problems": problems})
        return 6 if problems else 0
    if problems:
        print("DRIFT DETECTED:")
        for p in problems:
            print(" -", p)
        return 6
    print("OK")
    return 0


def cmd_journal(args) -> int:
    j = Journal()
    if args.action == "replay":
        for note in enforce.replay():
            print(note)
        return 0
    for r in j.records()[-args.n:]:
        print(json.dumps(r, sort_keys=True, default=str))
    print("unreconciled:", len(j.unreconciled()))
    return 0


def cmd_log(args) -> int:
    f = config.STATE_ROOT / "logs" / "usbkey.log"
    if not f.exists():
        print("no log yet")
        return 0
    print("\n".join(f.read_text(encoding="utf-8", errors="replace").splitlines()[-args.n:]))
    return 0


def cmd_export_recovery(args) -> int:
    dest = Path(args.dir)
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "RUNBOOK.md").write_text(runbook_text(), encoding="utf-8")
    for root in enforce.load_config()["roots"]:
        rid = root["id"]
        if snapshot.exists(rid):
            snap = snapshot.load(rid)
            (dest / f"acl-{rid}-sddl.txt").write_text(snap["sddl"], encoding="utf-8")
            (dest / f"acl-{rid}-restore.cmd").write_text(
                snapshot.raw_commands(root["path"], snap), encoding="utf-8")
    for v in vault.list_vaults():
        try:
            m = vault._manifest(v)
        except Exception as exc:
            print("skipped vault", v.get("id"), "-", exc)
            continue
        (dest / f"vault-{v['id']}-manifest.json").write_text(
            json.dumps(m, indent=2, sort_keys=True), encoding="utf-8")
    print("Recovery bundle:", dest)
    print("Keep it somewhere OTHER than the encrypted machine.")
    return 0


def _print_plan(plan: dict) -> None:
    print("Would encrypt:", plan["target"])
    print("Into:         ", plan["vault"])
    print(f"Files:         {len(plan['files'])} ({plan['bytes'] / 1e6:,.1f} MB), "
          f"{len(plan['dirs'])} subfolder(s)")
    print("All checks passed. Nothing was written or removed.")


def _print_info(info: dict) -> None:
    extra = info["not_in_vault"]
    print("Vault id:     ", info["id"])
    print("State:        ", f"{info['state']} ({info['present']}/{info['files']} files present)")
    print("Files live in:", info["path"])
    print("Encrypted in: ", info["vault_dir"])
    print("Size:         ", f"{info['bytes'] / 1e6:,.1f} MB")
    print("Created:      ", info["created"] or "unknown")
    print("Key:          ", info["key"])
    if extra:
        print("Not in the vault, stays readable when locked:")
        for name in extra:
            print("  " + name)


def cmd_vault(args) -> int:
    if args.json and args.action not in ("status", "verify", "info"):
        print("--json works with status, verify and info")
        return 1
    if args.dry_run and args.action != "convert":
        print("--dry-run works with convert")
        return 1
    with progress.shown() as show:
        return _vault_action(args, show)


def _vault_action(args, show) -> int:
    if args.action == "convert":
        if not args.work_dir or not args.vault_dir:
            print("--work-dir and --vault-dir are both required")
            return 1
        if args.dry_run:
            _print_plan(vault.plan_convert(args.work_dir, args.vault_dir,
                                           drop_streams=args.drop_streams))
            return 0
        if not args.yes:
            print("Pass --yes after confirming your backup.")
            return 1
        given = _passphrase(args)
        if given and (weak := weakness(given)):
            print("WARNING: this passphrase is easy to guess:", weak, file=sys.stderr)
        m = vault.convert(args.work_dir, args.vault_dir, passphrase=given, yes=True,
                          drop_streams=args.drop_streams, progress=show)
        print("Vault id:", m["id"], "files:", len(m["files"]))
        if m.get("kept"):
            print("Kept (changed or in use during conversion, still plaintext):",
                  ", ".join(m["kept"]))
        return 0
    if args.action == "attach":
        if not args.vault_dir:
            print("--vault-dir is required")
            return 1
        m = vault.attach(args.vault_dir, work_dir=args.work_dir)
        reg = next(v for v in vault.list_vaults() if v["id"] == m["id"])
        print("Attached vault:", m["id"], "->", reg["work_dir"])
        print("Unlock it with the passphrase to restore the files there.")
        return 0
    if args.action == "status":
        if args.json:
            _print_json(vault.status_data())
            return 0
        print("\n".join(vault.status()))
        return 0
    if args.action == "info":
        if not args.vault_id:
            print("--vault-id is required")
            return 1
        info = vault.info(args.vault_id)
        _print_json(info) if args.json else _print_info(info)
        return 0
    if args.action == "verify":
        problems = vault.verify(progress=show)
        if args.json:
            _print_json({"ok": not problems, "problems": problems})
            return 6 if problems else 0
        print("OK" if not problems else "\n".join(problems))
        return 0 if not problems else 6
    if args.action == "lock":
        return 6 if _report(vault.lock_all()) else 0
    if args.action == "unlock":
        if not args.vault_id:
            print("--vault-id is required")
            return 1
        for line in vault.unlock(args.vault_id, passphrase=_passphrase(args),
                                 force=args.force, progress=show):
            print("restored:", line)
        return 0
    if args.action == "update":
        if not args.vault_id:
            print("--vault-id is required")
            return 1
        result = vault.update(args.vault_id, passphrase=_passphrase(args),
                              drop_streams=args.drop_streams, progress=show)
        for name in result["updated"]:
            print("updated:", name)
        for name in result["added"]:
            print("added:", name)
        if not result["updated"] and not result["added"]:
            print("The vault already has the current version of every file in the folder.")
        if result["not_in_folder"]:
            print(len(result["not_in_folder"]),
                  "file(s) are only in the vault; they were left as they are.")
        return 0
    if args.action == "remove":
        if not args.vault_id:
            print("--vault-id is required")
            return 1
        if not args.yes:
            print("This decrypts the vault for good. Pass --yes to confirm;")
            print("add --keep-ciphertext to keep the encrypted copy on disk.")
            return 1
        result = vault.remove(args.vault_id, passphrase=_passphrase(args), yes=True,
                              keep_ciphertext=args.keep_ciphertext, progress=show)
        print(f"Unprotected vault {result['id']}: {result['files']} file(s) "
              f"are now ordinary files in {result['work_dir']}")
        if result["deleted_ciphertext"]:
            print("Deleted encrypted copy:", result["vault_dir"])
        else:
            print("Kept encrypted copy:", result["vault_dir"])
        for note in result["leftovers"]:
            print("left alone:", note)
        print("Nothing is protected now - delete or move the files as usual.")
        return 0
    return 1


def cmd_service(args) -> int:
    if args.action == "harden":
        return setup_app.main(["harden"])
    return {"install": setup_app.install, "uninstall": setup_app.uninstall,
            "status": setup_app.status}[args.action]()


def _await_identity(cfg: dict, sleep=None, load=None) -> dict:
    """Wait until a key is enrolled; a boot-started service can start first."""
    sleep = sleep or time.sleep
    load = load or enforce.load_config
    while not cfg.get("identity"):
        sleep(5)
        try:
            cfg = load()
        except Exception:
            _log.exception("cannot read config while waiting for enrollment")
    return cfg


def cmd_monitor(args) -> int:
    if not enforce.claim_monitor():
        print("another enforcer is already running")
        return 0
    cfg = enforce.load_config()
    if not cfg.get("identity"):
        if args.once:
            print("not enrolled")
            return 2
        # The task starts at boot, which can be before the first enrollment.
        # Exiting here would leave the service dead until the next reboot.
        print("waiting for enrollment")
        cfg = _await_identity(cfg)
    identity = cfg["identity"]
    try:
        for note in enforce.replay():
            print("replay:", note)
    except Exception as exc:
        # A broken journal must not stop the enforcer from protecting data.
        _log.exception("journal replay failed")
        print("replay error:", type(exc).__name__, exc)
    grace = cfg["settings"]["grace_seconds"]
    was_present = None
    locked = False
    retry_at = 0.0
    while True:
        try:
            drive = keystore.find_key(identity)
            present = drive is not None
            if present:
                if was_present is not True:
                    print("key PRESENT", time.strftime("%H:%M:%S"))
                    for line in enforce.unlock_all(stick_dir=drive):
                        print(line)
                was_present = True
                locked = False
                retry_at = 0.0
            else:
                if was_present is None:
                    print("key ABSENT", time.strftime("%H:%M:%S"))
                elif was_present:
                    print("key ABSENT", time.strftime("%H:%M:%S"))
                    time.sleep(grace)
                # Keep retrying while the stick stays out: a file that was busy
                # on the first attempt must still be wiped a few seconds later.
                if (not locked and time.time() >= retry_at
                        and keystore.find_key(identity) is None):
                    current = enforce.load_config()
                    print("Processes:", procs.stop_protected_processes(
                        [r["path"] for r in current["roots"]],
                        current["settings"]["shutdown_grace_seconds"]))
                    failed = _report(enforce.lock_all())
                    failed = _report(["vault: " + line for line in vault.lock_all()]) or failed
                    locked = not failed
                    if failed:
                        retry_at = time.time() + 15
                was_present = False
        except Exception as exc:
            # A single bad root or unreadable manifest must not stop the
            # enforcer from protecting everything else on the next cycle.
            _log.exception("monitor cycle failed")
            print("monitor error:", type(exc).__name__, exc)
        if args.once:
            break
        time.sleep(1)
    return 0


def cmd_gate(args) -> int:
    cfg = enforce.load_config()
    if not keystore.find_key(cfg.get("identity") or {}):
        print("usbkey: key absent - launch denied:", args.exe)
        return 2
    import subprocess
    return subprocess.call([args.exe] + args.rest)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="usbkey", description="USB-key-gated encrypted vault")
    sub = p.add_subparsers(dest="command", required=False)

    sub.add_parser("doctor").set_defaults(func=cmd_doctor)
    for name, func in (("status", cmd_status), ("verify", cmd_verify)):
        s = sub.add_parser(name)
        s.add_argument("--json", action="store_true", help="print JSON for scripts")
        s.set_defaults(func=func)

    e = sub.add_parser("enroll")
    e.add_argument("--drive", required=True)
    e.add_argument("--use-existing", action="store_true",
                   help="register the key.dat already on the stick without rewriting "
                        "it (use this on a second PC)")
    e.add_argument("--replace", action="store_true")
    e.set_defaults(func=cmd_enroll)

    a = sub.add_parser("audit")
    a.add_argument("path")
    a.set_defaults(func=cmd_audit)

    pr = sub.add_parser("protect")
    pr.add_argument("action", choices=["add", "remove", "list"])
    pr.add_argument("target", nargs="?")
    pr.add_argument("--i-have-a-backup", action="store_true")
    pr.set_defaults(func=cmd_protect)

    lk = sub.add_parser("lock")
    lk.add_argument("--dry-run", action="store_true")
    lk.add_argument("--now", action="store_true")
    lk.add_argument("--yes", action="store_true")
    lk.set_defaults(func=cmd_lock)

    ul = sub.add_parser("unlock")
    ul.add_argument("--dry-run", action="store_true")
    ul.add_argument("--force", action="store_true")
    ul.add_argument("--yes", action="store_true")
    ul.set_defaults(func=cmd_unlock)

    jr = sub.add_parser("journal")
    jr.add_argument("action", choices=["show", "replay"])
    jr.add_argument("-n", type=int, default=50)
    jr.set_defaults(func=cmd_journal)

    lg = sub.add_parser("log")
    lg.add_argument("-n", type=int, default=50)
    lg.set_defaults(func=cmd_log)

    ex = sub.add_parser("export-recovery")
    ex.add_argument("dir")
    ex.set_defaults(func=cmd_export_recovery)

    va = sub.add_parser("vault")
    va.add_argument("action",
                    choices=["convert", "attach", "unlock", "update", "lock",
                             "status", "info", "verify", "remove"])
    va.add_argument("--work-dir")
    va.add_argument("--vault-dir")
    va.add_argument("--vault-id")
    va.add_argument("--passphrase")
    va.add_argument("--passphrase-stdin", action="store_true",
                    help="read the passphrase from stdin (safer than --passphrase)")
    va.add_argument("--force", action="store_true",
                    help="unlock: overwrite files that differ from the vault")
    va.add_argument("--keep-ciphertext", action="store_true",
                    help="remove: keep the encrypted folder (re-attach it later)")
    va.add_argument("--dry-run", action="store_true",
                    help="convert: run every check and show what would be encrypted")
    va.add_argument("--drop-streams", action="store_true",
                    help="convert, update: accept that alternate data streams are lost")
    va.add_argument("--json", action="store_true",
                    help="status, verify, info: print JSON for scripts")
    va.add_argument("--yes", action="store_true")
    va.set_defaults(func=cmd_vault)

    sv = sub.add_parser("service")
    sv.add_argument("action", choices=["install", "uninstall", "status", "harden"])
    sv.set_defaults(func=cmd_service)

    mo = sub.add_parser("monitor")
    mo.add_argument("--once", action="store_true")
    mo.set_defaults(func=cmd_monitor)

    gt = sub.add_parser("gate")
    gt.add_argument("--exe", required=True)
    gt.add_argument("rest", nargs=argparse.REMAINDER)
    gt.set_defaults(func=cmd_gate)
    return p


def _never_fail_on_output() -> None:
    """A redirected console is often cp1252; a file name it cannot show must not
    turn a finished unlock into an error."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")


def _fail(args, message: str, code: int) -> int:
    if getattr(args, "json", False):
        _print_json({"error": message, "code": code})
    else:
        print(message)
    return code


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    _never_fail_on_output()
    if not getattr(args, "func", None):
        # `python -m usbkey_guard` with no arguments opens the menu; nobody
        # should have to remember the module name of the TUI.
        from .tui import main as tui_main
        return tui_main()
    try:
        return int(args.func(args))
    except UsbKeyError as exc:
        return _fail(args, f"ERROR({exc.code}): {exc}", exc.code)
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return 130
    except InvalidTag:
        # AES-GCM authenticates before decrypting: nothing was written.
        return _fail(args, "ERROR: wrong passphrase, wrong USB stick, or damaged "
                           "ciphertext. Nothing was written.", 1)
    except Exception as exc:
        _log.exception("unhandled")
        return _fail(args, f"ERROR: {type(exc).__name__}: {exc}", 1)


if __name__ == "__main__":
    sys.exit(main())
