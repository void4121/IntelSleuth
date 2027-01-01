"""Admin commands run from a shell on the machine: `python -m app.cli reset-password|backup|restore|where|shell|...`.

Used by `make reset-password u=<name>`, `make backup`, `make restore f=<zip>`, `make where`
and by the `intelsleuth` launcher (ADR 0027).
Having shell access to the box is the authorisation (so `backup` here includes API keys; the web one does not).
"""
import argparse
import asyncio
import getpass
import socket
import sys
from datetime import datetime
from pathlib import Path

from sqlalchemy import select

from . import auth, config, datadir, settings, tools
from .db import SessionLocal, init_db
from .models import User
from .shell_access import is_on, turn_off, turn_on
from .shell import account


def reset_password(username: str) -> int:
    init_db()
    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.username == username.strip().lower()))
        if user is None:
            names = ", ".join(db.scalars(select(User.username))) or "(none - open the app to create one)"
            print(f"no user {username!r}. Existing users: {names}", file=sys.stderr)
            return 1
        pw = getpass.getpass("New password: ")
        if pw != getpass.getpass("Repeat: "):
            print("passwords differ", file=sys.stderr)
            return 1
        try:
            auth.set_password(db, user, pw)
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 1
        db.commit()
    print(f"password for {user.username} changed; all its sessions were logged out")
    return 0


def backup(dest: str) -> int:
    """Complete backup of the data folder, API keys included, as a zip only the current user can read."""
    path = Path(dest or Path.home() / f"intelsleuth-backup-{datetime.now():%Y%m%d-%H%M}.zip").expanduser()
    path.touch(mode=0o600)
    datadir.write_backup(path, include_secrets=True)
    print(f"backup written: {path}  (contains your API keys and passwords: keep it private)")
    return 0


def _server_running(port: int = 8000) -> bool:
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) == 0


def restore(archive: str, yes: bool = False) -> int:
    """Replace the data folder with a backup. The current one is kept next to it."""
    if _server_running():
        print("the platform is running on :8000: stop it first (`intelsleuth stop`, or Ctrl+C in its terminal)", file=sys.stderr)
        return 1
    if not yes and input(f"Replace {config.DATA_DIR} with {archive}? [y/N] ").strip().lower() != "y":
        print("cancelled")
        return 1
    try:
        kept = datadir.restore_backup(Path(archive).expanduser())
    except (OSError, ValueError) as exc:
        print(f"restore failed: {exc}", file=sys.stderr)
        return 1
    print(f"restored into {config.DATA_DIR}; the previous data is in {kept}")
    return 0


def shell_command(action: str) -> int:
    """Turn the web UI's Shell tab on or off (ADR 0029). Only possible here: being on the machine is the authorisation."""
    if action == "off":
        turn_off()
        print("The shell in the web UI is off. Open ones close within a few seconds.")
        return 0
    if action == "status":
        print(f"The shell in the web UI is {'on' if is_on() else 'off'}.")
        return 0
    who = account().pw_name
    try:
        turn_on()
    except OSError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"Whoever is logged in to IntelSleuth can now open a real shell on this machine, as the account {who!r}.")
    if who == "root":
        print("WARNING: that is root, so your IntelSleuth login now controls this whole machine.")
    print("What you run there does not go through IntelSleuth's Mullvad and scope checks.")
    print("It works in a browser on this machine, or one that comes in through ssh -L.")
    print("Open it in a case with Ctrl+` and the Shell tab.")
    return 0


def _setting_spec(plugin: str, key: str) -> dict | None:
    from .plugins import REGISTRY, load_plugins
    load_plugins()
    return next((s for s in (REGISTRY[plugin].settings if plugin in REGISTRY else []) if s["key"] == key), None)


def has_setting(plugin: str, key: str) -> int:
    """Exit code 0 if this plugin setting or secret was set. Never prints it."""
    init_db()
    return 0 if key in settings.secret_keys_set(plugin) or key in settings.get_values(plugin) else 1


def save_setting(plugin: str, key: str) -> int:
    """Store a plugin setting or secret read from stdin, so that a password never appears in argv."""
    init_db()
    spec = _setting_spec(plugin, key)
    if spec is None:
        print(f"{plugin} has no setting {key!r}", file=sys.stderr)
        return 1
    try:
        value = settings.coerce(spec, sys.stdin.read().strip())
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    (settings.set_secret if spec["type"] == "secret" else settings.set_value)(plugin, key, value)
    return 0


def missing_tools() -> int:
    """Print `method package` for every program the plugins declare that is not installed. OpenVAS has its own setup."""
    from .plugins import REGISTRY, load_plugins
    load_plugins()
    rows = {(m, t[m]) for p in REGISTRY.values() if p.id != "openvas" for t in p.tools if not tools.find(t["bin"], t["aliases"])
            for m in [next((m for m in tools.METHODS if t[m]), None)] if m}
    for method, package in sorted(rows):
        print(method, package)
    return 0


def openvas_check() -> int:
    """Sign in to OpenVAS with the saved login. 0 = works, 3 = no login or a wrong one, 1 = no connection."""
    from .plugins import find_action, load_plugins
    from .sdk import _RUN, RunContext
    init_db()
    load_plugins()
    found = find_action("openvas", "status")
    if not found:
        print("the OpenVAS plugin did not load")
        return 1
    _RUN.set(RunContext("openvas", None))
    st = asyncio.run(found[1]({}))
    if not st["ok"]:
        print(st["message"])
        return 3 if st["needs_login"] else 1
    print(f"Connected to OpenVAS. {(st['loading'] or {}).get('text') or 'It is ready to scan.'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("reset-password", help="set a new password for a user").add_argument("username")
    sub.add_parser("backup", help="zip the whole data folder, API keys included").add_argument("dest", nargs="?", default="")
    r = sub.add_parser("restore", help="replace the data folder with a backup zip (server stopped)")
    r.add_argument("archive")
    r.add_argument("-y", "--yes", action="store_true")
    sub.add_parser("where", help="print the data folder")
    t = sub.add_parser("shell", help="allow or forbid a real shell in the web UI")
    t.add_argument("action", choices=["on", "off", "status"])
    for name, text in (("has-setting", "is this plugin setting set? (exit code)"), ("save-setting", "store a plugin setting read from stdin")):
        p = sub.add_parser(name, help=text)
        p.add_argument("plugin")
        p.add_argument("key")
    sub.add_parser("missing-tools", help="list the packages of tools that are not installed")
    sub.add_parser("openvas-check", help="does the saved OpenVAS login work? (exit code)")
    args = parser.parse_args(argv)
    if args.cmd == "missing-tools":
        return missing_tools()
    if args.cmd == "openvas-check":
        return openvas_check()
    if args.cmd == "has-setting":
        return has_setting(args.plugin, args.key)
    if args.cmd == "save-setting":
        return save_setting(args.plugin, args.key)
    if args.cmd == "shell":
        return shell_command(args.action)
    if args.cmd == "backup":
        return backup(args.dest)
    if args.cmd == "restore":
        return restore(args.archive, args.yes)
    if args.cmd == "where":
        print(config.DATA_DIR)
        return 0
    return reset_password(args.username)


if __name__ == "__main__":
    sys.exit(main())
