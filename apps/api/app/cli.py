"""Admin commands run from a shell on the machine: `python -m app.cli reset-password|backup|restore|where|serve-lan|...`.

Used by `make reset-password u=<name>`, `make backup`, `make restore f=<zip>`, `make where`, `make run-lan`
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

from . import auth, config, datadir, lan, settings
from .db import SessionLocal, init_db
from .models import User
from .shell_access import load as shell_setting, turn_off, turn_on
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


def _first_account() -> bool:
    """Make sure an account exists before others can reach the setup page. False if none was made."""
    init_db()
    with SessionLocal() as db:
        if auth.user_count(db):
            return True
        print("Create your account first; you log in with it on every PC.")
        name = input("Username: ")
        pw = getpass.getpass(f"Password (at least {auth.MIN_PASSWORD} characters): ")
        if pw != getpass.getpass("Repeat: "):
            print("passwords differ", file=sys.stderr)
            return False
        try:
            auth.create_user(db, name, pw)
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return False
        db.commit()
    return True


def serve_lan(port: int) -> int:
    """Serve the app over HTTPS to other PCs on the home network (ADR 0025)."""
    if config.AUTH_DISABLED:
        print("refused: OSINT_AUTH_DISABLED=1 would let anyone on the network in", file=sys.stderr)
        return 1
    if _public_machine():
        return 1
    if not config.WEB_DIST.exists():
        print("the UI is not built yet: run `make build` first", file=sys.stderr)
        return 1
    if not lan.port_free(port):
        print(f"port {port} is in use: stop the running IntelSleuth first (`intelsleuth stop`, or Ctrl+C in its terminal)", file=sys.stderr)
        return 1
    try:
        if not _first_account():
            return 1
        lan.serve(port)
    except (RuntimeError, EOFError) as exc:
        print(exc or "cancelled", file=sys.stderr)
        return 1
    return 0


def shell_command(action: str, on_lan: bool) -> int:
    """Turn the web UI's Shell tab on or off (ADR 0029). Only possible here: being on the machine is the authorisation."""
    if action == "off":
        turn_off()
        print("The shell in the web UI is off. Open ones close within a few seconds.")
        return 0
    mode, who = shell_setting().mode, account().pw_name
    if action == "status":
        print({"off": "The shell in the web UI is off.", "local": "The shell in the web UI is on, only for this machine.",
               "lan": "The shell in the web UI is on, for other PCs on your network too."}[mode])
        return 0
    print(f"This lets the web UI open a real shell on this machine, as the account {who!r}.")
    if who == "root":
        print("WARNING: that is root. Whoever has your login and the shell password controls this whole machine.")
    print("What you run there does not go through IntelSleuth's Mullvad and scope checks.")
    print("Choose a shell password, different from your IntelSleuth password. It is asked each time a shell is opened.")
    try:
        pw = getpass.getpass(f"Shell password (at least {auth.MIN_PASSWORD} characters): ")
        if pw != getpass.getpass("Repeat: "):
            print("passwords differ, nothing changed", file=sys.stderr)
            return 1
        init_db()
        with SessionLocal() as db:
            if any(auth.verify_password(pw, h) for h in db.scalars(select(User.password_hash))):
                print("that is an IntelSleuth login password: choose another one. Nothing changed.", file=sys.stderr)
                return 1
        turn_on("lan" if on_lan else "local", pw)
    except (EOFError, ValueError, OSError) as exc:
        print(exc or "cancelled", file=sys.stderr)
        return 1
    print("The shell is on" + (", also for other PCs on your network." if on_lan else ", only for a browser on this machine."))
    print("Open it in a case with Ctrl+` and the Shell tab.")
    return 0


def _public_machine() -> bool:
    """Refuse home-network mode on a machine with an internet address: it would put the login page on the internet."""
    found = lan.public_addresses()
    if found:
        print(f"refused: this machine has a public internet address ({found[0]}), so --lan would expose the app to the internet.\n"
              "Use --local here, and from your own PC run: ssh -L 8000:127.0.0.1:8000 <user>@<this machine>\n"
              "Then open http://127.0.0.1:8000 there.", file=sys.stderr)
    return bool(found)


def lan_setup() -> int:
    """Everything home-network mode needs before a background service can start it, as that can't ask (ADR 0027)."""
    if _public_machine():
        return 1
    try:
        return 0 if _first_account() else 1
    except EOFError:
        print("no account yet: run this in a terminal to create one", file=sys.stderr)
        return 1


def lan_info(port: int) -> int:
    """Print the addresses other PCs can open."""
    try:
        lan.announce(port)
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


def has_setting(plugin: str, key: str) -> int:
    """Exit code 0 if this plugin setting or secret was set. Never prints it."""
    init_db()
    return 0 if key in settings.secret_keys_set(plugin) or key in settings.get_values(plugin) else 1


def get_setting(plugin: str, key: str) -> int:
    """Print a plugin setting, or its default. Refuses secrets."""
    from .plugins import REGISTRY, load_plugins
    init_db()
    load_plugins()
    values = settings.effective(plugin, REGISTRY[plugin].settings) if plugin in REGISTRY else {}
    if key not in values:
        print(f"{plugin} has no readable setting {key!r}", file=sys.stderr)
        return 1
    print(values[key])
    return 0


def plugin_action(plugin: str, name: str) -> int:
    """Run a plugin action with "key=value" lines from stdin as parameters, so that a password never appears in argv."""
    from .plugins import find_action, load_plugins
    from .sdk import _RUN, RunContext
    init_db()
    load_plugins()
    found = find_action(plugin, name)
    if found is None:
        print(f"{plugin} has no action {name!r}", file=sys.stderr)
        return 1
    meta, fn = found
    params = {k: v for k, eq, v in (ln.partition("=") for ln in sys.stdin.read().split("\n")) if eq}
    _RUN.set(RunContext(plugin, None))
    try:
        asyncio.run(asyncio.wait_for(fn(params), meta.timeout))
    except TimeoutError:
        print("no answer in time", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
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
    t.add_argument("--lan", action="store_true", help="also for other PCs on the home network")
    n = sub.add_parser("serve-lan", help="serve the app over HTTPS to other PCs on the home network")
    n.add_argument("--port", type=int, default=8000)
    sub.add_parser("lan-setup", help="check this machine and create the first account, before serve-lan")
    i = sub.add_parser("lan-info", help="print the addresses other PCs can open")
    i.add_argument("--port", type=int, default=8000)
    for name, text in (("has-setting", "is this plugin setting set? (exit code)"), ("get-setting", "print a plugin setting that is not a secret"),
                       ("action", "run a plugin action, with key=value lines on stdin")):
        p = sub.add_parser(name, help=text)
        p.add_argument("plugin")
        p.add_argument("key")
    args = parser.parse_args(argv)
    if args.cmd == "has-setting":
        return has_setting(args.plugin, args.key)
    if args.cmd == "get-setting":
        return get_setting(args.plugin, args.key)
    if args.cmd == "action":
        return plugin_action(args.plugin, args.key)
    if args.cmd == "lan-setup":
        return lan_setup()
    if args.cmd == "lan-info":
        return lan_info(args.port)
    if args.cmd == "serve-lan":
        return serve_lan(args.port)
    if args.cmd == "shell":
        return shell_command(args.action, args.lan)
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
