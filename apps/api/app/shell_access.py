"""Who may open a real shell on this machine from the web UI (ADR 0029, 0032).

Off until someone turns it on in a terminal on the machine itself; after that the normal login is enough.
The setting lives next to the launcher's, outside the data folder: a login to the web UI can restore a backup of the
data folder, and must not be able to turn this on that way. No API route writes it.
"""
import json
import os
from pathlib import Path

from . import addresses, config


def _file() -> Path:
    if folder := os.environ.get("OSINT_CONFIG_DIR"):  # tests
        return Path(folder) / "shell.json"
    return (Path("/etc/intelsleuth") if os.geteuid() == 0 else Path.home() / ".config" / "intelsleuth") / "shell.json"


def is_on() -> bool:
    """Is the shell allowed? Anything unreadable counts as off."""
    try:
        # files from before ADR 0031/0032 say "lan" or also hold a password hash, which is no longer used
        return json.loads(_file().read_text())["mode"] in ("local", "lan")
    except (OSError, ValueError, KeyError, TypeError):
        return False


def turn_on() -> None:
    """Allow shells for whoever is logged in."""
    path = _file()
    path.parent.mkdir(parents=True, exist_ok=True)
    new = path.with_suffix(".new")
    new.unlink(missing_ok=True)
    new.touch(mode=0o600)
    new.write_text(json.dumps({"mode": "local"}))
    new.replace(path)


def turn_off() -> None:
    _file().unlink(missing_ok=True)


def refusal(client: str) -> str:
    """Why this client can't have a shell, or "" if it can once logged in."""
    if config.AUTH_DISABLED:
        return "The shell needs the login, which is turned off (OSINT_AUTH_DISABLED)."
    if not is_on():
        return "The shell is off. Turn it on in a terminal on the machine that runs IntelSleuth."
    if not addresses.is_loopback(client):
        return "The shell only works on the machine that runs IntelSleuth, or through ssh -L."
    return ""
