"""Who may open a real shell on this machine from the web UI (ADR 0029).

Off until someone turns it on in a terminal on the machine itself, where they also choose a separate shell password.
The setting lives next to the launcher's, outside the data folder: a login to the web UI can restore a backup of the
data folder, and must not be able to turn this on or replace the password that way. No API route writes it.
"""
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from . import auth, config, lan

Mode = Literal["off", "local", "lan"]


@dataclass(frozen=True)
class Access:
    mode: Mode = "off"          # local = only browsers on this machine (or through an SSH tunnel); lan = also other PCs
    password_hash: str = ""


def _file() -> Path:
    if folder := os.environ.get("OSINT_CONFIG_DIR"):  # tests
        return Path(folder) / "shell.json"
    return (Path("/etc/intelsleuth") if os.geteuid() == 0 else Path.home() / ".config" / "intelsleuth") / "shell.json"


def load() -> Access:
    """The current setting; anything unreadable or incomplete counts as off."""
    try:
        raw = json.loads(_file().read_text())
        mode, hashed = raw["mode"], raw["password_hash"]
    except (OSError, ValueError, KeyError, TypeError):
        return Access()
    return Access(mode, hashed) if mode in ("local", "lan") and isinstance(hashed, str) and hashed else Access()


def turn_on(mode: Literal["local", "lan"], password: str) -> None:
    """Allow shells with this password. Raises ValueError for a short password."""
    if len(password) < auth.MIN_PASSWORD:
        raise ValueError(f"password must be at least {auth.MIN_PASSWORD} characters")
    path = _file()
    path.parent.mkdir(parents=True, exist_ok=True)
    new = path.with_suffix(".new")
    new.unlink(missing_ok=True)
    new.touch(mode=0o600)
    new.write_text(json.dumps({"mode": mode, "password_hash": auth.hash_password(password)}))
    new.replace(path)


def turn_off() -> None:
    _file().unlink(missing_ok=True)


def refusal(access: Access, client: str, https: bool) -> str:
    """Why this client can't have a shell, or "" if it may ask for one (it still needs the shell password)."""
    if config.AUTH_DISABLED:
        return "The shell needs the login, which is turned off (OSINT_AUTH_DISABLED)."
    if access.mode == "off":
        return "The shell is off. Turn it on in a terminal on the machine that runs IntelSleuth."
    if lan.is_loopback(client):
        return ""
    if access.mode != "lan":
        return "The shell is only on for the machine that runs IntelSleuth, not for other PCs."
    if not https or not lan.is_local_client(client):
        return "The shell needs an HTTPS connection from your own network."
    return ""
