"""Make an OpenVAS login for the app, so nobody has to open Greenbone's web page (it listens on 127.0.0.1 only; ADR 0028).

gvmd itself picks the password and prints it once: it is never in argv, the job log or an API answer.
"""
import os
import re
import secrets

from app.sdk import get_setting, run_process, save_setting

USER = "intelsleuth"
COMMAND = "intelsleuth openvas"
CREATED = re.compile(r"User created with password '([^']+)'")


def can_create() -> bool:
    """Only root can make an account without typing a password; anyone else needs the launcher in a terminal."""
    return os.geteuid() == 0


async def _create(name: str) -> tuple[str | None, str]:
    """(password, other output). gvmd's database only lets the _gvm system user in."""
    gvmd = ["gvmd", f"--create-user={name}"]
    argv = ["runuser", "-u", "_gvm", "--", *gvmd] if os.geteuid() == 0 else ["sudo", "-n", "-u", "_gvm", "--", *gvmd]
    proc = run_process(argv, allow={"runuser", "sudo"}, cwd="/", env={"LC_ALL": "C"}, offline=True)
    password, other = None, []
    async for line in proc:
        if hit := CREATED.search(line.text):
            password = hit[1]
        elif line.text.strip():
            other.append(line.text.strip())
    return password, " ".join(other)[-300:]


async def create_login() -> str:
    """Create an account in gvmd on this machine and store it in the plugin settings. Returns its name."""
    if get_setting("connection") == "tls" and str(get_setting("tls_host")) not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("OpenVAS runs on another machine (TLS host in the settings): make the login there")
    name = USER
    password, output = await _create(name)
    if password is None and "exists already" in output:   # its password is lost; keep the old account and its scans
        name = f"{USER}-{secrets.token_hex(2)}"
        password, output = await _create(name)
    if password is None:
        raise ValueError(f"could not make the login: {output or 'no answer from gvmd'}. Run this in a terminal on this machine "
                         f"instead: {COMMAND}")
    save_setting("password", password)
    save_setting("username", name)
    return name
