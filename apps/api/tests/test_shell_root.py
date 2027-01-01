"""nmap scans that need root: typed into the user's shell with sudo, with the scope and Mullvad checks (ADR 0034)."""
import json
import shlex
import time
from pathlib import Path

import pytest

from app import sdk, shell, shell_access, shell_root, vpn  # noqa: F401 - sdk has to come before process
from app import process
from test_shell import LOGIN, URL, _open, _until, client  # noqa: F401 - client is a fixture

SAMPLE = Path(__file__).parent / "fixtures/nmap_sample.xml"
SYN = {"selection": {"scan_type": "syn"}}


@pytest.fixture
def scanner(client, monkeypatch, tmp_path):  # noqa: F811
    """The app is not root. A stand-in for `sudo nmap` asks for the password, scans until `finish` exists, writes XML.
    It ignores Ctrl+C when the file `stubborn` exists."""
    fake = tmp_path / "fake-sudo"
    fake.write_text(f"""#!/bin/sh
[ -e {tmp_path}/stubborn ] && trap '' INT
stty -echo; printf 'password: ' >&2; read -r pw; stty echo; echo
[ "$pw" = s3cret ] || exit 1
while [ "$1" != -oX ]; do shift; done
echo scanning; echo '<nmaprun>' > "$2"
while [ ! -e {tmp_path}/finish ]; do sleep 0.05; done
cat {SAMPLE} > "$2"
""")
    fake.chmod(0o755)
    monkeypatch.setattr(shell_root, "command", lambda argv: shlex.join([str(fake), *argv]))
    monkeypatch.setattr(process, "which", lambda prog: f"/usr/bin/{prog}")
    monkeypatch.setattr(process.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(shell, "account", lambda u=shell.pwd.getpwuid(shell.os.getuid()): u)
    monkeypatch.setattr(shell_root, "POLL_SECONDS", 0.05)
    monkeypatch.setattr(shell_root, "START_SECONDS", 1.0)
    monkeypatch.setattr(shell_root, "SETTLE_SECONDS", 0.3)
    shell_access.turn_on()
    case = client.post("/api/v1/cases", json={"name": "root", "scope": "192.0.2.0/24"}).json()["id"]
    client.case, client.tmp = case, tmp_path
    client.ip = _ip(client, "192.0.2.10")
    return client


def _ip(c, value: str) -> int:
    return c.post(f"/api/v1/cases/{c.case}/entities", json={"type": "ip", "value": value}).json()["id"]


def _scan(c, sid: str | None, entity: int | None = None, opts: dict = SYN):
    return c.post(f"/api/v1/cases/{c.case}/jobs", json={"transform": "nmap.custom_scan", "entity_ids": [entity or c.ip],
                                                        "options": opts, "shell_id": sid})


def _scanning(c, password: str = "s3cret") -> tuple[str, dict]:
    """Start a scan in a new shell and type the password. Returns (shell id, job)."""
    sid = _open(c).json()["id"]
    job = _scan(c, sid).json()
    _until(lambda: b"password: " in shell._shells[sid]._output)
    c.post(f"{URL}/{sid}/input", json={"data": password + "\r"})
    if password == "s3cret":
        _until(lambda: b"scanning" in shell._shells[sid]._output)
    return sid, job


def _alive(c) -> bool:
    return any(str(c.tmp / "fake-sudo").encode() in f.read_bytes() for f in Path("/proc").glob("[0-9]*/cmdline") if f.exists())


def _end(c, job: dict) -> dict:
    _until(lambda: c.get(f"/api/v1/jobs/{job['id']}").json()["status"] not in ("queued", "running"), 15)
    return c.get(f"/api/v1/jobs/{job['id']}").json()


def test_root_scan_reaches_the_graph_and_the_history(scanner):
    sid, job = _scanning(scanner)
    assert scanner.get(URL).json()["working"] == sid
    assert _scan(scanner, sid).status_code == 202                       # a second one in the same shell is refused, not typed
    assert "already running" in _end(scanner, {"id": job["id"] + 1})["error"]
    (scanner.tmp / "finish").touch()
    done = _end(scanner, job)
    assert done["status"] == "succeeded", done["error"]
    nodes = {n["value"] for n in scanner.get(f"/api/v1/cases/{scanner.case}/graph").json()["nodes"]}
    assert "192.0.2.10:22/tcp" in nodes
    log = scanner.get(f"/api/v1/jobs/{job['id']}/stream").text
    assert "$ sudo nmap -sS" in log and "s3cret" not in log + json.dumps(done) and sid not in json.dumps(done)
    scans = scanner.post("/api/v1/plugins/nmap/actions/history", json={"case_id": scanner.case, "params": {}}).json()["scans"]
    assert len(scans) == 1 and scans[0]["open_ports"] > 0
    sh = shell._shells[sid]
    assert not sh.working and sh.at_prompt() and scanner.get(URL).json()["working"] is None


def test_wrong_password_fails_the_run(scanner):
    sid, job = _scanning(scanner, "wrong")
    done = _end(scanner, job)
    assert done["status"] == "failed" and "did not finish" in done["error"] and not shell._shells[sid].working


@pytest.mark.parametrize("stubborn", [False, True])
def test_cancel_stops_it(scanner, stubborn, monkeypatch):
    if stubborn:                                                        # Ctrl+C does not help: the terminal is closed
        (scanner.tmp / "stubborn").touch()
        monkeypatch.setattr(shell_root, "STOP_SECONDS", 1.0)
    sid, job = _scanning(scanner)
    assert scanner.post(f"/api/v1/jobs/{job['id']}/cancel").json()["status"] == "cancelled"
    assert not _alive(scanner) and (sid in shell._shells) is not stubborn


def test_it_stops_when_the_vpn_drops(scanner, monkeypatch):
    state = {"now": "mullvad"}

    async def status(max_age: float = 0) -> vpn.Status:
        return vpn.Status(state["now"], dns="ok")
    monkeypatch.setattr(vpn, "required", lambda: True)
    monkeypatch.setattr(vpn, "status", status)
    monkeypatch.setattr(vpn, "WATCH_SECONDS", 0.05)
    sid, job = _scanning(scanner)
    state["now"] = "not_mullvad"
    done = _end(scanner, job)
    assert done["status"] == "failed" and "VpnError: stopped" in done["error"] and not _alive(scanner)
    before = bytes(shell._shells[sid]._output)
    done = _end(scanner, _scan(scanner, sid).json())                    # and without the VPN nothing is typed
    assert "VpnError: blocked" in done["error"] and bytes(shell._shells[sid]._output) == before


def test_closing_the_shell_ends_it(scanner):
    sid, job = _scanning(scanner)
    scanner.delete(f"{URL}/{sid}?leaving=true")                         # a page reload does not
    assert sid in shell._shells
    scanner.delete(f"{URL}/{sid}")
    assert "shell was closed" in _end(scanner, job)["error"] and not _alive(scanner)


def test_suspending_it_is_not_finishing_it(scanner):
    sid, job = _scanning(scanner)
    scanner.post(f"{URL}/{sid}/input", json={"data": "\x1a"})           # Ctrl+Z
    _until(lambda: shell._shells[sid].at_prompt())
    time.sleep(1.2)
    assert scanner.get(f"/api/v1/jobs/{job['id']}").json()["status"] == "running"
    assert scanner.post(f"/api/v1/jobs/{job['id']}/cancel").json()["status"] == "cancelled"
    assert not _alive(scanner)


def test_who_may_and_what(scanner):
    sid = _open(scanner).json()["id"]
    assert _scan(scanner, sid, _ip(scanner, "198.51.100.1")).status_code == 403      # out of scope
    assert _scan(scanner, "nope").status_code == 404
    with_login = scanner.cookies
    scanner.cookies = {}
    scanner.post("/api/v1/auth/login", json={"username": "admin", "password": LOGIN})
    assert _scan(scanner, sid).status_code == 404                                    # another login's shell
    scanner.cookies = with_login
    assert "needs root" in _end(scanner, _scan(scanner, None).json())["error"]       # no shell
    shell_access.turn_off()
    assert _scan(scanner, sid).status_code == 403


def test_command_line(monkeypatch):
    argv = ["nmap", "-sS", "-oX", "/home/me/my data/x.xml", "192.0.2.1"]
    assert shell_root.command(argv) == "sudo nmap -sS -oX '/home/me/my data/x.xml' 192.0.2.1"
    for bad in ["a\rid", "a\x03", "x" * 5000]:
        with pytest.raises(shell.ShellError):
            shell_root.command(["nmap", bad])
