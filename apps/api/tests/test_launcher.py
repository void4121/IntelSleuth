"""The `intelsleuth` launcher (ADR 0027) with fake systemctl, npm and Python app, in a throwaway folder."""
import os
import socket
import subprocess
from pathlib import Path

import pytest

from app import cli, lan, tunnel

SCRIPT = Path(__file__).resolve().parents[3] / "intelsleuth"
FAKES = {
    "systemctl": 'echo "$*" >> "$T/calls"\ncase "$*" in\n *is-active*display-manager*) exit 0 ;;\n *is-active*) [ -f "$T/up" ] ;;\n'
                 ' *is-failed*) exit 1 ;;\n *is-enabled*) exit 1 ;;\n *restart*|*" start "*) touch "$T/up" ;;\n *stop*|*--now*) rm -f "$T/up" ;;\nesac',
    "npm": 'case "$1" in run) mkdir -p dist; echo ok > dist/index.html ;; esac',
    "node": 'echo 22',
    "nmcli": 'case "$*" in *show*) echo "abc-1:wireguard:intelsleuth" ;; *) echo "nmcli $*" >> "$T/calls" ;; esac',
    "journalctl": 'true',
}
FAKE_PYTHON = ('case "$*" in\n *app.cli\\ where) echo "$HOME/.local/share/intelsleuth" ;;\n *lan-setup) [ ! -f "$T/public" ] ;;\n'
               ' *lan-info) echo "open https://192.168.1.20" ;;\nesac')


@pytest.fixture
def box(tmp_path, monkeypatch):
    """run(*args) -> result. The port check is pointed at a port this test holds open while the fake service is up."""
    root, bin_, home = tmp_path / "code", tmp_path / "bin", tmp_path / "home"
    for d in (root / "apps/web", root / "apps/api", root / ".venv/bin", bin_, home / ".local/share/intelsleuth",
              tmp_path / "dest/run/systemd/system"):
        d.mkdir(parents=True)
    (home / ".local/share/intelsleuth/osint.db").write_text("cases")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        text = SCRIPT.read_text().replace("PORT=8000", f"PORT={s.getsockname()[1]}")
        text = text.replace("port_open() {", 'port_open() { [ -f "$T/up" ] || [ -f "$T/busy" ] || return 1;')
        (root / "intelsleuth").write_text(text)
        for name, body in FAKES.items():
            (bin_ / name).write_text(f"#!/bin/bash\n{body}\n")
        (root / ".venv/bin/python").write_text(f"#!/bin/bash\n{FAKE_PYTHON}\n")
        for f in (root / "intelsleuth", root / ".venv/bin/python", *bin_.iterdir()):
            f.chmod(0o755)
        env = {"PATH": f"{bin_}:{os.environ['PATH']}", "HOME": str(home), "T": str(tmp_path), "INTELSLEUTH_DESTDIR": str(tmp_path / "dest"),
               "OSINT_MAX_JOBS": "3 4"}

        def run(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run([str(root / "intelsleuth"), *args], env=env, capture_output=True, text=True, timeout=30,
                                  stdin=subprocess.DEVNULL)
        run.tmp, run.home, run.root = tmp_path, home, root  # type: ignore[attr-defined]
        yield run


def _conf(box) -> Path:
    return box.tmp / "dest/etc/intelsleuth" if os.getuid() == 0 else box.home / ".config/intelsleuth"


def _calls(box) -> str:
    return (box.tmp / "calls").read_text()


def test_install_starts_local_and_with_the_pc(box):
    r = box("install", "-y")
    assert r.returncode == 0, r.stderr
    assert "only this PC" in r.stdout and (_conf(box) / "mode").read_text() == "local\n"
    assert "enable -q intelsleuth" in _calls(box) and "restart intelsleuth" in _calls(box)
    env = _conf(box) / "env"
    assert env.stat().st_mode & 0o777 == 0o600 and "OSINT_MAX_JOBS=3\\ 4" in env.read_text()


def test_mode_is_remembered_and_kept_by_reinstall(box):
    assert box("install", "-y", "--no-autostart").returncode == 0
    r = box("start", "--lan")
    assert r.returncode == 0 and "https://192.168.1.20" in r.stdout
    assert "already running" in box("start").stdout
    (box.tmp / "calls").unlink()
    assert box("install", "-y").returncode == 0 and (_conf(box) / "mode").read_text() == "lan\n"
    assert "enable" not in _calls(box)


def test_refused_lan_keeps_the_old_mode_running(box):
    box("install", "-y")
    (box.tmp / "public").touch()
    assert box("start", "--lan").returncode == 1
    assert (_conf(box) / "mode").read_text() == "local\n" and (box.tmp / "up").exists()


def test_install_refuses_while_a_terminal_runs_it(box):
    (box.tmp / "busy").touch()
    r = box("install", "-y")
    assert r.returncode == 1 and "Ctrl+C" in r.stderr and not _conf(box).exists()


@pytest.mark.parametrize("args", [("-y",), ("-y", "--delete-data")])
def test_uninstall_keeps_cases_and_vpn_without_a_typed_confirmation(box, args):
    box("install", "-y")
    r = box("uninstall", *args)
    assert r.returncode == 0, r.stderr
    assert (box.home / ".local/share/intelsleuth/osint.db").exists()
    assert "nmcli connection delete uuid abc-1" in r.stdout and "nmcli" not in _calls(box)
    assert not (box.tmp / "up").exists() and not _conf(box).exists() and not (box.root / ".venv").exists()


def test_unknown_input(box):
    assert box("strat").returncode == 1 and box("start", "--wan").returncode == 1 and box("autostart", "x").returncode == 1
    assert box("help").returncode == 0


def test_syntax():
    assert subprocess.run(["bash", "-n", str(SCRIPT)]).returncode == 0


def test_public_machine_is_refused(monkeypatch, capsys):
    monkeypatch.setattr(lan.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, "10.0.0.4 8.8.8.8 2001:4860::1 \n", ""))
    assert lan.public_addresses() == ["8.8.8.8"]
    monkeypatch.setattr(lan, "serve", lambda port: pytest.fail("served"))
    assert cli.main(["lan-setup"]) == 1 and cli.main(["serve-lan"]) == 1
    assert "ssh -L" in capsys.readouterr().err


async def _client_check() -> None:
    await tunnel._check_client("127.0.0.1")


def test_no_tunnel_on_a_public_machine(monkeypatch):
    import asyncio
    monkeypatch.setattr(lan, "public_addresses", lambda: ["8.8.8.8"])
    with pytest.raises(tunnel.TunnelError, match="cut off SSH"):
        asyncio.run(_client_check())
