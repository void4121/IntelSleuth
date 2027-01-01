"""The `intelsleuth` launcher (ADR 0027) with fake systemctl, npm and Python app, in a throwaway folder."""
import io
import os
import pty
import socket
import subprocess
from pathlib import Path

import pytest

from app import addresses, cli, tunnel

SCRIPT = Path(__file__).resolve().parents[3] / "intelsleuth"
FAKES = {
    "systemctl": 'echo "$*" >> "$T/calls"\ncase "$*" in\n *is-active*display-manager*) exit 0 ;;\n *is-active*) [ -f "$T/up" ] ;;\n'
                 ' *is-failed*) exit 1 ;;\n *is-enabled*) exit 1 ;;\n *restart*|*" start "*) touch "$T/up" ;;\n *stop*|*--now*) rm -f "$T/up" ;;\nesac',
    "npm": 'case "$1" in run) mkdir -p dist; echo ok > dist/index.html ;; esac',
    "node": 'echo 22',
    "nmcli": 'case "$*" in *show*) echo "abc-1:wireguard:intelsleuth" ;; *) echo "nmcli $*" >> "$T/calls" ;; esac',
    "journalctl": 'true',
}
FAKE_PYTHON = ('case "$*" in\n *app.cli\\ where) echo "$HOME/.local/share/intelsleuth" ;;\nesac')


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

        def run(*args: str, typed: str | None = None) -> subprocess.CompletedProcess[str]:
            """`typed`: answer questions as in a terminal; without it there is none."""
            keyboard, stdin = pty.openpty()
            try:
                os.write(keyboard, (typed or "").encode())
                return subprocess.run([str(root / "intelsleuth"), *args], env=env, capture_output=True, text=True, timeout=30,
                                      stdin=stdin if typed is not None else subprocess.DEVNULL)
            finally:
                os.close(keyboard)
                os.close(stdin)
        run.tmp, run.home, run.root = tmp_path, home, root  # type: ignore[attr-defined]
        yield run


def _conf(box) -> Path:
    return box.tmp / "dest/etc/intelsleuth" if os.getuid() == 0 else box.home / ".config/intelsleuth"


def _calls(box) -> str:
    return (box.tmp / "calls").read_text()


def test_install_starts_local_and_with_the_pc(box):
    r = box("install", "-y")
    assert r.returncode == 0, r.stderr
    assert "ssh -L" in r.stdout and not (_conf(box) / "mode").exists()
    assert "enable -q intelsleuth" in _calls(box) and "restart intelsleuth" in _calls(box)
    env = _conf(box) / "env"
    assert env.stat().st_mode & 0o777 == 0o600 and "OSINT_MAX_JOBS=3\\ 4" in env.read_text()


@pytest.mark.parametrize("command", [("install", "-y"), ("start",)])   # `update` ends in `install --yes`
def test_a_box_that_was_open_to_the_network_is_closed(box, command):
    box("install", "-y", "--no-autostart")
    (_conf(box) / "mode").write_text("lan\n")
    tls = box.home / ".local/share/intelsleuth/tls"
    tls.mkdir()
    for name in ("cert.pem", "key.pem"):
        (tls / name).touch()
    (box.tmp / "calls").unlink()
    r = box(*command)   # the old process is still running: it has to be replaced
    assert r.returncode == 0 and "no longer open" in r.stdout and "ssh -L" in r.stdout
    assert "restart intelsleuth" in _calls(box) and "enable" not in _calls(box)
    assert not tls.exists() and not (_conf(box) / "mode").exists()
    assert (box.home / ".local/share/intelsleuth/osint.db").read_text() == "cases"
    assert "already running" in box("start").stdout


def test_lan_option_points_to_ssh(box):
    box("install", "-y")
    for args in (("start", "--lan"), ("shell", "on", "--lan")):
        r = box(*args)
        assert r.returncode == 1 and "ssh -L" in r.stderr
    assert box("start", "--local").returncode == 0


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


GVM_FAKES = {   # a normal user, not yet in _gvm, whose OpenVAS still has the accounts earlier versions made
    "id": 'case "$*" in\n -u) echo 1000 ;;\n -un|-gn) echo tester ;;\n "-nG tester") echo "tester $(cat "$T/joined" 2>/dev/null)" ;;\n -nG) echo tester ;;\nesac',
    "getent": 'case "$1" in group) echo "_gvm:x:130:" ;; esac',
    "sudo": 'echo "sudo $*" >> "$T/calls"; exec "$@"',
    "usermod": 'echo _gvm > "$T/joined"',
    "runuser": 'case "$*" in *--get-users*) printf "admin\\nintelsleuth\\nintelsleuth-1a2b\\nintelsleuth-team\\n" ;;\n'
               ' *--new-password=*) echo "${@: -1}" | cut -d= -f2 > "$T/good" ;;\nesac',
    "sg": 'echo "sg $*" >> "$T/calls"; exec bash -c "$3"',
}
GVM_PYTHON = (' *has-setting*) [ -f "$T/login" ] ;;\n *get-setting*) cat "$T/username" ;;\n'
              ' *use_login) cat > "$T/given"; grep -qx "password=$(cat "$T/good")" "$T/given" || exit 1; mv "$T/given" "$T/login" ;;\nesac')


@pytest.fixture
def gvm_box(box):
    for name, body in GVM_FAKES.items():
        (box.tmp / "bin" / name).write_text(f"#!/bin/bash\n{body}\n")
        (box.tmp / "bin" / name).chmod(0o755)
    python = box.root / ".venv/bin/python"
    python.write_text(python.read_text().replace("\nesac", f"\n{GVM_PYTHON}"))
    (box.tmp / "good").write_text("s3cret-pw\n")
    (box.tmp / "username").write_text("admin\n")   # the manifest default
    box("install", "-y")
    return box


def test_openvas_signs_in_with_the_main_account(gvm_box):
    box = gvm_box
    r = box("openvas", typed="\nwrong\ns3cret-pw\nn\nn\n")   # default account, one typo, keep both old accounts
    assert r.returncode == 0, r.stderr
    assert (box.tmp / "login").read_text() == "username=admin\npassword=s3cret-pw\n"
    calls = _calls(box)
    assert "sudo usermod -aG _gvm tester" in calls and "restart intelsleuth" in calls.partition("usermod")[2]
    assert "s3cret-pw" not in calls + r.stdout + r.stderr
    assert "--new-password" not in calls and "--create-user" not in calls and "--delete-user" not in calls
    assert "already signs in to OpenVAS as admin" in box("openvas").stdout
    assert _calls(box).count("usermod") == 1
    box("run")   # the service's own process is not in the group yet
    assert "sg _gvm -c exec sg tester -c" in _calls(box)


def test_openvas_switches_from_the_separate_account(gvm_box):
    box = gvm_box
    (box.tmp / "login").write_text("old")
    (box.tmp / "username").write_text("intelsleuth-1a2b\n")
    assert "in a terminal" in box("openvas").stdout and (box.tmp / "login").read_text() == "old"
    assert box("openvas", typed="n\n").returncode == 0 and (box.tmp / "login").read_text() == "old"
    r = box("openvas", typed="y\n\ns3cret-pw\ny\ny\n")
    assert r.returncode == 0 and "username=admin" in (box.tmp / "login").read_text()
    calls = _calls(box)
    for name in ("intelsleuth", "intelsleuth-1a2b"):
        assert f"gvmd --delete-user={name} --inheritor=admin\n" in calls
    assert "--delete-user=intelsleuth-team" not in calls


def test_openvas_password_is_only_reset_after_a_yes(gvm_box):
    box = gvm_box
    assert box("openvas", typed="\n\n\n").returncode == 1 and (box.tmp / "good").read_text() == "s3cret-pw\n"
    r = box("openvas", typed="\n\ny\nn3w $pw'\nn3w $pw'\nn\nn\n")
    assert r.returncode == 0, r.stderr
    assert "password=n3w $pw'\n" in (box.tmp / "login").read_text() and "n3w" not in _calls(box) + r.stdout + r.stderr


def _vpn_box(box) -> Path:
    """A normal user; NetworkManager says yes as soon as the rule exists. Returns where the rule goes."""
    rules = box.tmp / "dest/etc/polkit-1/rules.d"
    rules.mkdir(parents=True)
    fakes = {"id": GVM_FAKES["id"], "sudo": GVM_FAKES["sudo"], "ip": 'echo "ip $*" >> "$T/calls"; [ ! -f "$T/nowg" ]', "systemd-detect-virt": "exit 0",
             "nmcli": f'case "$*" in *permissions) [ -f {rules}/*.rules ] && a=yes || a=auth\n'
                      'for p in network-control settings.modify.system; do echo "org.freedesktop.NetworkManager.$p:$a"; done ;; esac'.replace("\\n", "\n")}
    for name, body in fakes.items():
        (box.tmp / "bin" / name).write_text(f"#!/bin/bash\n{body}\n")
        (box.tmp / "bin" / name).chmod(0o755)
    return rules / "49-intelsleuth-tester.rules"


def test_vpn_gives_one_user_the_permission_and_takes_it_back(box):
    rule = _vpn_box(box)
    r = box("vpn")
    assert r.returncode == 0, r.stderr
    text = rule.read_text()
    assert 'subject.user == "tester"' in text and text.count("action.id ==") == 2 and rule.stat().st_mode & 0o777 == 0o644
    assert box("vpn", "--off").returncode == 0 and not rule.exists()
    box("vpn")
    assert box("uninstall", "-y").returncode == 0 and not rule.exists()


def test_vpn_explains_a_container_without_wireguard(box):
    _vpn_box(box)
    (box.tmp / "nowg").touch()
    r = box("vpn")
    assert r.returncode == 1 and "modprobe wireguard" in r.stdout and "On the host" in r.stdout


def test_vpn_refuses_a_user_name_that_could_change_the_rule(box):
    rule = _vpn_box(box)
    fake = box.tmp / "bin/id"
    fake.write_text(fake.read_text().replace("echo tester ;;", "echo 'x\"||true' ;;", 1))
    assert box("vpn").returncode == 1 and not list(rule.parent.iterdir())


def test_plugin_settings_and_actions(monkeypatch, capsys):
    from app import settings
    settings.set_secret("openvas", "password", None)
    assert cli.main(["has-setting", "openvas", "password"]) == 1
    settings.set_secret("openvas", "password", "s3cret-pw")
    assert cli.main(["has-setting", "openvas", "password"]) == 0 and cli.main(["get-setting", "openvas", "password"]) == 1
    assert cli.main(["get-setting", "openvas", "tls_port"]) == 0 and capsys.readouterr().out == "9390\n"
    settings.set_value("openvas", "socket_path", "/nonexistent/s")
    monkeypatch.setattr("sys.stdin", io.StringIO("username=admin\npassword=s3=x\n"))
    assert cli.main(["action", "openvas", "use_login"]) == 1 and cli.main(["action", "openvas", "nope"]) == 1
    err = capsys.readouterr().err
    assert "is OpenVAS running" in err and "s3=x" not in err
    assert settings.get_secret("openvas", "password") == "s3cret-pw"   # the old login stays
    settings.set_secret("openvas", "password", None)
    settings.set_value("openvas", "socket_path", None)


def test_unknown_input(box):
    assert box("strat").returncode == 1 and box("start", "--wan").returncode == 1 and box("autostart", "x").returncode == 1
    assert box("help").returncode == 0


def test_syntax():
    assert subprocess.run(["bash", "-n", str(SCRIPT)]).returncode == 0


def test_public_addresses(monkeypatch):
    monkeypatch.setattr(addresses.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, "10.0.0.4 8.8.8.8 2001:4860::1 \n", ""))
    assert addresses.public_addresses() == ["8.8.8.8"]


async def _client_check() -> None:
    await tunnel._check_client("127.0.0.1")


def test_no_tunnel_on_a_public_machine(monkeypatch):
    import asyncio
    monkeypatch.setattr(addresses, "public_addresses", lambda: ["8.8.8.8"])
    with pytest.raises(tunnel.TunnelError, match="cut off SSH"):
        asyncio.run(_client_check())
