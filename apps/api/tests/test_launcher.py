"""The `intelsleuth` launcher (ADR 0027) with fake systemctl, npm and Python app, in a throwaway folder."""
import io
import os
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
FAKE_PYTHON = ('case "$*" in\n *app.cli\\ where) echo "$HOME/.local/share/intelsleuth" ;;\n *has-setting*) exit 1 ;;\nesac')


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
    assert "restart intelsleuth" in _calls(box) and "enable -q" not in _calls(box)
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


GVM_FAKES = {   # a normal user. $T/accounts has a line "name password" per OpenVAS account
    "id": 'case "$*" in\n -u) echo 1000 ;;\n -un) echo tester ;;\nesac',
    "sudo": 'echo "sudo $*" >> "$T/calls"; exec "$@"',
    "runuser": 'shift 3; exec "$@"',
    "dpkg": "true",
    "psql": '[ -f "$T/db-down" ] || [ ! -f "$T/accounts" ] || echo 1',
    "pg_lsclusters": 'if [ -f "$T/db-down" ]; then echo "16 main 5432 down x"; else echo "16 main 5432 online x"; fi',
    "gvm-setup": '[ ! -f "$T/db-down" ] || { echo "psql: error: connection failed"; exit 0; }\nmkdir -p "$FEED"; echo "admin x" > "$T/accounts"\n'
                 '[ -f "$T/nofeed" ] || touch "$FEED"/{1..20}.nasl; echo "User created with password \'adminpw\'."',
    "apt-get": 'echo "apt-get $*" >> "$T/calls"; case "$*" in *install*gvm*) cp "$T/gvmd" "$T/bin/gvmd"; cp "$T/gvmd" "$T/dest/usr/sbin/gvmd" ;; esac',
    "apt-cache": '[ "$2" != unknown-pkg ]',
    "pipx": 'echo "pipx $*" >> "$T/calls"',
    "setfacl": "true",
    "sleep": "true",
    "mullvad": "true",      # the Mullvad app is there, so no permission is needed
    "df": """echo; echo "x 1 1 $(cat "$T/free_kb" 2>/dev/null || echo 73400320) 1 /" """,
    "systemctl": 'echo "$*" >> "$T/calls"\ncase "$*" in\n *display-manager*) exit 0 ;;\n *is-failed*) exit 1 ;;\n'
                 ' *is-enabled*gvmd*|*is-active*gvmd*|*is-enabled*ospd*|*is-active*ospd*) [ -f "$T/up-gvmd" ] ;;\n'
                 ' "restart postgresql@16-main") rm -f "$T/db-down" ;;\n'
                 ' "restart ospd-openvas gvmd") touch "$T/up-gvmd" ;;\n *is-active*) [ -f "$T/up" ] ;;\n *restart*) touch "$T/up" ;;\nesac',
}
GVMD = """#!/bin/bash
case "$1" in
 --migrate) echo "gvmd migrate" >> "$T/calls"; rm -f "$T/old-db" ;;
 --get-users) [ ! -f "$T/old-db" ] && [ ! -f "$T/db-down" ] || exit 1; cut -d' ' -f1 "$T/accounts" ;;
 --create-user=*) u=${1#*=}; if grep -q "^$u " "$T/accounts"; then echo "User exists already." >&2; exit 1; fi
   echo "$u s3cret-$u" >> "$T/accounts"; echo "User created with password 's3cret-$u'." ;;
 --delete-user=*) echo "gvmd $*" >> "$T/calls"; sed -i "/^${1#*=} /d" "$T/accounts" ;;
esac
"""
GVM_PYTHON = """ *has-setting*) [ -f "$T/password" ] ;;
 *save-setting*) cat > "$T/${@: -1}" ;;
 *missing-tools) if [ -f "$T/missing" ]; then cat "$T/missing"; fi ;;
 *openvas-check) if [ ! -f "$T/up-gvmd" ]; then echo down; exit 1; fi
   if [ ! -f "$T/password" ] || ! grep -qx "$(cat "$T/username") $(cat "$T/password")" "$T/accounts"; then echo "wrong login"; exit 3; fi
   echo "Connected to OpenVAS." ;;
esac"""


@pytest.fixture
def gvm(box):
    """A box where OpenVAS can be installed: 8 GB of memory, 70 GB free, nothing set up."""
    t = box.tmp
    for name, body in GVM_FAKES.items():
        (t / "bin" / name).write_text("#!/bin/bash\n" + body.replace("$FEED", str(t / "dest/var/lib/openvas/plugins")) + "\n")
        (t / "bin" / name).chmod(0o755)
    (t / "gvmd").write_text(GVMD)
    (t / "gvmd").chmod(0o755)
    (t / "dest/proc").mkdir()
    (t / "dest/usr/sbin").mkdir(parents=True)
    (t / "dest/proc/meminfo").write_text("MemTotal: 8000000 kB\nSwapTotal: 0 kB\n")
    python = box.root / ".venv/bin/python"
    python.write_text(python.read_text().replace("\n *has-setting*) exit 1 ;;\nesac", "\n" + GVM_PYTHON))
    return box


def _access(box) -> Path:
    return box.tmp / "dest/etc/systemd/system/gvmd.service.d/intelsleuth-tester.conf"


def test_install_all_goes_from_nothing_to_a_connected_openvas(gvm):
    (gvm.tmp / "missing").write_text("apt nmap\napt unknown-pkg\npipx holehe\n")
    r = gvm("install", "--all")
    assert r.returncode == 0, r.stderr
    calls = _calls(gvm)
    assert "ok       OpenVAS" in r.stdout and "FAILED   Scanners" in r.stdout and "not installed: unknown-pkg" in r.stderr
    assert "-q nmap" in calls and "pipx install holehe" in calls      # one unknown package does not stop the others
    assert "enable -q ospd-openvas gvmd" in calls and "sudo systemctl restart ospd-openvas gvmd" in calls
    assert "setfacl -m u:tester:rw /run/gvmd/gvmd.sock" in _access(gvm).read_text() and "$$n" in _access(gvm).read_text()
    assert (gvm.tmp / "password").read_text() == "s3cret-intelsleuth" and (gvm.tmp / "username").read_text() == "intelsleuth"
    log = (gvm.home / ".config/intelsleuth/install.log").read_text()
    assert "adminpw" not in log + r.stdout + r.stderr and "s3cret" not in log + calls + r.stdout + r.stderr
    (gvm.tmp / "calls").write_text("")      # again, as `update` does: nothing left that needs the password
    r = gvm("install", "-y")
    assert r.returncode == 0 and "ok       OpenVAS" in r.stdout and "sudo" not in _calls(gvm)


def test_a_wrong_saved_login_is_replaced_without_leftovers(gvm):
    gvm("install", "--all")
    (gvm.tmp / "password").write_text("outdated")
    r = gvm("openvas")
    assert r.returncode == 0, r.stderr
    name = (gvm.tmp / "username").read_text()
    assert name.startswith("intelsleuth-") and (gvm.tmp / "password").read_text() == f"s3cret-{name}"
    assert (gvm.tmp / "accounts").read_text() == f"admin x\n{name} s3cret-{name}\n"
    assert f"--delete-user=intelsleuth --inheritor={name}" in _calls(gvm)                 # its scans went to the new one
    assert gvm("openvas").returncode == 0 and (gvm.tmp / "username").read_text() == name  # a login that works is kept


def test_too_little_memory_is_said_up_front(gvm):
    (gvm.tmp / "dest/proc/meminfo").write_text("MemTotal: 4000000 kB\nSwapTotal: 900000 kB\n")
    r = gvm("install", "--all")
    assert r.returncode == 0 and "skipped  OpenVAS: it needs about 8 GB" in r.stdout and "gvm" not in _calls(gvm)
    r = gvm("openvas")
    assert r.returncode == 1 and "has 5 GB" in r.stdout


def test_a_failed_feed_download_is_an_error(gvm):
    (gvm.tmp / "nofeed").touch()
    r = gvm("install", "--all")
    assert "FAILED   OpenVAS" in r.stdout and "port 873" in r.stderr
    (gvm.tmp / "nofeed").unlink()
    assert "ok       OpenVAS" in gvm("install", "--all").stdout


def test_too_little_disk_is_said_even_when_openvas_is_half_there(gvm):
    (gvm.tmp / "free_kb").write_text("3145728")
    assert "skipped  OpenVAS: it needs about 60 GB" in gvm("install", "--all").stdout
    (gvm.tmp / "dest/usr/sbin/gvmd").write_text("")
    (gvm.tmp / "dest/usr/sbin/gvmd").chmod(0o755)
    (gvm.tmp / "password").write_text("from an earlier try")
    r = gvm("openvas", "-y")
    assert r.returncode == 1 and "needs about 55 GB" in r.stdout and "gvm-setup" not in _calls(gvm)


def test_a_disk_that_fills_up_is_named_and_the_next_run_recovers(gvm):
    setup = gvm.tmp / "bin/gvm-setup"
    good = setup.read_text()      # like the real one: errors, then exit 0. The database is down afterwards
    setup.write_text('#!/bin/bash\necho "rsync: No space left on device"; echo "psql: error"; printf 1000 > "$T/free_kb"; touch "$T/db-down"\n')
    r = gvm("install", "--all")
    assert "FAILED   OpenVAS" in r.stdout and "the disk is full (0 MB free" in r.stderr
    setup.write_text(good)
    (gvm.tmp / "free_kb").unlink()
    r = gvm("openvas")
    assert r.returncode == 0 and "Starting the database" in r.stdout, r.stdout + r.stderr
    assert not (gvm.home / ".config/intelsleuth/openvas-unfinished").exists()


def test_a_download_that_was_cut_off_is_done_again(gvm):
    gvm("install", "--all")
    (gvm.tmp / "up-gvmd").unlink()                                      # not running, and the last setup never ended
    (gvm.home / ".config/intelsleuth/openvas-unfinished").touch()
    (gvm.tmp / "calls").write_text("")
    assert gvm("openvas").returncode == 0 and "sudo gvm-setup" in _calls(gvm)


def test_a_stopped_or_older_database_is_not_set_up_again(gvm):
    gvm("install", "--all")
    for broken, fixed_by in (("db-down", "restart postgresql@16-main"), ("old-db", "gvmd migrate")):
        (gvm.tmp / broken).touch()
        (gvm.tmp / "up-gvmd").unlink()
        (gvm.tmp / "calls").write_text("")
        r = gvm("openvas")
        assert r.returncode == 0, r.stderr
        assert fixed_by in _calls(gvm) and "gvm-setup" not in _calls(gvm) and "enable -q ospd-openvas gvmd" in _calls(gvm)


def test_openvas_that_was_turned_off_stays_off(gvm):
    gvm("install", "--all")
    (gvm.tmp / "up-gvmd").unlink()
    (gvm.tmp / "calls").write_text("")
    for option in ("-y", "--all"):      # -y is what `update` runs
        r = gvm("install", option)
        assert "skipped  OpenVAS: it is turned off" in r.stdout and "restart ospd" not in _calls(gvm)
    (gvm.tmp / "free_kb").write_text("5242880")
    r = gvm("openvas")
    assert r.returncode == 1 and "needs more than 10 GB" in r.stdout and "restart ospd" not in _calls(gvm)
    (gvm.tmp / "free_kb").unlink()
    assert gvm("openvas").returncode == 0 and "enable -q ospd-openvas gvmd" in _calls(gvm)


def test_plain_yes_sets_up_only_the_app(gvm):
    (gvm.tmp / "missing").write_text("apt nmap\n")
    gvm("install", "-y")
    assert "-q nmap" not in _calls(gvm) and "gvm" not in _calls(gvm)


def test_uninstall_takes_the_openvas_access_back(gvm):
    gvm("install", "--all")
    assert _access(gvm).exists()
    assert gvm("uninstall", "-y").returncode == 0 and not _access(gvm).exists()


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


def test_settings_from_stdin(monkeypatch, capsys):
    from app import settings
    monkeypatch.setattr("sys.stdin", io.StringIO("s3cret-pw"))
    settings.set_secret("openvas", "password", None)
    assert cli.main(["has-setting", "openvas", "password"]) == 1
    assert cli.main(["save-setting", "openvas", "password"]) == 0 and settings.get_secret("openvas", "password") == "s3cret-pw"
    assert cli.main(["has-setting", "openvas", "password"]) == 0 and cli.main(["save-setting", "openvas", "nope"]) == 1
    assert "s3cret-pw" not in "".join(capsys.readouterr())
    settings.set_secret("openvas", "password", None)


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
