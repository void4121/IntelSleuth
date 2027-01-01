"""Real shell in the web UI: off by default, who gets in, own password, tied to the login, terminal behaviour (ADR 0029)."""
import base64
import json
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from app import auth, cli, config, shell, shell_access
from app.db import SessionLocal
from app.main import app
from app.models import User, UserSession

LOGIN, SECRET = "correct horse battery", "another long secret"
URL = "/api/v1/shell"


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("OSINT_CONFIG_DIR", str(tmp_path / "conf"))
    monkeypatch.setattr(config, "AUTH_DISABLED", False)
    monkeypatch.setattr(shell, "CHECK_SECONDS", 0.1)
    monkeypatch.setattr(shell, "_program", lambda user: "/bin/sh")
    auth.throttle._fails.clear()
    with TestClient(app, client=("127.0.0.1", 5000)) as c:
        with SessionLocal() as db:
            db.execute(delete(UserSession))
            db.execute(delete(User))
            db.commit()
        c.post("/api/v1/auth/setup", json={"username": "admin", "password": LOGIN})
        yield c
        c.portal.call(_close_all)


async def _close_all() -> None:
    shell.close_all()


def _open(c: TestClient, password: str = SECRET, **extra):
    return c.post(URL, json={"password": password, **extra})


def _gone(shell_id: str, seconds: float = 5) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end and shell_id in shell._shells:
        time.sleep(0.05)
    return shell_id not in shell._shells


def _output(body: str) -> str:
    return b"".join(base64.b64decode(json.loads(line[6:])) for line in body.splitlines() if line.startswith('data: "')).decode()


def test_off_by_default_and_no_route_turns_it_on(client):
    assert "off" in client.get(URL).json()["refusal"]
    assert _open(client).status_code == 403 and not shell._shells
    writers = [p for p in app.openapi()["paths"] if p.startswith(URL)]
    assert sorted(writers) == [URL, URL + "/{shell_id}", URL + "/{shell_id}/input", URL + "/{shell_id}/size", URL + "/{shell_id}/stream"]


def test_needs_login_and_its_own_password(client):
    shell_access.turn_on(SECRET)
    assert _open(client, LOGIN).status_code == 403          # the login password is not enough
    assert client.post(URL, json={"password": SECRET}, headers={"origin": "https://evil.test"}).status_code == 403
    with TestClient(app, client=("127.0.0.1", 1)) as stranger:
        assert _open(stranger).status_code == 401
        assert stranger.get(URL).status_code == 401
    assert not shell._shells


def test_wrong_passwords_are_limited_without_locking_the_login(client):
    shell_access.turn_on(SECRET)
    assert [_open(client, "wrong password").status_code for _ in range(auth.MAX_FAILS)] == [403] * auth.MAX_FAILS
    assert _open(client).status_code == 429
    assert client.post("/api/v1/auth/login", json={"username": "admin", "password": LOGIN}).status_code == 200


@pytest.mark.parametrize("mode,host,ok", [
    ("local", "127.0.0.1", True), ("local", "::1", True), ("local", "192.168.1.5", False), ("local", "8.8.8.8", False),
    ("local", "", False), ("off", "127.0.0.1", False)])
def test_who_may_ask(monkeypatch, mode, host, ok):
    monkeypatch.setattr(config, "AUTH_DISABLED", False)
    assert (shell_access.refusal(shell_access.Access(mode, "x"), host) == "") is ok


def test_refused_without_login_system(monkeypatch):
    monkeypatch.setattr(config, "AUTH_DISABLED", True)
    assert shell_access.refusal(shell_access.Access("local", "x"), "127.0.0.1")


def test_runs_commands_on_a_real_terminal(client, monkeypatch):
    monkeypatch.setenv("OSINT_SECRET_THING", "leaked")
    shell_access.turn_on(SECRET)
    case = client.post("/api/v1/cases", json={"name": "sh"}).json()["id"]
    sid = _open(client, cols=101, rows=33, case_id=case).json()["id"]
    line = "stty size; test -t 0 && echo is-a-tty; echo caf\u00e9; echo env=$OSINT_SECRET_THING.; sleep 30\r"
    assert client.post(f"{URL}/{sid}/input", json={"data": line}).status_code == 204
    time.sleep(0.8)
    client.post(f"{URL}/{sid}/size", json={"cols": 90, "rows": 20})
    client.post(f"{URL}/{sid}/input", json={"data": "\x03"})          # Ctrl+C ends sleep, not the shell
    client.post(f"{URL}/{sid}/input", json={"data": "stty size; sleep 1; exit\r"})
    out = _output(client.get(f"{URL}/{sid}/stream").text)              # ends because the shell exits
    assert "33 101" in out and "20 90" in out and "is-a-tty\r\n" in out and "caf\u00e9\r\n" in out and "env=.\r\n" in out
    assert _gone(sid) and client.post(f"{URL}/{sid}/input", json={"data": "x"}).status_code == 404
    log = client.get(f"/api/v1/cases/{case}/activity").json()
    assert log[0]["action"] == "shell.open" and "stty" not in json.dumps(log)


def test_another_login_cannot_use_it(client):
    shell_access.turn_on(SECRET)
    sid = _open(client).json()["id"]
    with TestClient(app, client=("127.0.0.1", 1)) as other:
        other.post("/api/v1/auth/login", json={"username": "admin", "password": LOGIN})
        assert other.post(f"{URL}/{sid}/input", json={"data": "id\r"}).status_code == 404
        assert other.get(f"{URL}/{sid}/stream").status_code == 404


@pytest.mark.parametrize("how", ["logout", "off", "new password", "nobody watching", "close"])
def test_ends(client, monkeypatch, how):
    shell_access.turn_on(SECRET)
    sid = _open(client).json()["id"]
    proc = shell._shells[sid]._proc
    if how == "logout":
        client.post("/api/v1/auth/logout")
    elif how == "off":
        shell_access.turn_off()
    elif how == "new password":
        shell_access.turn_on(SECRET + "2")
    elif how == "nobody watching":
        monkeypatch.setattr(shell, "DETACH_SECONDS", 0.1)
    else:
        assert client.delete(f"{URL}/{sid}").status_code == 204
    assert _gone(sid)
    proc.wait(5)


def test_limit_and_output_buffer(client, monkeypatch):
    monkeypatch.setattr(shell, "MAX_SHELLS", 1)
    monkeypatch.setattr(shell, "BUFFER_BYTES", 1000)
    shell_access.turn_on(SECRET)
    sid = _open(client).json()["id"]
    assert _open(client).status_code == 409
    client.post(f"{URL}/{sid}/input", json={"data": "seq 1 5000; echo the-end; sleep 1; exit\r"})
    time.sleep(0.5)
    out = _output(client.get(f"{URL}/{sid}/stream").text)
    assert "the-end" in out and len(out) < 3000


def test_shell_turned_on_for_the_network_before_is_local_now(client):
    shell_access.turn_on(SECRET)
    path = shell_access._file()
    path.write_text(path.read_text().replace('"local"', '"lan"'))
    assert shell_access.load().mode == "local" and _open(client).status_code == 201
    with TestClient(app, client=("192.168.1.5", 1)) as other:
        other.post("/api/v1/auth/login", json={"username": "admin", "password": LOGIN})
        assert _open(other).status_code == 403


def test_cli_turns_it_on_and_off(client, monkeypatch, capsys):
    answers = iter([LOGIN, LOGIN, "short", "short", SECRET, SECRET])
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: next(answers))
    assert cli.main(["shell", "on"]) == 1 and shell_access.load().mode == "off"   # same as the login password
    assert cli.main(["shell", "on"]) == 1 and shell_access.load().mode == "off"
    assert cli.main(["shell", "on"]) == 0 and shell_access.load().mode == "local"
    path = shell_access._file()
    assert path.stat().st_mode & 0o777 == 0o600 and SECRET not in path.read_text() + capsys.readouterr().out
    assert cli.main(["shell", "off"]) == 0 and shell_access.load().mode == "off"
    path.write_text("{broken")
    assert shell_access.load().mode == "off"
