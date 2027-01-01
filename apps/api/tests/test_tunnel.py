"""Mullvad config import (ADR 0026) against a fake nmcli, and the DNS leak check against a fake Mullvad."""
import asyncio
import os

import httpx
import pytest
from fastapi.testclient import TestClient

from app import dnsleak, settings, tunnel, vpn
from app.main import app
from tool_helpers import FAKEBIN

PRIVATE = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
PUBLIC = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
CONF = f"""[Interface]
# Device: Mellow Merlin
PrivateKey = {PRIVATE}
Address = 10.64.37.199/32,fc00:bbbb:bbbb:bb01::1:25c6/128
DNS = 10.64.0.1
PostUp = iptables -I OUTPUT ! -o %i -j REJECT; touch /tmp/pwned

[Peer]
PublicKey = {PUBLIC}
AllowedIPs = 0.0.0.0/0,::0/0
Endpoint = 185.213.154.66:51820
"""
URL = "/api/v1/system/tunnel"


@pytest.fixture
def nm(tmp_path, monkeypatch):
    """Fake NetworkManager; `nm["state"]` is what Mullvad answers."""
    monkeypatch.setenv("FAKE_NM", str(tmp_path))
    monkeypatch.setenv("PATH", f"{FAKEBIN}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(tunnel, "CONFIRM_SECONDS", 0)
    now = {"state": "mullvad", "dir": tmp_path}

    async def status(max_age=0):
        return vpn.Status(now["state"])
    monkeypatch.setattr(vpn, "status", status)
    return now


def test_import_connects_and_never_shows_the_key(nm):
    with TestClient(app, client=("192.168.1.30", 5000)) as c:   # a client that is a direct neighbour
        r = c.post(URL, json={"config": CONF, "name": "se-got-wg-001.conf"})
        assert r.status_code == 200, r.text
        assert r.json() == {"problem": "", "imported": True, "active": True, "label": "se-got-wg-001", "endpoint": "185.213.154.66:51820",
                            "reconnect": True}
        given = (nm["dir"] / "imported.conf").read_text()
        assert PRIVATE in given and "0.0.0.0/0, ::/0" in given and "PostUp" not in given and "pwned" not in given
        assert (nm["dir"] / "mode").read_text() == "0o600"
        calls = (nm["dir"] / "calls").read_text()
        assert PRIVATE not in calls and "connection.autoconnect no ipv4.dns-priority -50" in calls
        left = next(ln.split()[-1] for ln in calls.splitlines() if "import" in ln)
        assert not os.path.exists(os.path.dirname(left))        # the temporary copy with the key is gone
        assert PRIVATE not in str(settings.get_values(vpn.STORE)) and PRIVATE not in repr(tunnel.parse(CONF))
        assert not c.post(f"{URL}/down").json()["active"]
        assert c.post(f"{URL}/up").json()["active"]
        c.post(URL, json={"config": CONF, "name": "new"})       # replaces the first one
        assert len(asyncio.run(tunnel._profiles())) == 1
        assert not c.delete(URL).json()["imported"]
        assert c.post(f"{URL}/up").status_code == 409


def _restart(monkeypatch, nm) -> bool:
    """What happens after a reboot: the tunnel is down and the app starts. Is it up afterwards?"""
    (nm["dir"] / "state.json").write_text((nm["dir"] / "state.json").read_text().replace('"active": true', '"active": false'))
    monkeypatch.setattr(tunnel, "RESUME_WAITS", (0,))
    asyncio.run(tunnel.resume())
    return asyncio.run(tunnel.state())["active"]


def test_tunnel_comes_back_after_a_restart_unless_it_was_off(nm, monkeypatch):
    with TestClient(app) as c:
        assert c.put(URL, json={"reconnect": False}).status_code == 409
        c.post(URL, json={"config": CONF})
        assert _restart(monkeypatch, nm)
        assert not c.put(URL, json={"reconnect": False}).json()["reconnect"]
        assert not _restart(monkeypatch, nm)
        c.put(URL, json={"reconnect": True})
        (nm["dir"] / "ss").write_text("LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nESTAB 0 0 10.0.0.4:22 198.51.100.7:5555\n")
        assert not _restart(monkeypatch, nm)       # would cut off that SSH session
        (nm["dir"] / "ss").write_text("")
        assert _restart(monkeypatch, nm)
        c.post(f"{URL}/down")
        assert not _restart(monkeypatch, nm)
        c.delete(URL)


def test_unconfirmed_tunnel_is_switched_off_again(nm):
    nm["state"] = "unknown"
    with TestClient(app) as c:
        r = c.post(URL, json={"config": CONF})
        assert r.status_code == 409 and "switched off again" in r.json()["detail"]
        assert c.get(URL).json()["imported"] and not c.get(URL).json()["active"]
        c.delete(URL)


def test_a_pc_behind_a_router_cannot_cut_itself_off(nm):
    with TestClient(app, client=("10.9.9.9", 5000)) as c:
        r = c.post(URL, json={"config": CONF})
        assert r.status_code == 409 and "cut off your access" in r.json()["detail"]
        assert "import" not in ((nm["dir"] / "calls").read_text() if (nm["dir"] / "calls").exists() else "")


def test_an_ssh_session_from_elsewhere_blocks_the_tunnel(nm):
    """A browser behind `ssh -L` looks like one on the machine itself."""
    listen = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::]:22 [::]:*\nESTAB 0 0 10.0.0.4:50000 198.51.100.1:443\n"
    with TestClient(app, client=("127.0.0.1", 5000)) as c:
        for peer in ("10.0.0.4:22 198.51.100.7:5555", "[::ffff:10.0.0.4]:22 [::ffff:198.51.100.7]:5555"):
            (nm["dir"] / "ss").write_text(listen + f"ESTAB 0 0 {peer}\n")
            r = c.post(URL, json={"config": CONF})
            assert r.status_code == 409 and "198.51.100.7 is connected to port 22" in r.json()["detail"]
        assert not (nm["dir"] / "calls").exists() or "import" not in (nm["dir"] / "calls").read_text()
        (nm["dir"] / "ss").write_text(listen + "ESTAB 0 0 192.168.1.5:22 192.168.1.30:5555\nESTAB 0 0 127.0.0.1:22 127.0.0.1:9\n")
        assert c.post(URL, json={"config": CONF}).status_code == 200   # same network, loopback and outgoing are fine
        c.delete(URL)


@pytest.mark.parametrize("text,why", [("Error: Failed to add: Insufficient privileges.", "intelsleuth vpn"), ("Error: NetworkManager is not running.", "not running")])
def test_network_manager_problems_are_explained(nm, text, why):
    (nm["dir"] / "fail").write_text(text)
    with TestClient(app) as c:
        assert why in c.get(URL).json()["problem"]
        assert why in c.post(URL, json={"config": CONF}).json()["detail"]


def test_missing_permission_is_shown_before_an_import(nm):
    (nm["dir"] / "refuse").touch()
    with TestClient(app) as c:
        assert "intelsleuth vpn" in c.get(URL).json()["problem"]
        (nm["dir"] / "refuse").unlink()
        assert c.get(URL).json()["problem"] == ""


@pytest.mark.parametrize("old,new", [
    (PRIVATE, "short"), (PUBLIC, ""), ("0.0.0.0/0", "10.0.0.0/8"), ("185.213.154.66:51820", "192.168.1.5:51820"),
    ("185.213.154.66:51820", "evil.example:51820"), ("185.213.154.66:51820", "185.213.154.66:0"), ("10.64.37.199/32,", ""),
    ("10.64.37.199/32", "x\ny"), ("[Interface]", "hello"), ("[Peer]", "[Peer]\n[Peer]")])
def test_bad_configs_are_refused_without_quoting_them(old, new):
    with pytest.raises(tunnel.TunnelError) as err:
        tunnel.parse(CONF.replace(old, new, 1))
    assert PRIVATE not in str(err.value)
    with pytest.raises(tunnel.TunnelError):
        tunnel.parse("x" * 30_000)


def test_config_details():
    conf = tunnel.parse("\ufeff" + CONF.replace("DNS = 10.64.0.1\n", "").replace("\n", "\r\n"))
    assert conf.dns == [tunnel.MULLVAD_DNS] and conf.addresses[0] == "10.64.37.199/32"
    assert tunnel.parse(conf.text()) == conf
    assert tunnel._label("../a b;$(x).conf") == "..a bx"


def _dns(monkeypatch, handler) -> tuple[str, str]:
    real = httpx.AsyncClient
    with monkeypatch.context() as m:
        m.setattr(dnsleak.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
        return asyncio.run(dnsleak.check())


def test_dns_leak_check(monkeypatch):
    good, isp = {"ip": "185.1.1.1", "mullvad_dns": True}, {"ip": "192.0.2.53", "mullvad_dns": False, "organization": "Some ISP"}

    def mullvad(answer, seen=None, direct=404):
        def handler(req):
            if req.url.path == "/config":
                return httpx.Response(200, json={"dns_leak_domain": "dnsleak.se-1.mullvad.net"})
            if req.url.host.endswith(".dnsleak.se-1.mullvad.net"):
                (seen if seen is not None else set()).add(req.url.host.split(".")[0])
                return httpx.Response(direct, json=answer)
            assert req.url.path.startswith("/dnsleak/") and (seen is None or req.url.path[9:] in seen)
            return httpx.Response(200, json=answer)
        return handler
    seen: set[str] = set()
    assert _dns(monkeypatch, mullvad([good], seen))[0] == "ok" and len(seen) == 3
    assert _dns(monkeypatch, mullvad({"185.1.1.1": good}, direct=200))[0] == "ok"
    assert _dns(monkeypatch, mullvad([good, isp])) == ("leak", "answered by 192.0.2.53 (Some ISP)")
    assert _dns(monkeypatch, mullvad([]))[0] == "unknown"
    assert _dns(monkeypatch, lambda r: httpx.Response(200, json={"dns_leak_domain": "evil.example"}))[0] == "unknown"
    assert _dns(monkeypatch, lambda r: httpx.Response(500))[0] == "unknown"
