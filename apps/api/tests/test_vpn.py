"""The Mullvad requirement (ADR 0024): nothing starts without the VPN, running work stops when it drops, proxy setting."""
import asyncio
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import StreamRequestHandler, ThreadingTCPServer

import httpx
import pytest
from fastapi.testclient import TestClient

from app import capture, http, settings, vpn
from app.main import app
from app.plugins import REGISTRY, LoadedPlugin
from app.sdk import EntityOut, LogLine, VpnError, fetch, run_process, transform
from tool_helpers import case, ent, run

ON = vpn.Status("mullvad", ip="198.51.100.7", server="se-got-wg-001", location="Gothenburg, Sweden")
OFF = vpn.Status("not_mullvad", ip="203.0.113.9")
UNKNOWN = vpn.Status("unknown", "ConnectTimeout")
started: list[str] = []


@transform(id="slow", name="Slow", input_types=["domain"], passive=True)
async def slow(inputs, options):
    started.append("slow")
    yield EntityOut("host", "www." + inputs[0].value)
    async for ln in run_process(["python3", "-c", "import os,time; print(os.getpid(), flush=True); time.sleep(60)"], allow={"python3"}):
        started.append(ln.text)
        yield ln


@transform(id="follow", name="Follow", input_types=["host"], passive=True)
async def follow(inputs, options):
    started.append("follow")
    yield LogLine("ran")


class Net:
    """Fake network: `now` is Mullvad's answer per URL (default for all), `route` the local source addresses."""

    def __init__(self) -> None:
        self.now, self.per, self.route, self.asked = ON, {}, ("10.64.1.2", ""), []
        self.dns, self.resolvers, self.dns_asked = ("ok", "fine"), "nameserver 10.64.0.1", 0

    async def dns_check(self) -> tuple[str, str]:
        self.dns_asked += 1
        return self.dns

    async def ask(self, url: str, via: str | None) -> vpn.Status:
        self.asked.append((url, via))
        return self.per.get("proxy" if via else url, self.now)


@pytest.fixture
def net(monkeypatch):
    n = Net()
    monkeypatch.setattr(vpn, "_ask", n.ask)
    monkeypatch.setattr(vpn, "_route", lambda: n.route)
    monkeypatch.setattr(vpn, "_cached", None)
    monkeypatch.setattr(vpn, "_dns_ok", None)
    monkeypatch.setattr(vpn, "_resolvers", lambda: n.resolvers)
    monkeypatch.setattr(vpn.dnsleak, "check", n.dns_check)
    monkeypatch.setattr(vpn, "WATCH_SECONDS", 0.02)
    monkeypatch.setattr(vpn, "RETRY_SECONDS", 0.01)
    started.clear()
    with TestClient(app):   # creates the database
        settings.set_value(vpn.STORE, "require_vpn", True)
        yield n
    settings.set_value(vpn.STORE, "require_vpn", None)
    settings.set_value(vpn.STORE, "proxy", None)
    settings.set_value(vpn.STORE, "dns_strict", None)


def _install() -> None:
    p = LoadedPlugin("vpnkit", "Vpn kit", "0", "")
    p.transforms = {f._transform_meta.id: (f._transform_meta, f) for f in (slow, follow)}
    REGISTRY["vpnkit"] = p


@pytest.mark.parametrize("state,why", [(OFF, "not connected through Mullvad"), (UNKNOWN, "could not confirm")])
def test_nothing_starts_without_mullvad(net, monkeypatch, state, why):
    net.now = state
    sent: list[str] = []
    monkeypatch.setattr(http, "_transport", httpx.MockTransport(lambda r: sent.append(str(r.url)) or httpx.Response(200, json={})))

    async def program(**kw):
        return [ln async for ln in run_process(["python3", "-c", "print('ran')"], allow={"python3"}, **kw)]
    with pytest.raises(VpnError, match=why):
        asyncio.run(fetch("https://example.com/"))
    with pytest.raises(VpnError, match=why):
        asyncio.run(program())
    assert asyncio.run(program(offline=True)) == [LogLine("ran", "stdout")]   # exiftool and the like still work
    with TestClient(app) as c:
        _install()
        cid = case(c)
        job, _ = run(c, cid, "vpnkit.slow", [ent(c, cid, "domain", "example.com")])
        assert job["status"] == "failed" and why in job["error"] and started == []
        r = c.post(f"/api/v1/cases/{cid}/captures", json={"url": "https://example.com/"})
        assert r.status_code == 409 and why in r.json()["detail"]
    assert sent == []


def test_automation_is_blocked_too(net):
    net.now = OFF
    with TestClient(app) as c:
        _install()
        cid = case(c)
        assert c.post(f"/api/v1/cases/{cid}/automations", json={"entity_type": "domain", "transform": "vpnkit.slow"}).status_code == 200
        ent(c, cid, "domain", "example.com")
        for _ in range(200):
            jobs = c.get(f"/api/v1/cases/{cid}/jobs").json()
            if jobs and jobs[0]["status"] == "failed":
                break
            time.sleep(0.02)
        assert "not connected through Mullvad" in jobs[0]["error"] and started == []


@pytest.mark.parametrize("grace,after", [(60, OFF), (0, UNKNOWN)])
def test_running_job_is_stopped_when_the_vpn_drops(net, monkeypatch, grace, after):
    monkeypatch.setattr(vpn, "GRACE_SECONDS", grace)
    with TestClient(app) as c:
        _install()
        cid = case(c)
        assert c.post(f"/api/v1/cases/{cid}/automations", json={"entity_type": "host", "transform": "vpnkit.follow"}).status_code == 200
        eid = ent(c, cid, "domain", "example.com")
        jid = c.post(f"/api/v1/cases/{cid}/jobs", json={"transform": "vpnkit.slow", "entity_ids": [eid]}).json()["id"]
        while len(started) < 2:
            time.sleep(0.01)
        net.now, net.route = after, ("192.168.1.20", "")   # the tunnel went down: seen through the route at once
        for _ in range(300):
            job = c.get(f"/api/v1/jobs/{jid}").json()
            if job["status"] != "running":
                break
            time.sleep(0.02)
        assert job["status"] == "failed" and job["error"].startswith("VpnError: stopped")
        with pytest.raises(ProcessLookupError):   # the scanner itself is gone
            os.kill(int(started[1]), 0)
        # what it had found is kept (ADR 0023), but the automation this triggers may not run either
        assert "www.example.com" in {n["value"] for n in c.get(f"/api/v1/cases/{cid}/graph").json()["nodes"]}
        for _ in range(300):
            auto = [j for j in c.get(f"/api/v1/cases/{cid}/jobs").json() if j["target"] == "vpnkit.follow"]
            if auto and auto[0]["status"] not in ("queued", "running"):
                break
            time.sleep(0.02)
        assert auto[0]["status"] == "failed" and "blocked" in auto[0]["error"] and "follow" not in started


def test_unreachable_check_service_does_not_kill_a_running_job(net):
    async def go():
        async with vpn.guarded():
            net.now, net.route = UNKNOWN, ("10.64.1.3", "")
            await asyncio.sleep(0.2)
        return True
    assert asyncio.run(go())


def test_a_user_cancel_stays_a_cancel(net):
    async def go():
        async def body():
            async with vpn.guarded():
                await asyncio.sleep(5)
        t = asyncio.create_task(body())
        await asyncio.sleep(0.05)
        t.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t
    asyncio.run(go())


def test_every_way_out_is_checked(net):
    status = lambda: asyncio.run(vpn.status(0))  # noqa: E731
    net.per = {vpn.CHECK_URL_V6: OFF}
    assert status().state == "mullvad"                       # no public IPv6 address: not asked
    net.route = ("10.64.1.2", "2a02:1234::5")
    assert "IPv6" in status().detail
    net.per = {vpn.CHECK_URL_V6: UNKNOWN}                    # the Mullvad app blocks IPv6: fine
    assert status().state == "mullvad"
    settings.set_value(vpn.STORE, "proxy", vpn.MULLVAD_PROXY)
    net.per = {"proxy": OFF}
    assert "proxy" in status().detail
    net.per = {"proxy": UNKNOWN}
    assert status().state == "unknown"


def test_result_is_cached_until_the_route_changes(net):
    async def go():
        await asyncio.gather(*(vpn.require() for _ in range(20)))
        assert len(net.asked) == 1
        net.route = ("192.168.1.20", "")
        await vpn.require()
        assert len(net.asked) == 2
    asyncio.run(go())


def test_dns_must_pass_too(net):
    async def go():
        for net.dns, why in ((("leak", "answered by 192.0.2.53 (Some ISP)"), "leak outside Mullvad: answered by 192.0.2.53"), (("unknown", "no answer"), "could not rule out")):
            vpn._cached = None
            with pytest.raises(VpnError, match=why):
                await vpn.require()
        settings.set_value(vpn.STORE, "dns_strict", False)
        await vpn.require()                                    # the owner uses another DNS server on purpose
    asyncio.run(go())


def test_dns_is_checked_again_when_the_resolvers_change(net):
    async def go():
        for _ in range(3):
            await vpn.status(0.0001)
        assert net.dns_asked == 1                              # a clean result lasts longer than the address check
        await vpn.status(0)
        assert net.dns_asked == 2                              # "Check now"
        with pytest.raises(VpnError, match="stopped, DNS lookups leak"):
            async with vpn.guarded():
                net.resolvers, net.dns = "nameserver 192.168.1.1", ("leak", "answered by the router")
                await asyncio.sleep(5)
    asyncio.run(go())


def test_settings_api(net):
    with TestClient(app) as c:
        got = c.get("/api/v1/system/vpn").json()
        assert got["state"] == "mullvad" and got["server"] == "se-got-wg-001" and got["blocked"] == "" and got["require_vpn"]
        net.now = OFF
        assert "not connected" in c.get("/api/v1/system/vpn?fresh=true").json()["blocked"]
        for bad in ("10.64.0.1:1080", "ftp://a:1", "socks5://host", "socks5://u:p@host:1", "socks5://h:99999", "http://h:1/x", "http://[::1:80"):
            r = c.put("/api/v1/system/vpn", json={"require_vpn": False, "proxy": bad})
            assert r.status_code == 400, bad
        assert vpn.required()                                 # a refused change changes nothing
        r = c.put("/api/v1/system/vpn", json={"require_vpn": False, "proxy": " socks5h://10.64.0.1:1080/ "}).json()
        assert r["proxy"] == "socks5h://10.64.0.1:1080" and not r["require_vpn"] and r["blocked"] == ""
        assert "--proxy-server=socks5://10.64.0.1:1080" in capture._chrome_argv("chromium", "/tmp/x")
        assert c.put("/api/v1/system/vpn", json={"require_vpn": True, "proxy": ""}).json()["proxy"] == ""


class _Json(BaseHTTPRequestHandler):
    body: object = {}

    def do_GET(self):  # noqa: N802
        data = json.dumps(self.body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class _Socks(StreamRequestHandler):
    """SOCKS5 server that answers every CONNECT itself, and records the host name it was asked for."""
    hosts: list[str] = []

    def handle(self):
        self.rfile.read(self.rfile.read(2)[1])
        self.wfile.write(b"\x05\x00")
        assert self.rfile.read(4)[3] == 3                     # a NAME, so no DNS lookup happened on this side
        self.hosts.append(self.rfile.read(self.rfile.read(1)[0]).decode())
        self.rfile.read(2)
        self.wfile.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        while self.rfile.readline().strip():
            pass
        self.wfile.write(b'HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n{"a":1}')


def _serve(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_reads_mullvads_answer():
    srv = _serve(HTTPServer(("127.0.0.1", 0), _Json))
    url = f"http://127.0.0.1:{srv.server_port}/json"
    try:
        _Json.body = {"ip": "1.2.3.4", "country": "Sweden", "city": None, "mullvad_exit_ip": True, "mullvad_exit_ip_hostname": "se-1"}
        assert asyncio.run(vpn._ask(url, None)) == vpn.Status("mullvad", "", "1.2.3.4", "se-1", "Sweden")
        _Json.body = {"ip": "1.2.3.4", "mullvad_exit_ip": False}
        assert asyncio.run(vpn._ask(url, None)).state == "not_mullvad"
        for odd in ([], {}, {"mullvad_exit_ip": "true"}):
            _Json.body = odd
            assert asyncio.run(vpn._ask(url, None)).state == "unknown"
    finally:
        srv.shutdown()
    assert asyncio.run(vpn._ask(url.replace("127.0.0.1", "nope.invalid"), None)).state == "unknown"


def test_fetch_goes_through_the_socks_proxy(net):
    srv = _serve(ThreadingTCPServer(("127.0.0.1", 0), _Socks))
    try:
        settings.set_value(vpn.STORE, "proxy", f"socks5://127.0.0.1:{srv.server_address[1]}")
        assert asyncio.run(fetch("http://target.invalid/x")) == {"a": 1}
        assert _Socks.hosts == ["target.invalid"]
    finally:
        srv.shutdown()
