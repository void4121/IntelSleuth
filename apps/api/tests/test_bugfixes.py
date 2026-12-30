"""Regression tests for the bugs fixed with ADR 0022 (scope of URLs, URL case, merging, long output, parsers...)."""
import asyncio
import sys

import pytest
from fastapi.testclient import TestClient

from app.main import app, web_file  # first: app.process cannot be imported before app.sdk
from app import attack_surface, process, tools
from app.db import SessionLocal
from app.graph import in_scope, normalize
from tool_helpers import case, ent, graph, run


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def link(c, cid, a, b, type_="rel", **extra):
    r = c.post(f"/api/v1/cases/{cid}/edges", json={"source": a, "target": b, "type": type_, **extra})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def test_web_files_stay_inside_the_frontend_folder(tmp_path):
    root = tmp_path / "dist"
    root.mkdir()
    (root / "index.html").write_text("app")
    (root / "icon.svg").write_text("icon")
    (tmp_path / "private.txt").write_text("private")
    (root / "link").symlink_to(tmp_path / "private.txt")
    index = root / "index.html"
    assert web_file(root, "icon.svg") == root / "icon.svg"
    for path in ("", "cases/1", "../private.txt", str(tmp_path / "private.txt"), "link", "a\x00b", "../dist-other/x"):
        assert web_file(root, path) == index, path


@pytest.mark.parametrize("url,ok", [
    ("https://example.com/x", True), ("https://WWW.Example.com:8443/x?y=1", True), ("http://192.0.2.7/", True),
    ("https://evil.org/x", False), ("https://evil.org/example.com", False), ("https://example.com@evil.org/", False),
    ("https://evil.org\\@example.com/", False), ("https://notexample.com/", False), ("example.com/x", False),
    ("ftp://example.com/", False), ("https://[bad/", False),
])
def test_urls_are_scope_checked_by_host(url, ok):
    assert in_scope("example.com\n192.0.2.0/24", "url", url) is ok
    assert in_scope("", "url", url) is True  # no scope = unrestricted, as for every type


def test_active_scan_of_an_out_of_scope_url_is_refused(client):
    cid = case(client, scope="example.com")
    u = ent(client, cid, "url", "https://evil.org/x")
    r = client.post(f"/api/v1/cases/{cid}/jobs", json={"transform": "vuln_tools.nuclei", "entity_ids": [u]})
    assert r.status_code == 403


def test_url_paths_keep_their_case():
    assert normalize("url", " HTTPS://Example.COM/Path/AbC?id=XyZ ") == "https://example.com/Path/AbC?id=XyZ"
    assert normalize("url", "https://User:PaSs@Example.com") == "https://User:PaSs@example.com"
    assert normalize("domain", "Example.COM") == "example.com"


def test_merge_keeps_what_the_analyst_recorded(client):
    cid = case(client)
    a, b, z = ent(client, cid, "person", "Jane A"), ent(client, cid, "person", "Jane B"), ent(client, cid, "domain", "x.org")
    client.patch(f"/api/v1/cases/{cid}/entities/{a}", json={"subject": True, "criticality": "high"})
    client.patch(f"/api/v1/cases/{cid}/entities/{b}", json={"criticality": "low"})
    client.post(f"/api/v1/cases/{cid}/exploits", json={"title": "t", "entity_id": a})
    link(client, cid, a, z, confidence="confirmed", note="seen in WHOIS")
    link(client, cid, b, z)
    m = client.patch(f"/api/v1/cases/{cid}/entities/{a}", json={"value": "Jane B", "merge": True}).json()
    assert (m["id"], m["subject"], m["criticality"]) == (b, True, "high")
    assert client.get(f"/api/v1/cases/{cid}/exploits").json()[0]["entity_id"] == b
    edges = client.get(f"/api/v1/cases/{cid}/graph").json()["edges"]
    assert [(e["confidence"], e["note"]) for e in edges] == [("confirmed", "seen in WHOIS")]


def test_ruled_out_and_unconfirmed_findings_stay_out_of_the_reports(client):
    cid = case(client)
    d = ent(client, cid, "domain", "acme.example")
    names = {"confirmed": "CVE-2020-0001", "likely": "CVE-2020-0002", "ruled_out": "CVE-2020-0003"}
    for conf, cve in names.items():
        link(client, cid, d, ent(client, cid, "vulnerability", cve), "has_finding", confidence=conf)
    ent(client, cid, "vulnerability", "CVE-2020-0004")  # added by hand, not linked to anything
    client.post(f"/api/v1/cases/{cid}/exploits", json={"title": "UnconfirmedPlan", "entity_id": graph(client, cid)[0][("vulnerability", names["likely"])]["id"]})
    with SessionLocal() as db:
        found = lambda **k: {v["value"] for v in attack_surface.build(db, cid, **k)["priority"]}  # noqa: E731
        assert found() == {names["confirmed"], names["likely"], "CVE-2020-0004"}
        assert found(confirmed_only=True) == {names["confirmed"]}
        assert len(attack_surface.build(db, cid)["assets"][0]["vulns"]) == 2
    text = client.get(f"/api/v1/cases/{cid}/report?format=md&confirmed_only=true").text
    assert names["confirmed"] in text and names["likely"] not in text and "UnconfirmedPlan" not in text


def test_a_huge_output_line_does_not_hang_the_program(monkeypatch):
    monkeypatch.setattr(process, "which", lambda _p: sys.executable)
    code = "print('a'); print('x' * 3_000_000); print('b' * 500_000); print('end', end='')"

    async def go():
        proc = process.run_process(["py", "-c", code], allow={"py"})
        return [ln.text async for ln in proc], proc.returncode
    lines, rc = asyncio.run(asyncio.wait_for(go(), 20))
    assert rc == 0 and lines[0] == "a" and "skipped" in lines[1] and lines[2:] == ["b" * 500_000, "end"]


def test_an_install_with_huge_output_still_finishes(monkeypatch):
    monkeypatch.setattr(tools, "which", lambda _p: sys.executable)
    inst = tools.Install(999, "x", "pipx", "x", ["py", "-c", "print('x' * 3_000_000); print('ok')"])
    asyncio.run(asyncio.wait_for(tools._run(inst), 20))
    assert inst.status == "done" and inst.log[-1] == "ok"


def test_parsers(client):  # client loads the plugin packages
    from osint_plugin_breach_intel.parse import match
    from osint_plugin_nmap.options import build_args
    from osint_plugin_passive_intel import dns, graphout
    from osint_plugin_passive_intel.people_intel import email_patterns
    from osint_plugin_people.parse import profile_facts
    from osint_plugin_recon_tools.parse import httpx
    from osint_plugin_vuln_tools.targets import tls_target
    assert match("domain", "acme.com", "Some victim", "https://shop.acme.com/") == "domain"
    assert match("domain", "acme.com", "acme.com.") == "domain"
    for other in ("notacme.com", "acme.com.au", "my-acme.com"):
        assert match("domain", "acme.com", "Some victim", other) != "domain", other
    assert ("jose.garcia@x.com", "first.last") in email_patterns("José García", "x.com")
    assert ("sean.obrien@x.com", "first.last") in email_patterns("Sean O'Brien", "x.com")
    facts = profile_facts({"location": "Berlin, Germany", "fullname": "Doe, Jane", "usernames": "['a', 'b']"})
    assert (facts["location"], facts["person"], facts["username"]) == (["Berlin, Germany"], ["Doe, Jane"], ["a", "b"])
    assert "--top-ports" not in build_args({"scan_type": "ping_only", "ports": "top20"})[0]
    assert "-sn" in build_args({"scan_type": "ping_only", "ports": "custom"})[0]
    assert httpx([{"url": "https://a.org", "host": "a.org", "host_ip": "192.0.2.1", "input": "a.org"}])[0]["ips"] == ["192.0.2.1"]
    assert tls_target("url", "http://a.org/x") == "a.org" and tls_target("url", "https://a.org:8443/") == "a.org:8443"
    items = graphout.probe_items("2001:db8::1", [{"port": 80, "http": {"status": 200}}])
    assert any(getattr(i, "value", "") == "http://[2001:db8::1]:80/" for i in items)

    async def fake_doh(name, rtype="A"):
        return {"status": 0, "answers": [(5, "alias.example."), (dns.RTYPES[rtype], "real")]}
    original, dns.doh = dns.doh, fake_doh
    try:
        prof = asyncio.run(dns.dns_profile("example.com"))
    finally:
        dns.doh = original
    assert prof["MX"] == ["real"] and prof["NS"] == ["real"]


def test_openvas_scan_survives_a_short_outage(client, monkeypatch):
    from osint_plugin_openvas import transforms as ov

    class Fake:
        polls = 0

        async def task(self, _id):
            Fake.polls += 1
            if Fake.polls in (1, 2):
                raise ov.GmpError("gvmd closed the connection")
            return {"status": "Done", "progress": 100}

        def __getattr__(self, name):  # version, create_target, scan_configs, ...
            async def call(*_a):
                return [{"id": "1", "name": "x"}] if name in ("scan_configs", "port_lists", "scanners") else "1"
            return call

    from contextlib import asynccontextmanager

    @asynccontextmanager
    async def connect():
        yield Fake()

    async def imported(*_a, **_k):
        yield ov.LogLine("imported")

    async def no_wait(_s):
        return None
    monkeypatch.setattr(ov, "connect", connect)
    monkeypatch.setattr(ov, "_import", imported)
    monkeypatch.setattr(ov.asyncio, "sleep", no_wait)
    from app.sdk import _RUN, InputEntity, RunContext

    async def go():
        _RUN.set(RunContext("openvas", 1, 1))
        return [x.text async for x in ov.scan([InputEntity("ip", "192.0.2.1")], {})]
    out = asyncio.run(go())
    assert out[-1] == "imported" and Fake.polls == 3
