"""Partial results, undo of deletions, and every source of a finding (ADR 0023)."""
import asyncio
import time

import pytest
from fastapi.testclient import TestClient

from app import config, jobs, trash
from app.db import SessionLocal
from app.main import app
from app.models import Deletion, now
from app.plugins import REGISTRY, LoadedPlugin
from app.sdk import EdgeOut, EntityOut, transform


def _finder(tid: str, then: str = "", timeout: float | None = None):
    @transform(id=tid, name=f"Finder {tid}", input_types=["domain"], passive=True, timeout=timeout)
    async def fn(inputs, options):
        for e in inputs:
            if e.value.startswith("last"):
                if then == "hang":
                    await asyncio.sleep(30)
                if then == "crash":
                    raise RuntimeError("boom")
            yield EntityOut("host", "www." + e.value)
            yield EdgeOut("domain", e.value, "host", "www." + e.value, "has_host")
    return fn._transform_meta, fn


@pytest.fixture
def c():
    p = LoadedPlugin("undokit", "Undo kit", "0", "")
    p.transforms = {"one": _finder("one"), "two": _finder("two"), "crash": _finder("crash", "crash"),
                    "slow": _finder("slow", "hang", 0.3), "hang": _finder("hang", "hang")}
    with TestClient(app) as client:
        REGISTRY["undokit"] = p  # startup rebuilds the registry
        yield client


def _case(c) -> str:
    return f"/api/v1/cases/{c.post('/api/v1/cases', json={'name': 'undo'}).json()['id']}"


def _add(c, base: str, value: str, type_: str = "domain") -> int:
    return c.post(f"{base}/entities", json={"type": type_, "value": value}).json()["id"]


def _run(c, base: str, tid: str, ids: list[int], cancel: bool = False) -> dict:
    job = c.post(f"{base}/jobs", json={"transform": f"undokit.{tid}", "entity_ids": ids}).json()
    if cancel:
        time.sleep(0.2)
        c.post(f"/api/v1/jobs/{job['id']}/cancel")
    for _ in range(250):
        job = c.get(f"/api/v1/jobs/{job['id']}").json()
        if job["status"] in {"succeeded", "failed", "cancelled"}:
            return job
        time.sleep(0.02)
    raise AssertionError("job did not finish")


def _graph(c, base: str) -> tuple[dict, list]:
    g = c.get(f"{base}/graph").json()
    return {n["value"]: n for n in g["nodes"]}, g["edges"]


@pytest.mark.parametrize("tid, cancel, status, automated", [
    ("slow", False, "failed", True), ("crash", False, "failed", True), ("hang", True, "cancelled", False)])
def test_results_before_a_stop_are_kept(c, monkeypatch, tid, cancel, status, automated):
    base = _case(c)
    ids = [_add(c, base, v) for v in ("a.com", "b.com", "last.com")]
    seen: list = []
    monkeypatch.setattr(jobs.events, "emit", lambda name, **kw: seen.append(kw))
    job = _run(c, base, tid, ids, cancel)
    assert job["status"] == status and job["error"]
    assert job["result"] == {"entities_emitted": 2, "edges_emitted": 2, "partial": True}
    nodes, edges = _graph(c, base)
    assert {"www.a.com", "www.b.com"} <= set(nodes) and "www.last.com" not in nodes and len(edges) == 2
    assert any(kw["job_id"] == job["id"] for kw in seen) is automated


def test_undo_restores_everything(c):
    base = _case(c)
    a, b = _add(c, base, "a.com"), _add(c, base, "b.com")
    tab = c.post(f"{base}/graphs", json={"name": "Tab"}).json()["id"]
    p = _add(c, base, "Jane", "person")
    c.post(f"{base}/entities", json={"type": "person", "value": "Jane", "graph_id": tab})
    c.patch(f"{base}/entities/{p}", json={"subject": True, "criticality": "high", "label": "Boss"})
    c.post(f"{base}/edges", json={"source": p, "target": a, "type": "owns", "confidence": "likely", "note": "whois"})
    c.post(f"{base}/edges", json={"source": p, "target": b, "type": "owns"})
    c.post(f"{base}/notes", json={"body": "met on Monday", "entity_id": p})
    ev = c.put(f"{base}/evidence?filename=f.txt&entity_id={p}", content=b"x").json()["id"]
    x = c.post(f"{base}/exploits", json={"title": "plan", "entity_id": p}).json()["id"]

    def state():
        nodes, edges = _graph(c, base)
        return (nodes, sorted(({k: v for k, v in e.items() if k != "id"} for e in edges), key=str),
                [(n["entity_id"], n["body"], n["created_at"]) for n in c.get(f"{base}/notes").json()],
                [(e["id"], e["entity_id"]) for e in c.get(f"{base}/evidence").json()],
                [(e["id"], e["entity_id"]) for e in c.get(f"{base}/exploits").json()],
                {g["id"]: sorted(g["entity_ids"]) for g in c.get(f"{base}/graphs").json()})
    before = state()
    assert before[3] == [(ev, p)] and before[4] == [(x, p)] and p in before[5][tab]
    r = c.post(f"{base}/entities/delete", json={"ids": [p, a]}).json()
    assert set(r["deleted"]) == {p, a} and r["undo"] is True
    assert c.delete(f"{base}/entities/{b}").json() == {"deleted": b, "undo": True}
    assert state()[0] == {} and state()[2] == []
    assert c.post(f"{base}/entities/undo-delete").json()["restored"] == [b]      # newest first
    r = c.post(f"{base}/entities/undo-delete").json()
    assert sorted(r["restored"]) == sorted([p, a]) and r["links_lost"] == 0
    assert state() == before
    assert c.post(f"{base}/entities/undo-delete").status_code == 404


def test_undo_when_the_entity_was_found_again_or_its_id_reused(c):
    base = _case(c)
    a, b = _add(c, base, "a.com"), _add(c, base, "b.com")
    c.patch(f"{base}/entities/{b}", json={"criticality": "high"})
    c.post(f"{base}/edges", json={"source": a, "target": b, "type": "x"})
    c.delete(f"{base}/entities/{b}")
    other = _add(c, base, "other.com")          # SQLite hands out b's id again
    again = _add(c, base, "b.com")
    assert other == b
    assert c.post(f"{base}/entities/undo-delete").json()["restored"] == [again]
    nodes, edges = _graph(c, base)
    assert len(nodes) == 3 and nodes["b.com"]["criticality"] == "high"
    assert [(e["source"], e["target"]) for e in edges] == [(a, again)]


def test_undo_never_links_to_a_stranger_with_a_reused_id(c):
    base = _case(c)
    a, b, dst = _add(c, base, "a.com"), _add(c, base, "b.com"), _add(c, base, "dst.com")
    z = _add(c, base, "z.com")
    c.post(f"{base}/edges", json={"source": a, "target": z, "type": "x"})
    c.delete(f"{base}/entities/{a}")
    c.patch(f"{base}/entities/{z}", json={"value": "dst.com", "merge": True})   # z is gone without a deletion
    assert _add(c, base, "stranger.com") == z
    assert c.post(f"{base}/entities/undo-delete").json()["links_lost"] == 1
    assert _graph(c, base)[1] == [] and b and dst


def test_undo_can_be_turned_off_and_expires(c, monkeypatch):
    base = _case(c)
    case_id = int(base.rsplit("/", 1)[1])
    c.delete(f"{base}/entities/{_add(c, base, 'a.com')}")
    with SessionLocal() as db:
        row = db.query(Deletion).filter(Deletion.case_id == case_id).one()
        row.created_at = now().replace(year=2020)
        db.commit()
    assert trash.prune() >= 1
    monkeypatch.setattr(config, "UNDO_DAYS", 0)
    assert c.delete(f"{base}/entities/{_add(c, base, 'b.com')}").json()["undo"] is False
    assert c.post(f"{base}/entities/undo-delete").status_code == 404


def test_every_source_is_recorded(c):
    base = _case(c)
    d = _add(c, base, "a.com")
    for tid in ("one", "two", "one"):
        _run(c, base, tid, [d])
    nodes, edges = _graph(c, base)
    host = nodes["www.a.com"]
    assert host["source"] == "transform:undokit.one"
    assert [s["name"] for s in host["sources"]] == ["Finder one", "Finder two"]
    assert host["sources"][0]["last_seen"] > host["sources"][1]["last_seen"] > host["sources"][0]["first_seen"]
    assert [s["name"] for s in edges[0]["sources"]] == ["Finder one", "Finder two"]
    assert [s["source"] for s in nodes["a.com"]["sources"]] == ["manual"]   # a tool does not "find" its own input
    for fmt in ("md", "html"):
        text = c.get(f"{base}/report?format={fmt}").text
        assert "Finder one (" in text and "; Finder two (" in text


def test_merge_combines_sources(c):
    base = _case(c)
    d = _add(c, base, "a.com")
    _run(c, base, "one", [d])
    h = _add(c, base, "typo.a.com", "host")
    merged = c.patch(f"{base}/entities/{h}", json={"value": "www.a.com", "merge": True}).json()
    assert {s["source"] for s in merged["sources"]} == {"transform:undokit.one", "manual"}
