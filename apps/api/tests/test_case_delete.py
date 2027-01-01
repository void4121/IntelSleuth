"""Deleting a whole case with its files (ADR 0037)."""
import asyncio
import shutil
import time
import zipfile

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app import case_delete, case_files, config, datadir
from app.db import Base, SessionLocal
from app.main import app
from app.models import (Activity, AutoRule, Case, CaseGraph, Deletion, Edge, Entity, Evidence, Exploit, GraphMember,
                        GraphView, Job, JobLog, Note)
from app.plugins import REGISTRY, LoadedPlugin
from app.routes import notes
from app.sdk import EntityOut, LogLine, transform


@transform(id="hang", name="Hang", input_types=["domain"], passive=True)
async def hang(inputs, options):
    yield EntityOut("host", "found.example.com")
    yield LogLine("waiting")
    await asyncio.sleep(60)


@pytest.fixture
def c():
    with TestClient(app) as client:
        p = LoadedPlugin("delkit", "Delete kit", "0", "")
        p.transforms = {"hang": (hang._transform_meta, hang)}
        REGISTRY["delkit"] = p
        yield client


def _case(c, name: str = "gone") -> int:
    return c.post("/api/v1/cases", json={"name": name}).json()["id"]


def _delete(c, case_id: int, name: str = "gone"):
    return c.post(f"/api/v1/cases/{case_id}/delete", json={"confirm_name": name})


def _add(c, case_id: int, value: str) -> int:
    return c.post(f"/api/v1/cases/{case_id}/entities", json={"type": "domain", "value": value}).json()["id"]


def _fill(case_id: int) -> None:
    """At least one row in every table that belongs to a case."""
    with SessionLocal() as db:
        a, z = (Entity(case_id=case_id, type="ip", value=f"192.0.2.{n}") for n in (1, 2))
        g, job = CaseGraph(case_id=case_id, name="g"), Job(case_id=case_id, target="x.y", status="succeeded")
        db.add_all([a, z, g, job])
        db.flush()
        db.add_all([Edge(case_id=case_id, source_id=a.id, target_id=z.id, type="t"), GraphMember(graph_id=g.id, entity_id=a.id),
                    JobLog(job_id=job.id, seq=1, stream="info", text="x"), Note(case_id=case_id, entity_id=a.id, body="n"),
                    AutoRule(case_id=case_id, entity_type="ip", transform="x.y"), Deletion(case_id=case_id, data={}),
                    Evidence(case_id=case_id, entity_id=a.id, filename="f", size=1, sha256="0"),
                    GraphView(case_id=case_id, name="v", data={}), Activity(case_id=case_id, action="a"),
                    Exploit(case_id=case_id, entity_id=a.id, title="t")])
        db.commit()


def _counts() -> dict[str, int]:
    with SessionLocal() as db:
        return {t.name: db.scalar(select(func.count()).select_from(t)) for t in Base.metadata.sorted_tables}


def _folders(case_id: int) -> list:
    """Files where the core and the plugins keep them."""
    plugins = config.DATA_DIR / "plugins"
    out = [config.DATA_DIR / "evidence" / f"case_{case_id}", plugins / "nmap" / "scans" / f"case_{case_id}",
           plugins / "flat" / f"case_{case_id}", plugins / "recon_ng/home/.recon-ng/workspaces" / f"osint_case_{case_id}"]
    for d in out:
        d.mkdir(parents=True, exist_ok=True)
        (d / "secret.txt").write_text("x")
    return out


def _leftovers() -> list:
    d = config.DATA_DIR / config.DELETED_FOLDER
    return list(d.iterdir()) if d.exists() else []


def test_deletes_every_row_and_file_of_this_case_only(c):
    other = _case(c, "other")
    _fill(other)
    kept = _folders(other)
    before = _counts()
    case_id = _case(c)
    _fill(case_id)
    filled = _counts()
    scoped = {t.name for t in Base.metadata.sorted_tables} - {"users", "sessions", "plugin_settings"}
    assert all(filled[t] > before[t] for t in scoped), "a new case table: add it to _fill"
    gone = _folders(case_id)
    near = config.DATA_DIR / "plugins" / "nmap" / "scans" / f"case_{case_id}0"  # e.g. case 10 next to case 1
    near.mkdir()
    case_files.flush()
    assert list(case_files.cases_dir().glob(f"{case_id}-*"))

    r = _delete(c, case_id)
    assert r.status_code == 200 and r.json() == {"deleted": case_id, "problems": []}
    assert _counts() == before
    assert not any(d.exists() for d in gone) and all((d / "secret.txt").exists() for d in kept) and near.exists()
    case_files.flush()
    assert not list(case_files.cases_dir().glob(f"{case_id}-*")) and not _leftovers()
    assert _delete(c, case_id).status_code == 404
    near.rmdir()


def test_needs_the_exact_name(c):
    case_id = _case(c)
    for wrong in ("", "Gone", "gon"):
        assert _delete(c, case_id, wrong).status_code == 400
    assert c.get(f"/api/v1/cases/{case_id}/graph").status_code == 200
    assert _delete(c, case_id, " gone ").status_code == 200


def test_running_job_is_stopped_first(c):
    case_id = _case(c)
    ent = _add(c, case_id, "example.com")
    job = c.post(f"/api/v1/cases/{case_id}/jobs", json={"transform": "delkit.hang", "entity_ids": [ent]}).json()
    time.sleep(0.2)
    start = time.monotonic()
    assert _delete(c, case_id).status_code == 200
    assert time.monotonic() - start < 10
    assert c.get(f"/api/v1/jobs/{job['id']}").status_code == 404


def test_nothing_is_lost_when_a_folder_cannot_be_moved(c, monkeypatch):
    case_id = _case(c)
    _fill(case_id)
    dirs, before, real = _folders(case_id), _counts(), shutil.move

    def move(src, dst):
        if src == dirs[1]:
            raise PermissionError(13, "Permission denied")
        return real(src, dst)
    monkeypatch.setattr(case_delete.shutil, "move", move)
    r = _delete(c, case_id)
    assert r.status_code == 500 and "nothing was deleted" in r.json()["detail"]
    assert _counts() == before and all((d / "secret.txt").exists() for d in dirs) and not _leftovers()
    monkeypatch.undo()
    assert _delete(c, case_id).status_code == 200


def test_files_that_cannot_be_erased_are_reported_and_swept_later(c, monkeypatch):
    case_id = _case(c)
    dirs = _folders(case_id)

    def rmtree(*_a, **_k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(case_delete.shutil, "rmtree", rmtree)
    r = _delete(c, case_id)
    assert r.status_code == 200 and "could not erase" in r.json()["problems"][0]
    assert not any(d.exists() for d in dirs)  # out of reach of the next case, which may get the same id
    monkeypatch.undo()
    dest = datadir.write_backup(config.DATA_DIR.parent / "case-delete-test.zip", include_secrets=False)
    with zipfile.ZipFile(dest) as z:
        assert not [n for n in z.namelist() if n.startswith(".deleted/")]
    dest.unlink()
    alive = _case(c, "alive")
    (uncommitted := config.DATA_DIR / config.DELETED_FOLDER / f"{alive}-abc").mkdir()
    gone = config.DATA_DIR / config.DELETED_FOLDER / "999999-abc"
    gone.mkdir()
    case_delete.sweep()
    assert uncommitted.exists() and not gone.exists()
    shutil.rmtree(config.DATA_DIR / config.DELETED_FOLDER)


def test_broken_plugin_cannot_block_it_or_erase_other_folders(c, tmp_path):
    case_id = _case(c)
    (safe := tmp_path / "everything").mkdir()

    def crash(_id):
        raise RuntimeError("boom")
    REGISTRY["delkit"].case_folders = [crash, lambda _id: [safe]]
    r = _delete(c, case_id)
    assert r.status_code == 200 and len(r.json()["problems"]) == 2 and safe.exists()


def test_upload_that_outlives_the_case_leaves_no_file(c, monkeypatch):
    case_id = _case(c)

    def deleted_meanwhile(name: str) -> str:  # runs after the upload's first check that the case exists
        with SessionLocal() as db:
            case_delete.erase(case_delete.remove(db, db.get(Case, case_id))[0])
        return name
    monkeypatch.setattr(notes, "clean_filename", deleted_meanwhile)
    assert c.put(f"/api/v1/cases/{case_id}/evidence?filename=a.txt", content=b"x").status_code == 404
    assert not list((config.DATA_DIR / "evidence" / f"case_{case_id}").iterdir())
