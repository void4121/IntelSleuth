import asyncio

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import activity, case_delete, case_files, events, graph, graphs, jobs, sources, trash
from ..db import get_session
from ..models import Case, Edge, Entity, Job
from ..plugins import find_transform
from ..schemas import (ActivityOut, CaseDeletedOut, CaseDeleteIn, CaseIn, CaseOut, EdgeIn, EdgeOut, EdgePatch, EntityIdsIn, EntityIn, EntityPatch,
                       GraphOut, NodeOut, PathOut, RunIn, UndoOut)
from ..sdk import InputEntity
from ..shell import Shell

router = APIRouter(prefix="/api/v1/cases", tags=["cases"])


def _case(db: Session, case_id: int) -> Case:
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(404, "case not found")
    return case


def _ent(e: Entity) -> dict:
    return {"id": e.id, "type": e.type, "value": e.value, "label": e.label, "attrs": e.attrs, "source": e.source,
            "sources": sources.out(e),
            "subject": bool(e.subject), "criticality": e.criticality or ""}


def edge_out(e: Edge) -> dict:
    return {"id": e.id, "source": e.source_id, "target": e.target_id, "type": e.type, "confidence": e.confidence or "",
            "note": e.note or "", "origin": e.source, "sources": sources.out(e)}


def _entity(db: Session, case_id: int, entity_id: int) -> Entity:
    ent = db.get(Entity, entity_id)
    if not ent or ent.case_id != case_id:
        raise HTTPException(404, "entity not found")
    return ent


@router.get("", response_model=list[CaseOut])
def list_cases(db: Session = Depends(get_session)):
    return db.scalars(select(Case).order_by(Case.id.desc())).all()


@router.post("", response_model=CaseOut)
def create_case(body: CaseIn, request: Request, db: Session = Depends(get_session)):
    case = Case(**body.model_dump())
    db.add(case)
    db.flush()
    graphs.main_graph(db, case.id)
    activity.log(db, case.id, "case.create", f"created case {case.name!r}", activity.actor(request))
    db.commit()
    case_files.touch(case.id)
    return case


@router.put("/{case_id}", response_model=CaseOut)
def update_case(case_id: int, body: CaseIn, request: Request, db: Session = Depends(get_session)):
    case = _case(db, case_id)
    changed = [k for k, v in body.model_dump().items() if getattr(case, k) != v]
    for k, v in body.model_dump().items():
        setattr(case, k, v)
    if changed:
        activity.log(db, case_id, "case.update", "changed " + ", ".join(changed), activity.actor(request))
    db.commit()
    case_files.touch(case_id)
    return case


@router.post("/{case_id}/delete", response_model=CaseDeletedOut)
async def delete_case(case_id: int, body: CaseDeleteIn, db: Session = Depends(get_session)):
    """Permanently delete the case with everything in it, including its files. No undo (ADR 0037). Its running jobs
    are stopped first. 400 unless `confirm_name` is the case's name."""
    _check_name(_case(db, case_id), body.confirm_name)
    await jobs.manager.cancel_case(case_id)
    db.expire_all()  # it may have been renamed or deleted while the jobs stopped
    case = _case(db, case_id)
    _check_name(case, body.confirm_name)
    try:
        aside, problems = case_delete.remove(db, case)
    except OSError as exc:
        raise HTTPException(500, f"nothing was deleted: could not move the case's files ({exc.strerror or exc})") from None
    return {"deleted": case_id, "problems": problems + await asyncio.to_thread(case_delete.erase, aside)}


def _check_name(case: Case, typed: str) -> None:
    if typed.strip() != case.name.strip():
        raise HTTPException(400, "the typed name does not match the name of the case")


@router.get("/{case_id}/graph", response_model=GraphOut)
def get_graph(case_id: int, db: Session = Depends(get_session)):
    _case(db, case_id)
    ents = db.scalars(select(Entity).where(Entity.case_id == case_id)).all()
    edges = db.scalars(select(Edge).where(Edge.case_id == case_id)).all()
    return {"nodes": [_ent(e) for e in ents],
            "edges": [edge_out(e) for e in edges]}


@router.post("/{case_id}/entities", response_model=NodeOut)
def add_entity(case_id: int, body: EntityIn, request: Request, db: Session = Depends(get_session)):
    _case(db, case_id)
    g = graphs.resolve(db, case_id, body.graph_id)
    if g is None:
        raise HTTPException(404, "graph not found in this case")
    created: set[int] = set()
    ent = graph.upsert_entity(db, case_id, body.type, body.value, created=created)
    graphs.add_members(db, g.id, {ent.id})
    if created:
        activity.log(db, case_id, "entity.add", f"added {ent.type} {ent.value}", activity.actor(request))
    db.commit()
    case_files.touch(case_id)
    if created:
        events.emit("entities_added", case_id=case_id, entity_ids=[ent.id], graph_id=g.id, depth=0, job_id=None)
    return _ent(ent)


@router.patch("/{case_id}/entities/{entity_id}", response_model=NodeOut)
def edit_entity(case_id: int, entity_id: int, body: EntityPatch, request: Request, db: Session = Depends(get_session)):
    """Rename an entity: change its value and/or its display label. If the new value already exists as an entity
    of the same type in this case: 409, or with merge=true this entity is folded into that one (returned).
    `subject` marks / unmarks it as a subject of the case (ADR 0018)."""
    ent = _entity(db, case_id, entity_id)
    who = activity.actor(request)
    if body.subject is not None and bool(ent.subject) != body.subject:
        ent.subject = body.subject
        activity.log(db, case_id, "subject", f"{'marked' if body.subject else 'unmarked'} {ent.type} {ent.value} as subject", who)
    if body.criticality is not None and (ent.criticality or "") != body.criticality:
        ent.criticality = body.criticality
        activity.log(db, case_id, "criticality", f"{ent.type} {ent.value}: {body.criticality or 'cleared'}", who)
    if body.value is not None:
        value = graph.normalize(ent.type, body.value)
        if not value:
            raise HTTPException(400, "value must not be empty")
        if value != ent.value:
            clash = db.scalar(select(Entity).where(Entity.case_id == case_id, Entity.type == ent.type, Entity.value == value))
            if clash and not body.merge:
                raise HTTPException(409, f"this case already has a {ent.type} {value!r}")
            if clash:
                activity.log(db, case_id, "entity.merge", f"merged {ent.type} {ent.value} into {clash.value}", who)
                merged = graph.merge_entities(db, ent, clash)
                if body.label is not None:
                    merged.label = body.label.strip() or merged.value
                db.commit()
                case_files.touch(case_id)
                return _ent(merged)
            if ent.label in ("", ent.value) and body.label is None:
                ent.label = value  # the label just mirrored the value: keep mirroring it
            activity.log(db, case_id, "entity.rename", f"renamed {ent.type} {ent.value} to {value}", who)
            ent.value = value
    if body.label is not None:
        ent.label = body.label.strip() or ent.value
    db.commit()
    case_files.touch(case_id)
    return _ent(ent)


@router.delete("/{case_id}/entities/{entity_id}")
def delete_entity(case_id: int, entity_id: int, request: Request, db: Session = Depends(get_session)):
    ent = _entity(db, case_id, entity_id)
    activity.log(db, case_id, "entity.delete", f"deleted {ent.type} {ent.value}", activity.actor(request))
    undo = trash.delete_entities(db, case_id, [ent])
    db.commit()
    case_files.touch(case_id)
    return {"deleted": entity_id, "undo": undo}


@router.post("/{case_id}/entities/delete")
def delete_entities(case_id: int, body: EntityIdsIn, request: Request, db: Session = Depends(get_session)):
    """Delete many entities of one case (with their edges, notes) in one transaction. Ids from other cases or
    that no longer exist are ignored; returns the ids actually deleted and whether undo-delete can restore them."""
    _case(db, case_id)
    ents = db.scalars(select(Entity).where(Entity.case_id == case_id, Entity.id.in_(set(body.ids)))).all()
    ids, undo = [e.id for e in ents], False
    if ids:
        names = ", ".join(f"{e.type} {e.value}" for e in ents[:20]) + (f" (+{len(ents) - 20} more)" if len(ents) > 20 else "")
        activity.log(db, case_id, "entity.delete", f"deleted {len(ids)}: {names}", activity.actor(request))
        undo = trash.delete_entities(db, case_id, list(ents))
        db.commit()
        case_files.touch(case_id)
    return {"deleted": ids, "undo": undo}


@router.post("/{case_id}/entities/undo-delete", response_model=UndoOut)
def undo_delete(case_id: int, request: Request, db: Session = Depends(get_session)):
    """Restore the entities of the latest deletion with their links, notes and graph tabs (ADR 0023). Call again
    for the deletion before it. 404 when nothing is left to restore."""
    _case(db, case_id)
    done = trash.undo(db, case_id)
    if done is None:
        raise HTTPException(404, "nothing to undo")
    names = ", ".join(done["names"][:20]) + (f" (+{len(done['names']) - 20} more)" if len(done["names"]) > 20 else "")
    activity.log(db, case_id, "entity.restore", f"restored {len(done['names'])}: {names}", activity.actor(request))
    db.commit()
    case_files.touch(case_id)
    return done


@router.post("/{case_id}/edges", response_model=EdgeOut)
def add_edge(case_id: int, body: EdgeIn, request: Request, db: Session = Depends(get_session)):
    """Link two entities of the case by hand (an existing identical link is updated)."""
    a, z = _entity(db, case_id, body.source), _entity(db, case_id, body.target)
    if a.id == z.id:
        raise HTTPException(400, "an entity cannot link to itself")
    e = graph.upsert_edge(db, case_id, a.id, z.id, body.type.strip(), "manual")
    e.confidence, e.note = body.confidence, body.note
    activity.log(db, case_id, "link.add", f"{a.value} --{e.type}--> {z.value}" + (f" ({body.confidence})" if body.confidence else ""),
                 activity.actor(request))
    db.commit()
    case_files.touch(case_id)
    return edge_out(e)


@router.patch("/{case_id}/edges/{edge_id}", response_model=EdgeOut)
def rate_edge(case_id: int, edge_id: int, body: EdgePatch, request: Request, db: Session = Depends(get_session)):
    """Set how sure you are of a link (confirmed / likely / possible / ruled_out, "" = not rated) and why."""
    e = db.get(Edge, edge_id)
    if not e or e.case_id != case_id:
        raise HTTPException(404, "link not found")
    if body.confidence is not None:
        e.confidence = body.confidence
    if body.note is not None:
        e.note = body.note.strip()
    a, z = db.get(Entity, e.source_id), db.get(Entity, e.target_id)
    activity.log(db, case_id, "link.rate", f"{a.value if a else '?'} --{e.type}--> {z.value if z else '?'}: "
                 f"{e.confidence or 'not rated'}" + (f" ({e.note})" if e.note else ""), activity.actor(request))
    db.commit()
    case_files.touch(case_id)
    return edge_out(e)


@router.delete("/{case_id}/edges/{edge_id}")
def delete_edge(case_id: int, edge_id: int, request: Request, db: Session = Depends(get_session)):
    e = db.get(Edge, edge_id)
    if not e or e.case_id != case_id:
        raise HTTPException(404, "link not found")
    a, z = db.get(Entity, e.source_id), db.get(Entity, e.target_id)
    activity.log(db, case_id, "link.delete", f"{a.value if a else '?'} --{e.type}--> {z.value if z else '?'}", activity.actor(request))
    db.delete(e)
    db.commit()
    case_files.touch(case_id)
    return {"deleted": edge_id}


@router.get("/{case_id}/activity", response_model=list[ActivityOut])
def get_activity(case_id: int, limit: int = Query(500, ge=1, le=5000), db: Session = Depends(get_session)):
    """Who did what in this case, newest first (ADR 0018)."""
    _case(db, case_id)
    return activity.entries(db, case_id, limit)


@router.get("/{case_id}/path", response_model=PathOut)
def find_path(case_id: int, source: int, target: int, db: Session = Depends(get_session)):
    """Shortest path between two entities of the case (edge direction ignored)."""
    _case(db, case_id)
    for i in (source, target):
        e = db.get(Entity, i)
        if not e or e.case_id != case_id:
            raise HTTPException(404, "entity not found in this case")
    found = graph.shortest_path(db, case_id, source, target)
    return {"found": found is not None, "nodes": found[0] if found else [], "edges": found[1] if found else []}


def start_transform_job(db: Session, case_id: int, body: RunIn, auto: dict | None = None, who: str = "",
                        sh: Shell | None = None) -> Job:
    """Validate a transform run (incl. the scope check for active transforms) and start it as a job.

    This is the ONLY way transforms are started; both the sync run endpoint and /jobs call it.
    `sh`: the caller's own shell, in which the run may start programs that need root (ADR 0034).
    """
    case = _case(db, case_id)
    found = find_transform(body.transform)
    if not found:
        raise HTTPException(404, "unknown transform")
    meta, fn = found
    target_graph = graphs.resolve(db, case_id, body.graph_id)
    if target_graph is None:
        raise HTTPException(404, "graph not found in this case")
    db.commit()  # resolve() may have created the main graph
    ents = [e for e in (db.get(Entity, i) for i in body.entity_ids) if e and e.case_id == case_id]
    ents = [e for e in ents if e.type in meta.input_types]
    if not ents:
        raise HTTPException(400, f"no selected entities of type {meta.input_types}")
    if not meta.passive:
        bad = [e.value for e in ents if not graph.in_scope(case.scope, e.type, e.value)]
        if bad:
            raise HTTPException(403, f"out of scope for active transform: {', '.join(bad)}")
    inputs = [InputEntity(e.type, e.value, e.attrs) for e in ents]
    names = ", ".join(e.value for e in ents[:10]) + (f" (+{len(ents) - 10} more)" if len(ents) > 10 else "")
    activity.log(db, case_id, "run", f"{body.transform} on {names}", "automation" if auto else who)
    db.commit()
    return jobs.manager.submit_transform(case_id, body.transform, fn, inputs, [e.id for e in ents], body.options,
                                        meta.timeout,
                                        target_graph.id, auto, sh)


@router.post("/{case_id}/transforms/run", deprecated=True)
async def run(case_id: int, body: RunIn, db: Session = Depends(get_session)):
    """Run a transform and wait for it (deprecated, ADR 0017: use POST /cases/{id}/jobs + the SSE stream).
    Kept for scripts (curl) and tests; the UI no longer uses it. It is recorded as a job too."""
    job = await jobs.manager.wait(start_transform_job(db, case_id, body).id)
    if job.status == "succeeded":
        return job.result
    if job.error.startswith(jobs.TIMEOUT_PREFIX):
        raise HTTPException(504, "transform timed out")
    raise HTTPException(502, f"transform failed: {job.error}")
