"""Undo for deleted entities (ADR 0023).

Before entities are deleted, a snapshot goes into `deletions`: the entities, their links, notes and graph
memberships, and which evidence files and exploitation records pointed at them. Undo restores the newest snapshot
of a case and drops it, so repeated undo walks back in order. Snapshots expire after config.UNDO_DAYS.

SQLite can give the id of a deleted row to a new one, so a remembered id only counts when its creation time matches.
"""
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from . import config, sources
from .db import SessionLocal
from .models import CaseGraph, Deletion, Edge, Entity, Evidence, Exploit, GraphMember, Note, as_utc, now

KEEP_PER_CASE = 50


def _ref(row: Any) -> dict:
    return {"id": row.id, "created_at": as_utc(row.created_at).isoformat()}


def _find(db: Session, model: Any, ref: dict) -> Any | None:
    """The row `ref` was made from, or None if it is gone (or its id now belongs to something else)."""
    row = db.get(model, ref["id"])
    return row if row is not None and _ref(row) == ref else None


def _time(iso: str) -> datetime:
    return datetime.fromisoformat(iso)


def _snapshot(db: Session, case_id: int, ents: list[Entity]) -> dict:
    ids = {e.id for e in ents}
    all_edges = db.scalars(select(Edge).where(Edge.case_id == case_id)).all()
    ends = {e.id: _ref(e) for e in db.scalars(select(Entity).where(Entity.case_id == case_id))}
    notes = [n for n in db.scalars(select(Note).where(Note.case_id == case_id)) if n.entity_id in ids]
    members = db.execute(select(GraphMember.entity_id, CaseGraph).join(CaseGraph, CaseGraph.id == GraphMember.graph_id)
                         .where(CaseGraph.case_id == case_id)).all()

    def pointing(model: Any) -> list[dict]:
        return [{**_ref(r), "entity_id": r.entity_id} for r in db.scalars(select(model).where(model.case_id == case_id))
                if r.entity_id in ids]

    return {
        "entities": [{**_ref(e), "type": e.type, "value": e.value, "label": e.label, "attrs": e.attrs, "source": e.source,
                      "sources": e.sources, "subject": bool(e.subject), "criticality": e.criticality or ""} for e in ents],
        "edges": [{"source_ref": ends[e.source_id], "target_ref": ends[e.target_id], "type": e.type, "source": e.source,
                   "sources": sources.of(e), "confidence": e.confidence or "", "note": e.note or "",
                   "created_at": _ref(e)["created_at"]}
                  for e in all_edges if e.source_id in ids or e.target_id in ids],
        "notes": [{"entity_id": n.entity_id, "body": n.body, "created_at": as_utc(n.created_at).isoformat(),
                   "updated_at": as_utc(n.updated_at).isoformat()} for n in notes],
        "members": [{"entity_id": eid, "graph": _ref(g)} for eid, g in members if eid in ids],
        "evidence": pointing(Evidence), "exploits": pointing(Exploit),
    }


def delete_entities(db: Session, case_id: int, ents: list[Entity]) -> bool:
    """Delete entities of one case with their links and notes. Returns whether it can be undone. Caller commits."""
    ids = {e.id for e in ents}
    undoable = config.UNDO_DAYS > 0
    if undoable:
        db.add(Deletion(case_id=case_id, data=_snapshot(db, case_id, ents)))
        db.flush()
        old = select(Deletion.id).where(Deletion.case_id == case_id).order_by(Deletion.id.desc()).offset(KEEP_PER_CASE)
        db.execute(delete(Deletion).where(Deletion.id.in_(list(db.scalars(old)))))
    for e in db.scalars(select(Edge).where(Edge.case_id == case_id)).all():
        if e.source_id in ids or e.target_id in ids:
            db.delete(e)
    db.flush()
    for e in ents:
        db.delete(e)
    db.flush()
    return undoable


def _restore_entity(db: Session, case_id: int, d: dict) -> Entity:
    """Recreate one entity (under its old id if free). If it was found again meanwhile, fold the old data into it."""
    from .attack_surface import CRIT_RANK
    ent = db.scalar(select(Entity).where(Entity.case_id == case_id, Entity.type == d["type"], Entity.value == d["value"]))
    if ent is None:
        ent = Entity(case_id=case_id, created_at=_time(d["created_at"]),
                     **{k: d[k] for k in ("type", "value", "label", "attrs", "source", "sources", "subject", "criticality")})
        if db.get(Entity, d["id"]) is None:
            ent.id = d["id"]
        db.add(ent)
        db.flush()
        return ent
    old = Entity(source=d["source"], sources=d["sources"], created_at=_time(d["created_at"]))  # never added to the session
    ent.sources = sources.combine(sources.of(old), sources.of(ent))
    ent.attrs = {**d["attrs"], **(ent.attrs or {})}
    ent.subject = bool(ent.subject or d["subject"])
    if ent.label in ("", ent.value):
        ent.label = d["label"]
    if CRIT_RANK.get(d["criticality"], 0) > CRIT_RANK.get(ent.criticality or "", 0):
        ent.criticality = d["criticality"]
    return ent


def undo(db: Session, case_id: int) -> dict | None:
    """Bring back the case's latest deletion. None if there is none. Caller commits.

    Returns {"restored": entity ids, "names": [...], "links_lost": links whose other end no longer exists}.
    """
    row = db.scalar(select(Deletion).where(Deletion.case_id == case_id).order_by(Deletion.id.desc()).limit(1))
    if row is None:
        return None
    d = row.data
    back: dict[int, Entity] = {e["id"]: _restore_entity(db, case_id, e) for e in d["entities"]}  # old id -> entity
    lost = 0
    for x in d["edges"]:
        a, z = (back.get(r["id"]) or _find(db, Entity, r) for r in (x["source_ref"], x["target_ref"]))
        if a is None or z is None:
            lost += 1
            continue
        edge = db.scalar(select(Edge).where(Edge.case_id == case_id, Edge.source_id == a.id, Edge.target_id == z.id,
                                            Edge.type == x["type"]))
        if edge is None:
            db.add(Edge(case_id=case_id, source_id=a.id, target_id=z.id, created_at=_time(x["created_at"]),
                        **{k: x[k] for k in ("type", "source", "sources", "confidence", "note")}))
            db.flush()
            continue
        edge.sources = sources.combine(x["sources"], sources.of(edge))  # found again meanwhile
        edge.confidence, edge.note = edge.confidence or x["confidence"], edge.note or x["note"]
    for n in d["notes"]:
        db.add(Note(case_id=case_id, entity_id=back[n["entity_id"]].id, body=n["body"],
                    created_at=_time(n["created_at"]), updated_at=_time(n["updated_at"])))
    for m in d["members"]:
        graph, ent = _find(db, CaseGraph, m["graph"]), back[m["entity_id"]]
        if graph is not None and db.get(GraphMember, (graph.id, ent.id)) is None:
            db.add(GraphMember(graph_id=graph.id, entity_id=ent.id))
    for model, key in ((Evidence, "evidence"), (Exploit, "exploits")):
        for r in d[key]:
            item = _find(db, model, {k: r[k] for k in ("id", "created_at")})
            if item is not None and item.entity_id is None:  # leave it alone if it was linked elsewhere meanwhile
                item.entity_id = back[r["entity_id"]].id
    db.delete(row)
    db.flush()
    return {"restored": [e.id for e in back.values()], "names": [f"{e.type} {e.value}" for e in back.values()], "links_lost": lost}


def prune() -> int:
    """Permanently drop snapshots older than config.UNDO_DAYS. Returns how many."""
    with SessionLocal() as db:
        res = db.execute(delete(Deletion).where(Deletion.created_at < now() - timedelta(days=config.UNDO_DAYS)))
        db.commit()
        return res.rowcount or 0
