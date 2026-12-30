"""Entity/edge persistence helpers (dedupe + provenance)."""
import ipaddress
import re
from datetime import datetime
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import sources
from .models import Edge, Entity, Evidence, Exploit, GraphMember, Note, now
from .sdk import EdgeOut, EntityOut

LOWERCASE_TYPES = {"domain", "host", "email"}
URL_HEAD = re.compile(r"^([a-z][a-z0-9+.-]*://)?([^/?#]*)", re.I)


def _normalize_url(value: str) -> str:
    """Lower-case the scheme and host only: paths and queries are case-sensitive (ADR 0022)."""
    m = URL_HEAD.match(value)
    scheme, netloc = m.group(1) or "", m.group(2)
    user, at, host = netloc.rpartition("@")
    return scheme.lower() + user + at + host.lower() + value[m.end():]


def normalize(type_: str, value: str) -> str:
    """The stored form of an entity value; two spellings of the same thing must give the same result."""
    value = value.strip()
    if type_ == "url":
        return _normalize_url(value)
    return value.lower() if type_ in LOWERCASE_TYPES else value


def upsert_entity(db: Session, case_id: int, type_: str, value: str, label: str | None = None,
                  attrs: dict | None = None, source: str = "manual", created: set[int] | None = None,
                  seen_at: datetime | None = None, inputs: set[int] | None = None) -> Entity:
    """Find or create an entity of the case (attrs are merged). New ids are added to `created` if given.

    `source` is recorded as having reported it at `seen_at` (default: now), except for `inputs`: the entities a
    transform was run on, which it did not find."""
    value = normalize(type_, value)
    ent = db.scalar(select(Entity).where(Entity.case_id == case_id, Entity.type == type_, Entity.value == value))
    if ent is None:
        ent = Entity(case_id=case_id, type=type_, value=value, label=label or value,
                     attrs=attrs or {}, source=source)
        db.add(ent)
        db.flush()
        if created is not None:
            created.add(ent.id)
    elif attrs:
        ent.attrs = {**ent.attrs, **attrs}
    if ent.id not in (inputs or ()):
        sources.add(ent, source, seen_at)
    return ent


def upsert_edge(db: Session, case_id: int, source_id: int, target_id: int, type_: str, source: str,
                seen_at: datetime | None = None) -> Edge:
    edge = db.scalar(select(Edge).where(Edge.case_id == case_id, Edge.source_id == source_id,
                                        Edge.target_id == target_id, Edge.type == type_))
    if edge is None:
        edge = Edge(case_id=case_id, source_id=source_id, target_id=target_id, type=type_, source=source)
        db.add(edge)
        db.flush()
    sources.add(edge, source, seen_at)
    return edge


SCOPED_TYPES = {"domain", "host", "ip", "netblock", "url"}


def _url_host(value: str) -> str | None:
    """Host of an http(s) URL, or None if it is not one or tools could disagree about which host it names."""
    if "\\" in value or any(c.isspace() or ord(c) < 32 for c in value):
        return None
    try:
        p = urlsplit(value)
        return p.hostname if p.scheme in {"http", "https"} else None
    except ValueError:
        return None


def _network(text: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def in_scope(scope_text: str, type_: str, value: str) -> bool:
    """Empty scope = unrestricted. Only domain/host/ip/netblock/url entities are checked.

    A netblock is in scope only if the whole block lies inside one scope IP/CIDR entry.
    A url is in scope if its host is; a url whose host cannot be read is not (ADR 0022).
    """
    entries = [s.strip().lower() for s in scope_text.splitlines() if s.strip()]
    if not entries or type_ not in SCOPED_TYPES:
        return True
    value = value.strip().lower()
    if type_ == "url":
        host = _url_host(value)
        if not host:
            return False
        value = host.rstrip(".")
    if type_ == "netblock":
        block = _network(value)
        return block is not None and any(
            (net := _network(e)) is not None and block.version == net.version and block.subnet_of(net)
            for e in entries)
    for e in entries:
        if "/" in e:
            net = _network(e)
            try:
                if net is not None and ipaddress.ip_address(value) in net:
                    return True
            except ValueError:
                pass
        elif value == e or value.endswith("." + e):
            return True
    return False


def apply_results(db: Session, case_id: int, results: list, source: str, graph_id: int | None = None,
                  created: set[int] | None = None, inputs: set[int] | None = None) -> dict:
    """Upsert transform output (EntityOut/EdgeOut; anything else is ignored) and show every entity it touches
    in graph `graph_id` (the graph the job was started from; None = the main graph). `inputs` = ids of the entities the transform ran on.
    Caller commits."""
    from .graphs import add_members, resolve  # graphs imports models only; local import keeps this module light
    made_e = made_edges = 0
    seen_at = now()
    touched: set[int] = set()
    for r in results:
        if isinstance(r, EntityOut):
            touched.add(upsert_entity(db, case_id, r.type, r.value, r.label, r.attrs, source, created, seen_at, inputs).id)
            made_e += 1
        elif isinstance(r, EdgeOut):
            a = upsert_entity(db, case_id, r.source_type, r.source_value, source=source, created=created, seen_at=seen_at, inputs=inputs)
            b = upsert_entity(db, case_id, r.target_type, r.target_value, source=source, created=created, seen_at=seen_at, inputs=inputs)
            upsert_edge(db, case_id, a.id, b.id, r.type, source, seen_at)
            touched |= {a.id, b.id}
            made_edges += 1
    g = resolve(db, case_id, graph_id) or resolve(db, case_id, None)  # graph deleted while the job ran: main
    if touched and g is not None:
        add_members(db, g.id, touched)
    return {"entities_emitted": made_e, "edges_emitted": made_edges}


def shortest_path(db: Session, case_id: int, source_id: int, target_id: int,
                  max_nodes: int = 50_000) -> tuple[list[int], list[int]] | None:
    """Fewest-hops path between two entities, ignoring edge direction. Returns (node ids, edge ids) or None.

    Plain BFS over the case's edges; a graph database backend could replace this function.
    """
    from collections import deque
    adj: dict[int, list[tuple[int, int]]] = {}
    for eid, a, b in db.execute(select(Edge.id, Edge.source_id, Edge.target_id).where(Edge.case_id == case_id)):
        adj.setdefault(a, []).append((b, eid))
        adj.setdefault(b, []).append((a, eid))
    prev: dict[int, tuple[int, int] | None] = {source_id: None}
    queue = deque([source_id])
    while queue and len(prev) <= max_nodes:
        node = queue.popleft()
        if node == target_id:
            nodes, edges = [node], []
            while prev[node] is not None:
                node, eid = prev[node]
                nodes.append(node)
                edges.append(eid)
            return nodes[::-1], edges[::-1]
        for nxt, eid in adj.get(node, []):
            if nxt not in prev:
                prev[nxt] = (node, eid)
                queue.append(nxt)
    return None


def merge_entities(db: Session, src: Entity, dst: Entity) -> Entity:
    """Fold `src` into `dst` (same case): links, notes, evidence, exploitation records and graph memberships move to `dst`,
    attributes are merged (dst wins on conflicts), a subject stays a subject and the higher criticality is kept, then
    `src` is deleted. Self-links are dropped; a duplicate link passes its rating and note on. Caller commits."""
    from .attack_surface import CRIT_RANK
    if src.case_id != dst.case_id or src.id == dst.id:
        raise ValueError("can only merge two different entities of one case")
    for e in db.scalars(select(Edge).where((Edge.source_id == src.id) | (Edge.target_id == src.id))).all():
        a = dst.id if e.source_id == src.id else e.source_id
        b = dst.id if e.target_id == src.id else e.target_id
        dup = db.scalar(select(Edge).where(Edge.case_id == e.case_id, Edge.source_id == a, Edge.target_id == b,
                                          Edge.type == e.type, Edge.id != e.id))
        if a == b or dup:
            if dup:
                dup.confidence = dup.confidence or e.confidence
                dup.note = dup.note or e.note
                dup.sources = sources.combine(sources.of(dup), sources.of(e))
            db.delete(e)
        else:
            e.source_id, e.target_id = a, b
    db.flush()
    for n in db.scalars(select(Note).where(Note.entity_id == src.id)):
        n.entity_id = dst.id
    for ev in db.scalars(select(Evidence).where(Evidence.entity_id == src.id)):
        ev.entity_id = dst.id
    for x in db.scalars(select(Exploit).where(Exploit.entity_id == src.id)):
        x.entity_id = dst.id
    dst.subject = bool(dst.subject or src.subject)
    if CRIT_RANK.get(src.criticality or "", 0) > CRIT_RANK.get(dst.criticality or "", 0):
        dst.criticality = src.criticality
    have = set(db.scalars(select(GraphMember.graph_id).where(GraphMember.entity_id == dst.id)))
    for gid in db.scalars(select(GraphMember.graph_id).where(GraphMember.entity_id == src.id)).all():
        if gid not in have:
            db.add(GraphMember(graph_id=gid, entity_id=dst.id))
    dst.sources = sources.combine(sources.of(dst), sources.of(src))
    dst.attrs = {**(src.attrs or {}), **(dst.attrs or {})}
    db.flush()
    db.delete(src)
    db.flush()
    return dst
