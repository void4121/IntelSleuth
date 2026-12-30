"""Every source of an entity or link, with dates (ADR 0023).

`source` on the row stays what created it. `sources` lists everything that reported it since:
[{"source", "first_seen", "last_seen"}], oldest first, ISO times in UTC. Rows from before ADR 0023 have an empty
list; for those the creator and creation time stand in.
"""
from datetime import datetime

from .models import Edge, Entity, as_utc, now


def _created(row: Entity | Edge) -> dict:
    ts = (as_utc(row.created_at) or now()).isoformat()
    return {"source": row.source, "first_seen": ts, "last_seen": ts}


def of(row: Entity | Edge) -> list[dict]:
    """The sources of a row; never empty."""
    return [dict(s) for s in row.sources] if row.sources else [_created(row)]


def add(row: Entity | Edge, source: str, when: datetime | None = None) -> None:
    """Record that `source` reported this row (again) at `when` (default: now)."""
    ts = (when or now()).isoformat()
    known = of(row)
    mine = next((s for s in known if s["source"] == source), None)
    if mine is None:
        row.sources = [*known, {"source": source, "first_seen": ts, "last_seen": ts}]
    elif ts > mine["last_seen"]:
        mine["last_seen"] = ts
        row.sources = known


def combine(a: list[dict], b: list[dict]) -> list[dict]:
    """Union of two source lists: the earliest first_seen and latest last_seen of each source."""
    out: dict[str, dict] = {}
    for s in [*a, *b]:
        have = out.setdefault(s["source"], dict(s))
        have["first_seen"] = min(have["first_seen"], s["first_seen"])
        have["last_seen"] = max(have["last_seen"], s["last_seen"])
    return sorted(out.values(), key=lambda s: s["first_seen"])


def name(source: str) -> str:
    """Readable name: the transform's own name when its plugin is installed, else the stored id."""
    from .plugins import find_transform
    kind, _, tid = source.partition(":")
    if kind != "transform":
        return "added by hand" if source == "manual" else source
    found = find_transform(tid)
    return found[0].name if found else tid


def describe(items: list[dict]) -> str:
    """One line for reports: "Tool A (2026-12-01 to 2026-12-30); Tool B (2026-12-02)" (UTC dates)."""
    def dates(s: dict) -> str:
        first, last = s["first_seen"][:10], s["last_seen"][:10]
        return first if first == last else f"{first} to {last}"
    return "; ".join(f"{name(s['source'])} ({dates(s)})" for s in items)


def out(row: Entity | Edge) -> list[dict]:
    """The sources as the API returns them (schemas.SourceOut)."""
    return [{**s, "name": name(s["source"])} for s in of(row)]
