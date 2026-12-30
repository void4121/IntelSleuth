# ADR 0023: Keep partial results, undo deletions, record every source

Date: 2026-12-30 · Status: accepted

## Context
Work could be lost or under-reported in three ways: a run that timed out on its last target threw away the results of
all the others (ADR 0001); a deleted entity took its links and notes with it for good; and when several tools found
the same entity only the first was recorded.

## Decision
- **Partial results.** A job that fails, times out or is cancelled saves everything the transform had yielded, in one
  transaction. Its status stays `failed` / `cancelled` and its `result` gets `partial: true`. New entities of a failed
  run trigger automation rules as usual; those of a cancelled run do not, because the user asked for it to stop.
  Only yielded items count: output of a program that was killed before the plugin parsed it is in the log only.
- **Undo.** `app/trash.py` stores a snapshot (`deletions` table) before entities are deleted: entities, links, notes,
  graph tabs, and which evidence and exploitation records pointed at them. `POST /cases/{id}/entities/undo-delete`
  restores the newest snapshot of the case; calling it again goes one further back. In the UI: the Undo button in the
  message, Ctrl+Z on the graph page, and the command palette. An entity found again in the meantime is merged with
  the old one. Ids are checked against creation times because SQLite reuses them.
- **Sources.** `entities.sources` and `edges.sources` list `{source, first_seen, last_seen}` for everything that
  reported the row (`app/sources.py`). `source` still says what created it. The entities a transform runs on are not
  counted as found by it. Older rows show their creator and creation date; repeat finds before this change are unknown.
  Shown in the inspector, reports, dossiers and `entities.csv` (new last column).

## Consequences
- Deleted entities stay in the database, and so in backups, for up to 30 days (the last 50 deletions per case).
  Set `OSINT_UNDO_DAYS` to change that; `0` deletes at once and turns undo off.
- Undo covers entities. Deleting a single link, a note, an evidence file or a graph tab still asks first and is final.
- Migration 0010 only adds columns and a table.
