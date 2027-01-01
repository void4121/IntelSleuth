"""Permanently delete a whole case: its rows and its files (ADR 0037). There is no undo.

SQLite may give the id of a deleted case to the next new one, so a folder left at `case_<id>` would show up in a
stranger's case. Folders are therefore first moved aside into `<data>/.deleted/` and only then erased: if a move
fails the case stays as it was, and if erasing fails the files are at least out of reach of any other case.
"""
import logging
import re
import shutil
import uuid
from contextlib import suppress
from pathlib import Path

from sqlalchemy import delete
from sqlalchemy.orm import Session

from . import case_files, config
from .db import SessionLocal
from .models import Case, Edge
from .plugins import REGISTRY
from .sdk import _RUN, RunContext

log = logging.getLogger("osint.case_delete")


def _deleted_dir() -> Path:
    return config.DATA_DIR / config.DELETED_FOLDER


def _plugin_folders(case_id: int) -> tuple[list[Path], list[str]]:
    """Folders named by the plugins' `@case_folders` functions, and a message for each plugin that failed."""
    found: list[Path] = []
    problems: list[str] = []
    for plugin in REGISTRY.values():
        for fn in plugin.case_folders:
            token = _RUN.set(RunContext(plugin.id, case_id))
            try:
                for path in map(Path, fn(case_id)):
                    if not re.search(rf"(?<!\d){case_id}$", path.name):  # a mistake here must not erase other data
                        raise ValueError(f"{path} is not a folder of case {case_id}")
                    found.append(path)
            except Exception as exc:  # noqa: BLE001  a broken plugin must not keep a case from being deleted
                log.exception("case_folders of plugin %s failed", plugin.id)
                problems.append(f"{plugin.name}: files may be left ({type(exc).__name__}: {exc})")
            finally:
                _RUN.reset(token)
    return found, problems


def folders(case_id: int) -> tuple[list[Path], list[str]]:
    """Every existing folder that belongs to the case, and problems met while asking the plugins."""
    named, problems = _plugin_folders(case_id)
    plugins = config.DATA_DIR / "plugins"
    found = [config.DATA_DIR / "evidence" / f"case_{case_id}", *case_files.cases_dir().glob(f"{case_id}-*"),
             *plugins.glob(f"*/case_{case_id}"), *plugins.glob(f"*/*/case_{case_id}"), *named]
    return [p for p in dict.fromkeys(found) if p.is_dir()], problems


def remove(db: Session, case: Case) -> tuple[Path, list[str]]:
    """Delete the case's rows and move its folders aside. Returns where they are now (for erase()) and problems.

    All or nothing: on an error the folders are put back and the case still exists. Call it on the event loop
    after stopping the case's jobs, without an await in between, so that no new job can start.
    """
    case_id, aside = case.id, _deleted_dir() / f"{case.id}-{uuid.uuid4().hex}"
    moved: list[tuple[Path, Path]] = []
    with case_files.export_lock:  # no plain-text copy may be written between the move and the commit
        found, problems = folders(case_id)
        try:
            for n, src in enumerate(found):
                aside.mkdir(parents=True, exist_ok=True)
                dst = aside / str(n)
                moved.append((src, dst))
                shutil.move(src, dst)
            # edges first: nothing indexes their ends, so cascading from each entity would scan them all every time
            db.execute(delete(Edge).where(Edge.case_id == case_id))
            db.execute(delete(Case).where(Case.id == case_id))
            db.commit()
        except BaseException:
            db.rollback()
            for src, dst in reversed(moved):
                if dst.exists() and not src.exists():  # both: a move to another disk failed halfway, so keep both
                    shutil.move(dst, src)
            with suppress(OSError):
                aside.rmdir()  # only if empty
            raise
    return aside, problems


def erase(aside: Path) -> list[str]:
    """Erase folders that remove() moved aside. Returns a message if something could not be erased."""
    if not aside.exists():
        return []
    try:
        shutil.rmtree(aside)
    except OSError as exc:
        return [f"could not erase {aside}: {exc.strerror or exc}"]
    return []


def sweep() -> None:
    """At startup: erase what an interrupted deletion left behind. Skips folders whose case id exists: the server may
    have stopped before the deletion was committed, and then these are that case's only files."""
    if not _deleted_dir().is_dir():
        return
    with SessionLocal() as db:
        for aside in _deleted_dir().iterdir():
            case_id = aside.name.partition("-")[0]
            if case_id.isdigit() and db.get(Case, int(case_id)) is None:
                for problem in erase(aside):
                    log.warning(problem)
