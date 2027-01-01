"""The data folder (ADR 0016): where it is, moving the old in-repo `data/` there, its size, and backups.

Everything that belongs to one installation lives in config.DATA_DIR: osint.db (cases, account, settings),
secrets.json (API keys/passwords), plugins/<id>/ (recon-ng home + modules, scan output), evidence/, cases/
(plain-text exports). It is outside the code folder, so installing a new version of the code keeps it.
"""
import shutil
import sqlite3
import zipfile
from contextlib import suppress
from datetime import datetime
from pathlib import Path

from . import config

MOVED_NOTE = "MOVED.txt"
SECRETS_FILE = "secrets.json"
TLS_PREFIX = "tls/"  # left over from the home-network mode (ADR 0031) until the launcher removes it: a private key, never in a backup
SKIP_SUFFIXES = ("-wal", "-shm", "-journal")  # SQLite side files: the DB goes in as a consistent snapshot


def adopt_old_name(old: Path | None = None, new: Path | None = None) -> bool:
    """Move the data folder from its pre-rename name to the current one, once (ADR 0021).

    A symlink is left at the old path, so stored absolute paths and an older version of the code keep working.
    Does nothing when the new folder already has content. If the move fails the error is raised on purpose:
    carrying on would open an empty database and look like every case was lost. Returns True when moved.
    """
    old = old or config.OLD_NAME_DATA_DIR
    new = new or config.DATA_DIR
    if old.is_symlink() or not old.is_dir() or (new.exists() and any(new.iterdir())):
        return False
    pending = pending_restore_path(old)
    old.rename(new)
    if pending.exists():
        pending.rename(pending_restore_path(new))
    with suppress(OSError):  # a filesystem without symlinks: the data itself has moved fine
        old.symlink_to(new, target_is_directory=True)
    return True


def adopt_legacy_data(src: Path | None = None, dst: Path | None = None) -> bool:
    """Copy the old `<repo>/data` into the data folder once, if the data folder has no database yet.

    The old folder is left in place (nothing is deleted) with a MOVED.txt saying where the data went.
    Returns True when something was copied.
    """
    src = src or config.LEGACY_DATA_DIR
    dst = dst or config.DATA_DIR
    if src.resolve() == dst.resolve() or not (src / "osint.db").is_file() or (dst / "osint.db").exists():
        return False
    if (src / MOVED_NOTE).exists():
        return False  # copied before (and the new DB was removed on purpose): don't resurrect it
    dst.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dst, dirs_exist_ok=True)
    (src / MOVED_NOTE).write_text(
        f"The platform's data was copied to {dst} on {datetime.now():%Y-%m-%d %H:%M}.\n"
        "This folder is no longer used and can be deleted once you have checked that everything is there.\n")
    return True


def _size(f: Path) -> int:
    """Size of a file, 0 if it is gone: case files are rewritten through temporary files in the background."""
    try:
        return f.stat().st_size if f.is_file() else 0
    except FileNotFoundError:
        return 0


def usage(root: Path | None = None) -> list[dict]:
    """Size of each top-level item of the data folder, biggest first."""
    root = root or config.DATA_DIR
    sizes: dict[str, int] = {}
    for p in sorted(root.iterdir()) if root.exists() else []:
        size = _size(p) if p.is_file() else sum(_size(f) for f in p.rglob("*"))
        name = p.name + ("/" if p.is_dir() else "")
        for suf in SKIP_SUFFIXES:  # osint.db-wal etc. are part of osint.db
            name = name.removesuffix(suf)
        sizes[name] = sizes.get(name, 0) + size
    return [{"name": n, "bytes": b} for n, b in sorted(sizes.items(), key=lambda x: -x[1])]


def write_backup(dest: Path, include_secrets: bool, root: Path | None = None) -> Path:
    """Zip the whole data folder into `dest`. The database is copied with SQLite's online backup API, so this is
    safe while the server runs. secrets.json is only included when asked (the CLI asks; the web UI never does)."""
    root = root or config.DATA_DIR
    db_file = root / "osint.db"
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        if db_file.exists():
            snap = dest.with_suffix(".db-snapshot")
            try:
                with sqlite3.connect(db_file) as src, sqlite3.connect(snap) as out:
                    src.backup(out)
                z.write(snap, "osint.db")
            finally:
                snap.unlink(missing_ok=True)
        for f in sorted(root.rglob("*")):
            rel = f.relative_to(root).as_posix()
            if not f.is_file() or rel.startswith("osint.db") or rel.endswith(SKIP_SUFFIXES) or rel == MOVED_NOTE \
                    or rel.startswith((TLS_PREFIX, f"{config.DELETED_FOLDER}/")):
                continue
            if rel == SECRETS_FILE and not include_secrets:
                continue
            try:
                z.write(f, rel)
            except FileNotFoundError:  # a temporary file that was renamed meanwhile
                continue
    return dest


def pending_restore_path(root: Path | None = None) -> Path:
    """Where the web UI parks an uploaded backup until the next start (next to the data folder, not inside it)."""
    root = root or config.DATA_DIR
    return root.with_name(f"{root.name}.restore-pending.zip")


def check_backup(archive: Path) -> None:
    """Raise ValueError unless this is a platform backup with only safe paths."""
    try:
        with zipfile.ZipFile(archive) as z:
            names = z.namelist()
    except zipfile.BadZipFile:
        raise ValueError("not a zip file") from None
    if "osint.db" not in names:
        raise ValueError("not a platform backup (no osint.db inside)")
    for n in names:
        if n.startswith("/") or ".." in Path(n).parts:
            raise ValueError(f"unsafe path in backup: {n}")


def apply_pending_restore(root: Path | None = None) -> Path | None:
    """At startup, before the database is opened: restore a backup uploaded in the web UI. Returns the kept old
    folder, or None when nothing was pending. A bad file is renamed to .failed and the current data is kept."""
    pending = pending_restore_path(root)
    if not pending.exists():
        return None
    try:
        kept = restore_backup(pending, root)
    except (OSError, ValueError) as exc:
        pending.rename(pending.with_suffix(".failed"))
        print(f"restore of {pending} failed, data unchanged: {exc}")
        return None
    pending.unlink()
    return kept


def restore_backup(archive: Path, root: Path | None = None) -> Path:
    """Replace the data folder with a backup zip. Run only while the server is stopped.

    The current folder is kept as `<name>.before-restore-<time>` next to it. Returns that path.
    """
    root = root or config.DATA_DIR
    check_backup(archive)  # refuses absolute paths and ../ (zip slip)
    with zipfile.ZipFile(archive) as z:
        kept = root.with_name(f"{root.name}.before-restore-{datetime.now():%Y%m%d-%H%M%S}")
        if root.exists():
            root.rename(kept)
        root.mkdir(parents=True)
        z.extractall(root)
    if (kept / SECRETS_FILE).exists() and not (root / SECRETS_FILE).exists():
        shutil.copy2(kept / SECRETS_FILE, root / SECRETS_FILE)  # a UI backup has no keys: keep the current ones
    if (root / SECRETS_FILE).exists():
        (root / SECRETS_FILE).chmod(0o600)
    return kept
