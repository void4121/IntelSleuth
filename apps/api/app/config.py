"""Central configuration. Override any value with an OSINT_* environment variable."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LEGACY_DATA_DIR = ROOT / "data"  # before ADR 0016 data lived inside the code folder and was lost on every update
_XDG = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
# Outside the code folder, so replacing the code (new tarball, fresh clone) keeps cases, account, keys, modules.
DATA_DIR = Path(os.environ.get("OSINT_DATA_DIR") or _XDG / "intelsleuth").expanduser()
DELETED_FOLDER = ".deleted"  # inside DATA_DIR: files of a deleted case while they are being erased (ADR 0037)
OLD_NAME_DATA_DIR = _XDG / "osint-platform"  # default folder before the app was renamed (ADR 0021)
PLUGINS_DIR = Path(os.environ.get("OSINT_PLUGINS_DIR", ROOT / "plugins"))
WEB_DIST = ROOT / "apps" / "web" / "dist"
DB_URL = os.environ.get("OSINT_DB_URL", f"sqlite:///{DATA_DIR / 'osint.db'}")
TRANSFORM_TIMEOUT = int(os.environ.get("OSINT_TRANSFORM_TIMEOUT", "60"))
MAX_JOBS = int(os.environ.get("OSINT_MAX_JOBS", "2"))  # jobs running at once; the rest wait queued
JOB_RETENTION_DAYS = int(os.environ.get("OSINT_JOB_RETENTION_DAYS", "90"))  # 0 = keep job history forever
REQUIRE_VPN = os.environ.get("OSINT_REQUIRE_VPN", "1") != "0"  # default of the Mullvad requirement until it is changed in the UI (ADR 0024)
UNDO_DAYS = int(os.environ.get("OSINT_UNDO_DAYS", "30"))  # deleted entities can be restored this long; 0 = no undo
AUTH_DISABLED = os.environ.get("OSINT_AUTH_DISABLED", "") == "1"  # only for tests/dev; never when exposed
COOKIE_SECURE = os.environ.get("OSINT_COOKIE_SECURE", "") == "1"  # set to 1 behind HTTPS
SESSION_DAYS = int(os.environ.get("OSINT_SESSION_DAYS", "14"))
EVIDENCE_MAX_MB = int(os.environ.get("OSINT_EVIDENCE_MAX_MB", "50"))  # largest evidence upload
