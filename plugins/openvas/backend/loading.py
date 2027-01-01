"""How far is OpenVAS with loading its tests? The first load takes long, and with too little memory it silently starts over."""
import re
import shutil
from pathlib import Path

LOG = Path("/var/log/gvm/gvmd.log")     # readable by everyone on Kali
MEMINFO = Path("/proc/meminfo")
DATABASE = Path("/var/lib/postgresql")  # grows by tens of GB during the first load
TAIL = 512 * 1024
STARTED, FINISHED = "Starting update ...", "Updating VTs in database ..."
LOW_DISK_GB = 5.0
ENOUGH_GB = 7.0                         # an "8 GB" machine shows a little less


def starts(log: str) -> int:
    """How often gvmd began loading the tests since it last finished doing so."""
    return log.rpartition(FINISHED)[2].count(STARTED)


def _tail() -> str:
    try:
        with LOG.open("rb") as f:
            f.seek(max(0, LOG.stat().st_size - TAIL))
            return f.read().decode(errors="replace")
    except OSError:
        return ""


def _memory_gb() -> float:
    try:
        return int(re.search(r"^MemTotal:\s+(\d+)", MEMINFO.read_text(), re.M)[1]) / 1048576
    except (OSError, TypeError):
        return 0.0


def low_disk() -> str:
    """A sentence when the disk of OpenVAS's database is nearly full, else "". The database stops when it is full."""
    try:
        free = shutil.disk_usage(DATABASE).free / 1024 ** 3
    except OSError:         # no database here: OpenVAS runs on another machine
        return ""
    if free >= LOW_DISK_GB:
        return ""
    return (f"The disk is nearly full ({free:.1f} GB free), and OpenVAS's database stops when it is. "
            "Free some space or make the disk bigger, then run in a terminal: intelsleuth openvas")


def explain(tests: int) -> dict:
    """{"stuck", "text"} for an OpenVAS that has no scan configs yet; `tests` = how many tests it has loaded."""
    if full := low_disk():
        return {"stuck": True, "text": full}
    if tests:
        return {"stuck": False, "text": f"OpenVAS has loaded {tests:,} tests and is now adding its scan configs. You can scan when that is done."}
    tries, memory = starts(_tail()), _memory_gb()
    if tries < 3:
        return {"stuck": False, "text": "OpenVAS is loading its vulnerability tests. The first time this takes from minutes to hours, "
                                        "and you don't have to do anything."}
    text = f"OpenVAS has started loading its tests {tries} times without finishing. "
    if 0 < memory < ENOUGH_GB:
        text += f"This machine has {memory:.1f} GB of memory and OpenVAS needs about 8 GB. Shut it down and give it more; the load then goes on by itself."
    else:
        text += "See what is wrong with: sudo gvm-check-setup"
    return {"stuck": True, "text": text}
