"""How far is OpenVAS with loading its tests? The first load takes long, and with too little memory it silently starts over."""
import re
from pathlib import Path

LOG = Path("/var/log/gvm/gvmd.log")     # readable by everyone on Kali
MEMINFO = Path("/proc/meminfo")
TAIL = 512 * 1024
STARTED, FINISHED = "Starting update ...", "Updating VTs in database ..."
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


def explain(tests: int) -> dict:
    """{"stuck", "text"} for an OpenVAS that has no scan configs yet; `tests` = how many tests it has loaded."""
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
