"""Tool installs in the user's own shell (Shell tab), so that they can answer sudo's password prompt (ADR 0033).

The fixed install command is typed into the shell as if the user did it. What is typed back, the password included,
goes straight to the terminal like all other keys; nothing here reads it or the shell's output.
"""
import asyncio
import os
import time

from . import tools
from .shell import Shell

POLL_SECONDS = 0.25
START_SECONDS = 3.0      # by then the command must have started, or it was too quick to be seen
SETTLE_SECONDS = 1.5     # the shell must be back at its prompt this long before an install counts as failed
CLEAR_LINE = "\x05\x15"  # Ctrl+E Ctrl+U: drop a half-typed line, so that nothing gets joined to the command

_tasks: set[asyncio.Task] = set()


def command(method: str, package: str) -> str:
    """The line to type. Package names come from a manifest and were validated by regex: no quoting needed."""
    line = tools.copy_command(method, package)
    return line.removeprefix("sudo ") if os.geteuid() == 0 else line


async def start(sh: Shell, bin_name: str, method: str, package: str) -> tools.Install:
    """Type the install into `sh`. Raises ValueError (user-facing) if it can't, InstallBusy if it can't now."""
    if tools.running():
        raise tools.InstallBusy("another install is still running")
    if method == "pipx" and not tools.which("pipx"):
        raise ValueError("pipx is missing. In the Shell tab, run: sudo apt install pipx")
    line = command(method, package)
    inst = tools.Install(next(tools.next_id), bin_name, method, package, line.split(), shell_id=sh.id)
    tools.INSTALLS[inst.id] = inst   # before the first await: it holds the place of the one running install
    try:
        if not await sh.ready():
            raise tools.InstallBusy("something is running in your shell: finish or stop it there, then press Install again")
        sh.write(f"{CLEAR_LINE}{line}\r".encode())
    except BaseException:
        del tools.INSTALLS[inst.id]
        raise
    sh.installing = True
    task = asyncio.create_task(_follow(sh, inst))
    _tasks.add(task)  # the loop keeps only a weak reference
    task.add_done_callback(_tasks.discard)
    return inst


async def _follow(sh: Shell, inst: tools.Install) -> None:
    """Wait until the command is over. The program being there decides whether it worked."""
    seen = False                       # the command was seen running
    idle_since: float | None = None
    try:
        while not sh.closed:
            await asyncio.sleep(POLL_SECONDS)
            now = time.monotonic()
            if not sh.at_prompt():
                seen, idle_since = True, None
                continue
            if tools.which(inst.bin):
                break
            idle_since = idle_since or now
            if now - idle_since >= (SETTLE_SECONDS if seen else START_SECONDS):
                break
        ok = tools.which(inst.bin) is not None
        if sh.closed and not ok:
            inst.add("The shell was closed before the install finished.")
        elif not ok:
            inst.add("The Shell tab shows why. If the package was not found, run `sudo apt update` there and try again.")
    finally:
        sh.installing = False
        inst.returncode = 0 if tools.which(inst.bin) else 1
        inst.status = "done" if inst.returncode == 0 else "failed"
