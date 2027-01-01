"""Programs that need root, run with sudo in the user's own shell (Shell tab), where they type the password (ADR 0034).

Only `process.run_process(root=True)` uses this, inside a job: so the scope check has passed and `vpn.guarded` watches.
The app may not signal a root program itself. It stops one the way a user would: Ctrl+C, and if that does not help by
closing the terminal, which sudo passes on. What is typed or shown in the shell is not read.
"""
import asyncio
import shlex
import time
from collections.abc import AsyncIterator
from contextvars import ContextVar
from pathlib import Path

from .shell import CLEAR_LINE, Shell, ShellError

SHELL: ContextVar[Shell | None] = ContextVar("osint_root_shell", default=None)   # the shell of the current job

POLL_SECONDS = 0.5
START_SECONDS = 3.0      # back at the prompt this long without the program having been seen: it is over already
SETTLE_SECONDS = 1.0     # not seen for this long after Ctrl+C: it is really gone
STOP_SECONDS = 5.0       # how long Ctrl+C, and then closing the terminal, may take
MAX_LINE = 4000          # a shell without line editing cuts longer lines off, which could change the last target

_tasks: set[asyncio.Task[None]] = set()


def command(argv: list[str]) -> str:
    """The line to type. Raises ShellError for arguments that can't safely be typed into a terminal."""
    line = shlex.join(["sudo", *argv])
    if not line.isprintable():   # a control character is a key press here
        raise ShellError("the command has characters that can't be typed into a shell")
    if len(line.encode()) > MAX_LINE:
        raise ShellError("the command is too long for the shell: select fewer targets")
    return line


def running(argv: list[str]) -> bool:
    """Is a process with these arguments there (sudo waiting for the password, or the program itself)?"""
    tail = [a.encode() for a in argv[1:]]
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit():
            try:
                args = (entry / "cmdline").read_bytes().split(b"\0")[:-1]
            except OSError:   # it ended meanwhile
                continue
            if len(args) > len(tail) and args[len(args) - len(tail):] == tail:
                return True
    return False


async def run(sh: Shell, argv: list[str]) -> AsyncIterator[str]:
    """Type the command into `sh` and wait until it is over. Yields what the user should know.

    Leaving early (cancelled, timed out, VPN lost) stops the program first. Raises ShellError if it can't run or stop.
    """
    await sh.run_line(command(argv))
    over = False
    try:
        yield "Running in the Shell tab. If it asks for your password, type it there."
        await _wait(sh, argv)
        over = True
    finally:
        if over:
            sh.working = False
        else:   # its own task: a second cancellation must not interrupt the stopping
            task = asyncio.create_task(_stop(sh, argv))
            _tasks.add(task)
            task.add_done_callback(_tasks.discard)
            await asyncio.shield(task)


async def _wait(sh: Shell, argv: list[str]) -> None:
    """Return when the program is over. Ctrl+Z or `bg` is not over: then it still exists."""
    seen = False
    idle_since: float | None = None
    while not sh.closed:
        await asyncio.sleep(POLL_SECONDS)
        if running(argv):
            seen, idle_since = True, None
            continue
        idle_since = (idle_since or time.monotonic()) if sh.at_prompt() else None
        if idle_since and (seen or time.monotonic() - idle_since >= START_SECONDS):
            return
    raise ShellError("the shell was closed before it finished")


async def _gone(argv: list[str], interrupt: Shell | None = None) -> bool:
    """Wait up to STOP_SECONDS for the program to end, pressing Ctrl+C in `interrupt` while it has not."""
    end = time.monotonic() + STOP_SECONDS
    gone_since: float | None = None
    while (now := time.monotonic()) < end:
        if running(argv):
            gone_since = None
            if interrupt and not interrupt.closed:
                interrupt.write(b"\x03")
        else:
            gone_since = gone_since or now
            if now - gone_since >= SETTLE_SECONDS:
                return True
        await asyncio.sleep(POLL_SECONDS / 2)
    return not running(argv)


async def _stop(sh: Shell, argv: list[str]) -> None:
    try:
        if not sh.closed:
            if running(argv) and sh.at_prompt():   # suspended with Ctrl+Z, or in the background: Ctrl+C can't reach it
                sh.write(f"{CLEAR_LINE}fg %sudo\r".encode())
                await asyncio.sleep(POLL_SECONDS)
            sh.write(b"\x03")   # also when it is not there yet: it may be about to start
            if await _gone(argv, interrupt=sh):
                return
        sh.close()
        if not await _gone(argv):
            raise ShellError(f"{argv[0]} could not be stopped and still runs as root. Run this in a terminal: sudo pkill {argv[0]}")
    finally:
        sh.working = False
