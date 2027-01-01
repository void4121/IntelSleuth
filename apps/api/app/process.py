"""Safe, streaming subprocess runner exposed to plugins as `app.sdk.run_process` (ADR 0002).

Rules it enforces (golden rule 2): argument list only, never a shell; the program must be a
bare name on an allowlist and is resolved through PATH; output is streamed line by line as
LogLine objects; nothing starts without the required VPN (ADR 0024) unless it is `offline`; on cancel/timeout the whole process group is terminated, then killed.
With `root=True` the program runs with sudo in the user's shell instead: `shell_root.py` (ADR 0034).
"""
import asyncio
import os
import signal
from collections.abc import AsyncIterator, Iterable
from contextlib import aclosing

from . import shell_root, vpn
from .sdk import LogLine
from .tools import which

READ_LIMIT = 1 << 20  # longest single output line we accept (bytes)
KILL_GRACE_SECONDS = 3.0


class ProcessError(Exception):
    """Raised for a refused command (not allowlisted, not installed, bad argv)."""


def _validate(argv: list[str], allow: Iterable[str]) -> str:
    if not isinstance(argv, list) or not argv:
        raise ProcessError("argv must be a non-empty list")
    for a in argv:
        if not isinstance(a, str) or "\x00" in a:
            raise ProcessError(f"invalid argument {a!r}")
    prog = argv[0]
    if os.sep in prog or prog not in set(allow):
        raise ProcessError(f"program {prog!r} is not allowlisted")
    path = which(prog)   # PATH plus ~/.local/bin (pipx) and ~/go/bin
    if not path:
        raise ProcessError(f"{prog} is not installed (not found on PATH)")
    return path


async def read_lines(stream: asyncio.StreamReader, limit: int = READ_LIMIT) -> AsyncIterator[bytes | None]:
    """Lines of `stream`; None in place of one longer than `limit`. Always reads to the end: a program whose output
    nobody reads blocks on the full pipe and never exits."""
    buf, skipping = b"", False
    while chunk := await stream.read(1 << 16):
        *lines, rest = chunk.split(b"\n")
        for line in lines:
            if not skipping:
                line = buf + line
                yield line if len(line) <= limit else None
            buf, skipping = b"", False
        if not skipping:
            buf += rest
            if len(buf) > limit:
                yield None
                buf, skipping = b"", True
    if buf:
        yield buf


class Process:
    """Iterate it to get LogLines; afterwards `returncode` holds the exit status.

        proc = run_process(["nmap", "-F", host], allow={"nmap"})
        async for line in proc:
            yield line
        if proc.returncode != 0: ...
    """

    def __init__(self, argv: list[str], allow: Iterable[str], cwd: str | None, env: dict[str, str] | None,
                 offline: bool = False, root: bool = False):
        self._path = _validate(argv, allow)  # fail fast, before anything is started
        self.argv = argv
        self._cwd = cwd
        self._offline = offline
        self._env = {**os.environ, **env} if env else None
        self.returncode: int | None = None
        self.pid: int | None = None
        self._root = root and os.geteuid() != 0
        if self._root:
            if cwd or env:
                raise ProcessError("root programs run without cwd and env")
            if shell_root.SHELL.get() is None:
                raise ProcessError("this needs root: start it from its own tab, with the Shell tab turned on, "
                                   "so that you can type your password")
            if not which("sudo"):
                raise ProcessError("this needs root, and sudo is not installed")

    async def __aiter__(self) -> AsyncIterator[LogLine]:
        if not self._offline:
            await vpn.require()
        if self._root:
            sh = shell_root.SHELL.get()
            assert sh is not None   # checked in __init__
            async with aclosing(shell_root.run(sh, self.argv)) as notes:
                async for note in notes:
                    yield LogLine(note)
            return   # returncode stays None: a shell does not tell
        proc = await asyncio.create_subprocess_exec(
            self._path, *self.argv[1:], cwd=self._cwd, env=self._env, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            start_new_session=True)  # own process group, so we can kill children too
        self.pid = proc.pid
        queue: asyncio.Queue[LogLine | None] = asyncio.Queue()

        async def pump(stream: asyncio.StreamReader, name: str) -> None:
            try:
                async for line in read_lines(stream):
                    if line is None:
                        await queue.put(LogLine(f"[{name}: line over {READ_LIMIT} bytes skipped]", "stderr"))
                    else:
                        await queue.put(LogLine(line.decode("utf-8", "replace").rstrip("\r\n"), name))
            finally:
                await queue.put(None)

        pumps = [asyncio.create_task(pump(proc.stdout, "stdout")), asyncio.create_task(pump(proc.stderr, "stderr"))]
        try:
            open_streams = 2
            while open_streams:
                item = await queue.get()
                if item is None:
                    open_streams -= 1
                else:
                    yield item
            self.returncode = await proc.wait()
        finally:
            if proc.returncode is None:  # cancelled, timed out, or the consumer stopped early
                await _terminate(proc)
            for t in pumps:
                t.cancel()


async def _terminate(proc: asyncio.subprocess.Process) -> None:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            return
        try:
            await asyncio.wait_for(asyncio.shield(proc.wait()), KILL_GRACE_SECONDS)
            return
        except TimeoutError:
            continue


def run_process(argv: list[str], *, allow: Iterable[str], cwd: str | None = None,
                env: dict[str, str] | None = None, offline: bool = False, root: bool = False) -> Process:
    """Prepare a safe subprocess. Raises ProcessError at once if argv/allowlist checks fail.

    `offline=True` is only for programs that never use the network (exiftool, searchsploit): they also run without
    the VPN. Everything else raises VpnError when iterated while Mullvad is required but not connected (ADR 0024).

    `root=True`: the program needs root. If the app is not root, it runs with sudo in the user's Shell tab (ADR 0034):
    only in a job that was started with a shell, otherwise ProcessError. Its output stays in that tab and `returncode`
    stays None, so read a result file and check that it is complete. Create that file first: then it stays yours.

    Never pass secrets in argv if the plugin also echoes the command (rule 5); use `env`.
    """
    return Process(argv, allow, cwd, env, offline, root)
