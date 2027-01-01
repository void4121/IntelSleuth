"""Real shells on this machine for the web UI's Shell tab (ADR 0029). Who may open one: `shell_access`.

Each shell is the login shell of the account that runs the app, on its own pseudo-terminal. It is NOT covered by the
scope and Mullvad checks. It ends when it exits, is closed, its login session ends, access is turned off, or nobody
has watched it for DETACH_SECONDS.
"""
import asyncio
import fcntl
import os
import pty
import pwd
import secrets
import shutil
import signal
import struct
import subprocess
import termios
import time
from collections.abc import AsyncIterator, Callable
from pathlib import Path

MAX_SHELLS = 4
BUFFER_BYTES = 256 * 1024      # output kept for a browser that reconnects
MAX_PENDING_INPUT = 1024 * 1024
DETACH_SECONDS = 600
CHECK_SECONDS = 5.0
KEEPALIVE_SECONDS = 15.0
QUIET_SECONDS = 0.3         # a new shell that has printed nothing for this long is showing its prompt
USED_SECONDS = 2.0          # quiet for this long and still not at the prompt: it is busy
STARTUP_SECONDS = 15.0      # how long a new shell may take to get there
CLEAR_LINE = "\x05\x15"     # Ctrl+E Ctrl+U: drop a half-typed line, so that nothing gets joined to the app's command


class ShellError(Exception):
    """A shell could not be started or used; the message is for the user."""


class ShellBusy(ShellError):
    """Something else is running in the shell."""


def account() -> pwd.struct_passwd:
    """The account shells run as: the one that runs the app."""
    return pwd.getpwuid(os.geteuid())


def _program(user: pwd.struct_passwd) -> str:
    ok = user.pw_shell and os.access(user.pw_shell, os.X_OK) and Path(user.pw_shell).name not in ("nologin", "false")
    return user.pw_shell if ok else shutil.which("bash") or "/bin/sh"


def _environment(user: pwd.struct_passwd, program: str) -> dict[str, str]:
    """The app's environment without its own settings (OSINT_* can hold paths and options, VIRTUAL_ENV its Python)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("OSINT_") and k not in ("VIRTUAL_ENV", "PYTHONPATH")}
    return env | {"HOME": user.pw_dir, "USER": user.pw_name, "LOGNAME": user.pw_name, "SHELL": program,
                  "TERM": "xterm-256color", "COLORTERM": "truecolor"}


class Shell:
    """One running shell. `allowed` is asked every few seconds whether it may go on."""

    def __init__(self, owner: str, cols: int, rows: int, allowed: Callable[[], bool]) -> None:
        user = account()
        program = _program(user)
        self.id = secrets.token_urlsafe(24)
        self.owner = owner            # the login session it belongs to
        self._allowed = allowed
        self._output = bytearray()
        self._start = 0               # stream position of _output[0]
        self._input = bytearray()
        self._used = False            # something was typed into it
        self._changed = asyncio.Event()
        self._viewer = 0              # only the newest viewer gets output
        self._detached_at: float | None = time.monotonic()
        self.closed = False
        self.working = False          # the app runs something in it (ADR 0033/0034): keep it although nobody watches
        self._started = self._last_output = time.monotonic()
        self._loop = asyncio.get_running_loop()
        self._fd, tty = pty.openpty()
        try:
            self.resize(cols, rows)
            os.set_blocking(self._fd, False)
            # setsid --ctty gives the shell its own session and controlling terminal (job control, Ctrl+C)
            self._proc = subprocess.Popen(["setsid", "--ctty", program, "-l"], stdin=tty, stdout=tty, stderr=tty,
                                          cwd=user.pw_dir if os.path.isdir(user.pw_dir) else "/",
                                          env=_environment(user, program))
        except OSError as exc:
            os.close(self._fd)
            raise ShellError(f"could not start a shell: {exc}") from exc
        finally:
            os.close(tty)
        self._loop.add_reader(self._fd, self._read)
        self._watchdog = asyncio.create_task(self._watch())

    @property
    def end(self) -> int:
        return self._start + len(self._output)

    def _read(self) -> None:
        try:
            data = os.read(self._fd, 65536)
        except BlockingIOError:
            return
        except OSError:   # EIO: the last program on the terminal is gone
            data = b""
        if not data:
            self.close()
            return
        self._output += data
        self._last_output = time.monotonic()
        if (extra := len(self._output) - BUFFER_BYTES) > 0:
            del self._output[:extra]
            self._start += extra
        self._changed.set()

    def write(self, data: bytes) -> None:
        """Type into the shell. Raises ShellError if the program there reads nothing and too much is waiting."""
        if self.closed:
            raise ShellError("this shell has ended")
        if len(self._input) + len(data) > MAX_PENDING_INPUT:
            raise ShellError("too much input is waiting")
        self._used = True
        self._input += data
        self._flush_input()

    def _flush_input(self) -> None:
        try:
            while self._input:
                del self._input[:os.write(self._fd, self._input[:4096])]
        except BlockingIOError:
            self._loop.add_writer(self._fd, self._flush_input)
            return
        except OSError:
            self._input.clear()
        self._loop.remove_writer(self._fd)

    def at_prompt(self) -> bool:
        """Is the shell itself in the foreground, not a program it started? Only then may the app type into it."""
        try:
            return not self.closed and os.tcgetpgrp(self._fd) == self._proc.pid
        except OSError:
            return False

    async def ready(self) -> bool:
        """`at_prompt`, after giving a shell that was only just opened the time to show its prompt."""
        while not self.closed and (now := time.monotonic()) - self._started < STARTUP_SECONDS:
            if self.end and self.at_prompt() and now - self._last_output >= QUIET_SECONDS:
                return True
            if self._used and now - self._last_output >= USED_SECONDS:   # a program is running there
                break
            await asyncio.sleep(0.05)
        return self.at_prompt()

    async def run_line(self, line: str) -> None:
        """Type one command of the app's own and press Enter. Afterwards `working` is set; the caller clears it when
        the command is over. Raises ShellBusy unless the shell is at its prompt."""
        if self.working:
            raise ShellBusy("IntelSleuth is already running something in your shell: wait for it to finish")
        self.working = True   # before the first await: nothing else may type a command now
        try:
            if not await self.ready():
                raise ShellBusy("something is running in your shell: finish or stop it there, then try again")
            self.write(f"{CLEAR_LINE}{line}\r".encode())
        except BaseException:
            self.working = False
            raise

    def resize(self, cols: int, rows: int) -> None:
        if not self.closed:
            fcntl.ioctl(self._fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    async def follow(self, after: int) -> AsyncIterator[tuple[int, bytes] | None]:
        """(position after the chunk, output) from stream position `after`; None as a keepalive. Ends with the shell,
        or when another viewer takes over. A viewer that is too slow skips what no longer fits the buffer."""
        self._viewer += 1
        me = self._viewer
        self._detached_at = None
        self._changed.set()   # wakes the viewer this one replaces
        try:
            while self._viewer == me:
                after = min(max(after, self._start), self.end)
                if after < self.end:
                    chunk = bytes(self._output[after - self._start:][:65536])
                    after += len(chunk)
                    yield after, chunk
                    continue
                if self.closed:
                    return
                self._changed.clear()
                try:
                    await asyncio.wait_for(self._changed.wait(), KEEPALIVE_SECONDS)
                except TimeoutError:
                    yield None
        finally:
            if self._viewer == me:
                self._detached_at = time.monotonic()

    async def _watch(self) -> None:
        while not self.closed:
            await asyncio.sleep(CHECK_SECONDS)
            idle = not self.working and self._detached_at is not None and time.monotonic() - self._detached_at > DETACH_SECONDS
            if idle or not self._allowed():
                self.close()

    def close(self) -> None:
        """Hang up, like closing a terminal window. Programs started with nohup, tmux or setsid survive that."""
        if self.closed:
            return
        self.closed = True
        self._loop.remove_reader(self._fd)
        self._loop.remove_writer(self._fd)
        os.close(self._fd)            # the kernel sends SIGHUP to what runs on the terminal
        self._changed.set()
        _shells.pop(self.id, None)
        self._loop.run_in_executor(None, self._reap)

    def _reap(self) -> None:
        for sig in (signal.SIGHUP, signal.SIGKILL):
            if self._proc.poll() is None:
                self._proc.send_signal(sig)
            try:
                self._proc.wait(2)
                return
            except subprocess.TimeoutExpired:
                continue


_shells: dict[str, Shell] = {}


def open_shell(owner: str, cols: int, rows: int, allowed: Callable[[], bool]) -> Shell:
    """Start a shell. Raises ShellError when it can't."""
    if len(_shells) >= MAX_SHELLS:
        raise ShellError(f"{MAX_SHELLS} shells are open already: close one first")
    sh = Shell(owner, cols, rows, allowed)
    _shells[sh.id] = sh
    return sh


def find(shell_id: str, owner: str) -> Shell | None:
    """The running shell with this id, if it belongs to this login session."""
    sh = _shells.get(shell_id)
    return sh if sh and secrets.compare_digest(sh.owner, owner) else None


def working_for(owner: str) -> Shell | None:
    """A shell of this login session in which the app is running something."""
    return next((sh for sh in _shells.values() if sh.working and secrets.compare_digest(sh.owner, owner)), None)


def close_all() -> None:
    for sh in list(_shells.values()):
        sh.close()
