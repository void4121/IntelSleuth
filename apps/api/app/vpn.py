"""VPN requirement and proxy for everything that looks something up (ADR 0024).

With the requirement on (the default), nothing that contacts a target or a public source starts unless this machine's
traffic leaves through Mullvad, and whatever is running is stopped when that ends:
  require()   raises VpnError unless the exit was confirmed in the last CACHE_SECONDS (fetch, run_process)
  guarded()   require() + a watcher that interrupts the block when the VPN goes away (jobs, captures)

"Through Mullvad" is Mullvad's own answer to "which address do you see?" (am.i.mullvad.net). It works for the Mullvad
app, plain WireGuard, a VPN router and a virtual machine behind a host with Mullvad. No answer counts as "no VPN".
Between those answers the source address the kernel picks for internet traffic is compared every second: it changes
when a tunnel on this machine goes up or down, and costs no traffic.
"""
import asyncio
import ipaddress
import socket
import time
from dataclasses import dataclass
from types import TracebackType
from typing import Any
from urllib.parse import urlsplit

import httpx

from . import config, settings

STORE = "_core"                   # these settings share the plugin settings table under this reserved id
CHECK_URL = "https://ipv4.am.i.mullvad.net/json"
CHECK_URL_V6 = "https://ipv6.am.i.mullvad.net/json"
MULLVAD_PROXY = "socks5://10.64.0.1:1080"   # reachable only from inside a Mullvad tunnel
CHECK_TIMEOUT = 8.0
CACHE_SECONDS = 15.0              # how long a confirmed exit is trusted while the local route stays the same
WATCH_SECONDS = 1.0               # how often a running job looks at the local route
RETRY_SECONDS = 1.0
GRACE_SECONDS = 60.0              # a running job survives an unreachable check service for this long
PROXY_SCHEMES = ("socks5", "socks5h", "http", "https")


class VpnError(Exception):
    """Something was refused or stopped because traffic does not (provably) leave through Mullvad."""


@dataclass(frozen=True)
class Status:
    """Result of one check. `state`: mullvad | not_mullvad | unknown (the check service gave no usable answer)."""
    state: str
    detail: str = ""
    ip: str = ""
    server: str = ""
    location: str = ""


_cached: tuple[tuple[Any, ...], float, Status] | None = None   # (route + proxy it was made with, time, status)
_locks: dict[int, asyncio.Lock] = {}


# ---- settings ------------------------------------------------------------------------------------------------------
def required() -> bool:
    """Is Mullvad required? The stored choice, else OSINT_REQUIRE_VPN (default: yes)."""
    return bool(settings.get_values(STORE).get("require_vpn", config.REQUIRE_VPN))


def proxy() -> str | None:
    """Proxy URL for the app's own web requests, or None."""
    return settings.get_values(STORE).get("proxy") or None


def check_proxy(url: str) -> str:
    """Validate a proxy URL ("" = none). Raises ValueError. Credentials are refused: the URL is shown in the UI and
    ends up in Chromium's command line (golden rule 5)."""
    url = url.strip().rstrip("/")
    if not url:
        return ""
    try:
        p = urlsplit(url)
        host, port = p.hostname, p.port
    except ValueError:
        raise ValueError("the proxy address is not valid") from None
    if p.scheme not in PROXY_SCHEMES or not host or not port or any(c.isspace() for c in url):
        raise ValueError(f"the proxy must look like {MULLVAD_PROXY} ({', '.join(PROXY_SCHEMES)})")
    if "@" in p.netloc:
        raise ValueError("proxies with a username or password are not supported")
    if p.path or p.query or p.fragment:
        raise ValueError("the proxy address must end after the port")
    return url


def save(require_vpn: bool, proxy_url: str) -> None:
    """Store both settings. Raises ValueError for a bad proxy (nothing is changed then)."""
    url = check_proxy(proxy_url)
    if url:
        try:
            httpx.AsyncClient(proxy=url)
        except ImportError:   # code updated without its new dependency: every request would fail
            raise ValueError("SOCKS support is not installed yet: run `make setup`, then restart the app") from None
    settings.set_value(STORE, "require_vpn", require_vpn)
    settings.set_value(STORE, "proxy", url or None)


# ---- the check -----------------------------------------------------------------------------------------------------
def _source_address(family: socket.AddressFamily, probe: str) -> str:
    """Local address the kernel would use to reach `probe`; "" without a route. connect() on UDP sends nothing."""
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect((probe, 53))
            return str(s.getsockname()[0])
    except OSError:
        return ""


def _route() -> tuple[str, str]:
    """(IPv4, IPv6) source address for internet traffic."""
    return _source_address(socket.AF_INET, "9.9.9.9"), _source_address(socket.AF_INET6, "2620:fe::fe")


async def _ask(url: str, via: str | None) -> Status:
    """One question to Mullvad's check service. trust_env=False: scanners do not use HTTP_PROXY, so nor may this."""
    try:
        async with httpx.AsyncClient(timeout=CHECK_TIMEOUT, proxy=via, trust_env=False) as client:
            data = (await client.get(url)).raise_for_status().json()
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError) as exc:
        return Status("unknown", type(exc).__name__)
    if not isinstance(data, dict) or not isinstance(data.get("mullvad_exit_ip"), bool):
        return Status("unknown", "unexpected answer")
    place = ", ".join(str(data[k]) for k in ("city", "country") if data.get(k))
    return Status("mullvad" if data["mullvad_exit_ip"] else "not_mullvad", "", str(data.get("ip") or ""),
                  str(data.get("mullvad_exit_ip_hostname") or ""), place)


def _global_v6(address: str) -> bool:
    return bool(address) and ipaddress.ip_address(address.partition("%")[0]).is_global


async def _check(route: tuple[str, str], via: str | None) -> Status:
    """Check every way out: IPv4, IPv6 if there is a public address for it, and the proxy if one is set."""
    asks = {"direct": _ask(CHECK_URL, None)}
    if _global_v6(route[1]):
        asks["IPv6"] = _ask(CHECK_URL_V6, None)
    if via:
        asks["proxy"] = _ask(CHECK_URL, via)
    got = dict(zip(asks, await asyncio.gather(*asks.values())))
    v6 = got.pop("IPv6", None)
    if v6 and v6.state == "not_mullvad":   # no answer over IPv6 is normal: the Mullvad app blocks it by default
        return Status("not_mullvad", "IPv6 traffic bypasses the VPN", v6.ip, "", v6.location)
    for name, st in got.items():
        if st.state == "not_mullvad":
            return Status(st.state, "the proxy does not exit through Mullvad" if name == "proxy" else "", st.ip, "", st.location)
    for name, st in got.items():
        if st.state == "unknown":
            what = "the proxy did not answer" if name == "proxy" else "Mullvad's connection check did not answer"
            return Status("unknown", f"{what} ({st.detail})")
    return got["direct"]


async def status(max_age: float = CACHE_SECONDS) -> Status:
    """Current status; a check younger than `max_age` seconds is reused while the local route is unchanged."""
    global _cached
    lock = _locks.setdefault(id(asyncio.get_running_loop()), asyncio.Lock())   # locks belong to one event loop
    async with lock:   # parallel requests share one check
        via = proxy()
        key = (*_route(), via)
        if _cached and _cached[0] == key and time.monotonic() - _cached[1] < max_age:
            return _cached[2]
        st = await _check(key[:2], via)
        if (*_route(), proxy()) != key:   # the route changed while asking: the answer describes the old one
            return Status("unknown", "the network changed during the check")
        _cached = (key, time.monotonic(), st)
        return st


def reason(st: Status) -> str:
    """Why nothing may run, as one user-facing sentence."""
    if st.state == "not_mullvad":
        return f"not connected through Mullvad VPN{f': {st.detail}' if st.detail else ''}"
    return f"could not confirm the Mullvad VPN connection: {st.detail}"


async def require() -> None:
    """Raise VpnError unless the requirement is off or traffic is confirmed to leave through Mullvad."""
    if not required():
        return
    st = await status()
    if st.state == "unknown":
        await asyncio.sleep(RETRY_SECONDS)   # one retry, so a single lost packet does not fail a run
        st = await status(max_age=RETRY_SECONDS)   # requests waiting here together share it
    if st.state != "mullvad":
        raise VpnError(f"blocked, {reason(st)}")


class guarded:
    """`async with guarded():` = require(), then VpnError inside the block as soon as the VPN is lost.

    Works like asyncio.timeout(): the watcher cancels the current task, and that cancellation (only that one) is
    turned into VpnError on the way out, so running programs are killed by their normal clean-up."""

    def __init__(self) -> None:
        self._lost = ""
        self._watcher: asyncio.Task[None] | None = None

    async def __aenter__(self) -> "guarded":
        await require()
        task = asyncio.current_task()
        assert task is not None
        self._task, self._cancelling = task, task.cancelling()
        self._watcher = asyncio.create_task(self._watch())
        return self

    async def _watch(self) -> None:
        confirmed = time.monotonic()
        while True:
            await asyncio.sleep(WATCH_SECONDS)
            try:
                if not required():
                    confirmed = time.monotonic()
                    continue
                st = await status()
            except Exception as exc:  # noqa: BLE001 - a watcher that dies would leave the job unprotected
                st = Status("unknown", type(exc).__name__)
            if st.state == "mullvad":
                confirmed = time.monotonic()
            elif st.state == "not_mullvad" or time.monotonic() - confirmed > GRACE_SECONDS:
                self._lost = reason(st)
                self._task.cancel()
                return

    async def __aexit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                        tb: TracebackType | None) -> None:
        if self._watcher:
            self._watcher.cancel()
        if self._lost and self._task.uncancel() <= self._cancelling and exc_type is asyncio.CancelledError:
            raise VpnError(f"stopped, {self._lost}") from exc
