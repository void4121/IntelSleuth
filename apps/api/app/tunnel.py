"""Import a Mullvad WireGuard config and switch the tunnel on and off (ADR 0026).

NetworkManager does the privileged part and keeps the private key (readable by root only); the app keeps no copy and
never returns or logs it. The file is not passed on as it is: it is parsed, and a new one is written with the known
fields only, so commands inside it (PostUp...) can never run.
"""
import asyncio
import ipaddress
import json
import logging
import re
import shutil
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import addresses, settings, vpn
from .sdk import ProcessError, run_process  # via sdk: process.py and sdk.py import each other
from .tools import which

NAME = "intelsleuth"              # connection and interface name (max. 15 characters)
MAX_CONFIG = 20_000
CONFIRM_SECONDS = 25.0            # Mullvad must confirm a new tunnel within this time, or it is switched off again
KEY = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")
RESUME_WAITS = (0, 10, 20, 40, 80)  # seconds before each attempt to reconnect after a start
UUID = re.compile(r"\(([0-9a-f-]{36})\)")
MULLVAD_DNS = "10.64.0.1"
NOT_ALLOWED = ("this app may not change network connections yet. In a terminal on the machine it runs on (SSH is fine), run this "
               "once: intelsleuth vpn")
_busy = False
log = logging.getLogger("uvicorn.error")


class TunnelError(Exception):
    """User-facing reason why the tunnel could not be changed."""


@dataclass(frozen=True)
class WgConfig:
    """The fields of a WireGuard config the app passes on. Keys stay out of repr() and thus out of tracebacks."""
    private_key: str = field(repr=False)
    addresses: list[str]
    dns: list[str]
    public_key: str
    preshared_key: str = field(repr=False)
    allowed: list[str]
    endpoint: str

    def text(self) -> str:
        psk = f"PresharedKey = {self.preshared_key}\n" if self.preshared_key else ""
        return (f"[Interface]\nPrivateKey = {self.private_key}\nAddress = {', '.join(self.addresses)}\nDNS = {', '.join(self.dns)}\n\n"
                f"[Peer]\nPublicKey = {self.public_key}\n{psk}AllowedIPs = {', '.join(self.allowed)}\nEndpoint = {self.endpoint}\n")


# ---- reading the file ----------------------------------------------------------------------------------------------
def _sections(text: str) -> list[tuple[str, dict[str, str]]]:
    out: list[tuple[str, dict[str, str]]] = []
    for raw in text.lstrip("\ufeff").splitlines():
        line = raw.partition("#")[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            out.append((line[1:-1].strip().lower(), {}))
            continue
        key, eq, value = line.partition("=")
        if not eq or not out:
            raise TunnelError("this is not a WireGuard config file")
        key, value, values = key.strip().lower(), value.strip(), out[-1][1]
        values[key] = f"{values[key]},{value}" if key in values and key in ("address", "dns", "allowedips") else value
    return out


def _split(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def _endpoint(value: str) -> str:
    host, _, port = value.rpartition(":")
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        raise TunnelError("the Endpoint must be an address and port, like 185.213.154.66:51820") from None
    if not port.isdigit() or not 0 < int(port) < 65536 or not ip.is_global:
        raise TunnelError("the Endpoint must be a public address and a port")
    return f"[{ip}]:{int(port)}" if ip.version == 6 else f"{ip}:{int(port)}"


def parse(text: str) -> WgConfig:
    """Read a config. Raises TunnelError with a message that never quotes the file (it holds a private key)."""
    if len(text) > MAX_CONFIG:
        raise TunnelError("this file is too large for a WireGuard config")
    parts = _sections(text)
    if [name for name, _ in parts] != ["interface", "peer"]:
        raise TunnelError("the file needs one [Interface] and one [Peer] section, as Mullvad's generator makes it")
    me, peer = parts[0][1], parts[1][1]
    if not KEY.match(me.get("privatekey", "")):
        raise TunnelError("the PrivateKey is missing or incomplete: download the file again from Mullvad")
    if not KEY.match(peer.get("publickey", "")) or not KEY.match(peer.get("presharedkey", "") or "A" * 43 + "="):
        raise TunnelError("a key in the [Peer] section is missing or incomplete")
    try:
        addresses = [ipaddress.ip_interface(a) for a in _split(me.get("address", ""))]
        allowed = [ipaddress.ip_network(a, strict=False) for a in _split(peer.get("allowedips", ""))]
    except ValueError:
        raise TunnelError("an address in the file is not valid") from None
    if not any(a.version == 4 for a in addresses):
        raise TunnelError("the file has no IPv4 address")
    if ipaddress.ip_network("0.0.0.0/0") not in allowed:
        raise TunnelError("this config sends only part of the traffic through the VPN (AllowedIPs must include 0.0.0.0/0)")
    dns = []
    for d in _split(me.get("dns", "")):
        try:
            dns.append(str(ipaddress.ip_address(d)))
        except ValueError:   # a search domain
            continue
    return WgConfig(me["privatekey"], [str(a) for a in addresses], dns or [MULLVAD_DNS], peer["publickey"],
                    peer.get("presharedkey", ""), [str(a) for a in allowed], _endpoint(peer.get("endpoint", "")))


# ---- NetworkManager ------------------------------------------------------------------------------------------------
async def _run(argv: list[str]) -> tuple[int | None, str]:
    """offline=True: these programs only talk to services on this machine, and must work while the VPN is off."""
    proc = run_process(argv, allow={argv[0]}, env={"LC_ALL": "C"}, offline=True)
    lines = [ln.text async for ln in proc]
    return proc.returncode, "\n".join(lines)


async def _nmcli(*args: str) -> str:
    try:
        code, out = await _run(["nmcli", "-w", "20", *args])
    except ProcessError as exc:
        raise TunnelError("NetworkManager is not installed. Run: sudo apt install network-manager") from exc
    if code == 0:
        return out
    low = out.lower()
    if "not running" in low:
        raise TunnelError("NetworkManager is not running on this machine")
    if "privileges" in low or "not authorized" in low:
        raise TunnelError(NOT_ALLOWED)
    raise TunnelError(f"NetworkManager: {out.strip().splitlines()[-1][:300] if out.strip() else f'exit code {code}'}")


async def _check_allowed() -> None:
    """Ask NetworkManager up front, so the page can say what to do before someone picks a config."""
    rows = dict(ln.rpartition(":")[::2] for ln in (await _nmcli("-t", "general", "permissions")).splitlines())
    if any(rows.get(f"org.freedesktop.NetworkManager.{p}") != "yes" for p in ("settings.modify.system", "network-control")):
        raise TunnelError(NOT_ALLOWED)


async def _profiles() -> list[tuple[str, bool]]:
    """(uuid, active) of the app's connection; more than one only if an earlier change was interrupted."""
    rows = [ln.split(":", 3) for ln in (await _nmcli("-t", "-f", "UUID,TYPE,ACTIVE,NAME", "connection", "show")).splitlines()]
    return [(r[0], r[2] == "yes") for r in rows if len(r) == 4 and r[1] == "wireguard" and r[3] == NAME]


def _saved() -> dict:
    return settings.get_values(vpn.STORE).get("tunnel") or {}


def _remember(**changes: object) -> None:
    settings.set_value(vpn.STORE, "tunnel", _saved() | changes)


async def state() -> dict:
    """{"problem", "imported", "active", "label", "endpoint"}; `problem` says why no config can be used here."""
    out = {"problem": "", "imported": False, "active": False, "label": "", "endpoint": "", "reconnect": False}
    try:
        found = await _profiles()
    except TunnelError as exc:
        return out | {"problem": str(exc)}
    if found:
        saved = _saved()
        out |= {"imported": True, "active": any(a for _, a in found), "label": saved.get("label", ""), "endpoint": saved.get("endpoint", ""),
                "reconnect": saved.get("reconnect", True)}
    try:
        await _check_allowed()
    except TunnelError as exc:
        out["problem"] = str(exc)
    return out


# ---- changes -------------------------------------------------------------------------------------------------------
def far_peers(ss_output: str) -> list[tuple[str, str]]:
    """(address, local port) of connections others made to this machine, from `ss -Htan`; without loopback ones."""
    rows = [ln.split() for ln in ss_output.splitlines()]
    rows = [r for r in rows if len(r) >= 5]
    listening = {r[3].rpartition(":")[2] for r in rows if r[0] == "LISTEN"}
    found = set()
    for r in rows:
        port = r[3].rpartition(":")[2]
        if r[0] != "ESTAB" or port not in listening:
            continue
        try:
            ip = ipaddress.ip_address(r[4].rpartition(":")[0].strip("[]").partition("%")[0])
        except ValueError:
            continue
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if not ip.is_loopback:
            found.add((str(ip), port))
    return sorted(found)


async def _near(ip: str) -> bool:
    """Is this address on a directly connected network? Those routes stay outside the tunnel."""
    try:
        code, out = await _run(["ip", "-j", "route", "get", ip])
        return code == 0 and "gateway" not in json.loads(out)[0]
    except (ProcessError, ValueError, LookupError):
        return False


async def _check_sessions() -> None:
    """Refuse while someone is connected to this machine (SSH) from beyond its own network: the tunnel would cut them
    off. A browser behind an SSH tunnel looks like one on this machine, so its address alone doesn't show this."""
    try:
        _, out = await _run(["ss", "-Htan"])
    except ProcessError:
        return
    for ip, port in far_peers(out):
        if not await _near(ip):
            raise TunnelError(f"{ip} is connected to port {port} of this machine from outside its network, probably your SSH "
                              "session. The tunnel would cut it off and could lock you out. Nothing was changed")


async def _check_client(client: str) -> None:
    """Refuse when the tunnel would cut off the browser that asks for it. Direct neighbours keep their route; replies to
    anyone reached through a gateway would go into the tunnel."""
    try:
        ip = ipaddress.ip_address(client.partition("%")[0])
    except ValueError:   # no network client (tests, a Unix socket)
        return
    if ip.is_loopback:   # also a browser behind an SSH tunnel, whose connection would be cut
        if addresses.public_addresses():
            raise TunnelError("this machine has a public internet address (a VPS?). The tunnel would cut off SSH and lock you "
                              "out of it, so set up a VPN there yourself, with a route that keeps SSH working")
        return
    if not await _near(str(ip)):
        raise TunnelError("this PC is not on the same network as the app, so the tunnel would cut off your access. "
                          "Do this in a browser on the Kali machine itself")


async def _check_app() -> None:
    if which("mullvad"):
        _, out = await _run(["mullvad", "status"])
        if out.strip().lower().startswith(("connected", "connecting")):
            raise TunnelError("the Mullvad app is already connected on this machine: you don't need a config. "
                              "To use one anyway, disconnect the Mullvad app first")


async def _up() -> None:
    """Switch the tunnel on, and off again unless Mullvad confirms it: a dead tunnel would leave the machine offline."""
    found = await _profiles()
    if not found:
        raise TunnelError("import a config first")
    await _nmcli("connection", "up", "uuid", found[0][0])
    end = time.monotonic() + CONFIRM_SECONDS
    while (await vpn.status(0)).state != "mullvad":
        if time.monotonic() > end:
            await _nmcli("connection", "down", "uuid", found[0][0])
            raise TunnelError("Mullvad did not confirm the connection, so the tunnel was switched off again. Usual causes: no time "
                              "left on the account, the key was removed there, or the server is down. Try a new config")
        await asyncio.sleep(1)
    _remember(up=True)


async def _delete() -> None:
    for uuid, _ in await _profiles():
        await _nmcli("connection", "delete", "uuid", uuid)
    settings.set_value(vpn.STORE, "tunnel", None)


async def _import(conf: WgConfig, label: str) -> None:
    keep = _saved().get("reconnect", True)
    await _delete()
    folder = Path(tempfile.mkdtemp(prefix="osint-wg-"))   # mode 0700
    try:
        file = folder / f"{NAME}.conf"                    # NetworkManager names the connection after the file
        file.touch(mode=0o600)
        file.write_text(conf.text())
        out = await _nmcli("connection", "import", "type", "wireguard", "file", str(file))
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    match = UUID.search(out)
    if not match:
        raise TunnelError("NetworkManager gave an unexpected answer to the import")
    # no surprise tunnel after a reboot; a negative DNS priority shuts out the DNS servers of all other connections
    await _nmcli("connection", "modify", "uuid", match[1], "connection.autoconnect", "no",
                 "ipv4.dns-priority", "-50", "ipv6.dns-priority", "-50")
    _remember(label=label, endpoint=conf.endpoint, up=False, reconnect=keep)
    await _up()


def _label(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9 ._-]", "", name.removesuffix(".conf"))[:60]


async def change(action: str, client: str, text: str = "", name: str = "") -> None:
    """import | up | down | remove. `client` = address of the browser that asks. Raises TunnelError."""
    global _busy
    if _busy:
        raise TunnelError("another change is still running")
    _busy = True
    try:
        if action in ("import", "up"):
            conf = parse(text) if action == "import" else None
            await _check_client(client)
            await _check_sessions()
            await _check_app()
            await (_import(conf, _label(name)) if conf else _up())
        elif action == "down":
            _remember(up=False)
            for uuid, active in await _profiles():
                if active:
                    await _nmcli("connection", "down", "uuid", uuid)
        else:
            await _delete()
    finally:
        _busy = False


def set_reconnect(on: bool) -> None:
    """Connect again by itself after a restart of this machine?"""
    if not _saved():
        raise TunnelError("import a config first")
    _remember(reconnect=on)


async def resume() -> None:
    """When the app starts: connect again if the tunnel was on before (ADR 0036). NetworkManager itself never does, because
    it knows nothing of the checks in `change`, which refuse a tunnel that would cut off SSH."""
    for wait in RESUME_WAITS:    # after a boot the network can take a while
        await asyncio.sleep(wait)
        saved = _saved()
        if not saved.get("reconnect", True):
            return
        try:
            active = any(a for _, a in await _profiles()) if saved else False
            if active and not saved.get("up"):
                _remember(up=True)           # connected by a version that did not keep this
            if active or not saved.get("up"):
                return
            await change("up", "127.0.0.1")
            log.info("connected Mullvad again")
            return
        except TunnelError as exc:
            log.warning("Mullvad not connected again: %s", exc)
