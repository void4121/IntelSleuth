"""Home-network mode (ADR 0025): serve the app over HTTPS so other PCs on the same network can open it.

Started with `intelsleuth start --lan` or `make run-lan`; the default stays on 127.0.0.1. It needs an account first, because the setup page
would otherwise let whoever comes first claim the app, and it refuses clients with a public internet address.
"""
import ipaddress
import shutil
import socket
import subprocess
from pathlib import Path

from starlette.types import ASGIApp, Receive, Scope, Send

from . import config

TLS_DIR = "tls"          # inside the data folder; left out of backups, a new certificate is simply made
CERT_DAYS = 397          # browsers reject certificates that are valid for much longer
RENEW_SECONDS = 30 * 86400


def _openssl(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["openssl", *args], capture_output=True, text=True, timeout=60, check=False)


def ensure_certificate(folder: Path | None = None) -> tuple[Path, Path]:
    """(certificate, private key), made on first use and again shortly before expiry. Raises RuntimeError."""
    folder = folder or config.DATA_DIR / TLS_DIR
    cert, key = folder / "cert.pem", folder / "key.pem"
    if shutil.which("openssl") is None:
        raise RuntimeError("openssl is missing: sudo apt install openssl")
    if cert.is_file() and key.is_file() and \
            _openssl("x509", "-in", str(cert), "-noout", "-checkend", str(RENEW_SECONDS)).returncode == 0:
        return cert, key
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    key.unlink(missing_ok=True)
    key.touch(mode=0o600)    # openssl keeps the mode of an existing file
    done = _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", str(key), "-out", str(cert), "-days", str(CERT_DAYS), "-subj", "/CN=IntelSleuth",
                    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-addext", "extendedKeyUsage=serverAuth")
    if done.returncode != 0:
        cert.unlink(missing_ok=True)
        raise RuntimeError(f"could not make a certificate: {done.stderr.strip()[-300:]}")
    return cert, key


def fingerprint(cert: Path) -> str:
    """SHA-256 fingerprint as browsers show it, to compare on the other PC."""
    return _openssl("x509", "-in", str(cert), "-noout", "-fingerprint", "-sha256").stdout.strip().partition("=")[2]


def parse_addresses(text: str) -> list[str]:
    """Private IPv4 addresses in the output of `hostname -I`, without the Mullvad tunnel (10.64.0.0/10)."""
    tunnel = ipaddress.ip_network("10.64.0.0/10")
    found = []
    for word in text.split():
        try:
            ip = ipaddress.ip_address(word)
        except ValueError:
            continue
        if ip.version == 4 and not ip.is_global and not ip.is_loopback and ip not in tunnel:
            found.append(word)
    return found


def addresses() -> list[str]:
    """This machine's home-network addresses; empty if they can't be listed."""
    try:
        return parse_addresses(subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout)
    except (OSError, subprocess.SubprocessError):
        return []


def public_addresses() -> list[str]:
    """IPv4 addresses of this machine that are reachable from the internet, as a VPS has; empty if they can't be listed."""
    try:
        words = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout.split()
    except (OSError, subprocess.SubprocessError):
        return []
    return [w for w in words if ":" not in w and not is_local_client(w)]


def mullvad_blocks_lan() -> bool:
    """Is the Mullvad app installed here with local network sharing off? Only reads the setting."""
    if shutil.which("mullvad") is None:
        return False
    try:
        out = subprocess.run(["mullvad", "lan", "get"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return "block" in out.lower()


def is_local_client(host: str) -> bool:
    """True for loopback, private and link-local addresses; False for public ones and anything unreadable."""
    try:
        return not ipaddress.ip_address(host.partition("%")[0]).is_global
    except ValueError:
        return False


def is_loopback(host: str) -> bool:
    """Is the client on this machine (or at the other end of an SSH tunnel)?"""
    try:
        return ipaddress.ip_address(host.partition("%")[0]).is_loopback
    except ValueError:
        return False


class LocalClientsOnly:
    """ASGI wrapper that refuses clients from the internet, e.g. when a router forwards the port by mistake."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and not is_local_client((scope.get("client") or ("",))[0]):
            await send({"type": "http.response.start", "status": 403, "headers": [(b"content-type", b"text/plain")]})
            await send({"type": "http.response.body", "body": b"only available on the local network"})
            return
        await self.app(scope, receive, send)


def port_free(port: int) -> bool:
    """Can the server listen on this port?"""
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", port))
        except OSError:
            return False
    return True


def announce(port: int) -> None:
    """Print the addresses to open and the certificate's fingerprint. Raises RuntimeError when there is no certificate."""
    cert, _ = ensure_certificate()
    print("\nIntelSleuth is open to your home network. On another PC, go to:")
    for ip in addresses() or ["<address of this machine>"]:
        print(f"    https://{ip}:{port}")
    print(f"On this machine: https://127.0.0.1:{port}   (https, not http)")
    print("The browser warns once because the certificate is self-made. Its SHA-256 fingerprint should be:")
    print(f"    {fingerprint(cert)}")
    if mullvad_blocks_lan():
        print("\nWARNING: Mullvad blocks other PCs. Turn on Settings > VPN settings > Local network sharing, or run:")
        print("    mullvad lan set allow")
    print(flush=True)


def serve(port: int) -> None:
    """Run the server until Ctrl+C. Raises RuntimeError when no certificate can be made."""
    import uvicorn

    cert, key = ensure_certificate()
    config.COOKIE_SECURE = True
    from .main import app

    announce(port)
    uvicorn.run(LocalClientsOnly(app), host="0.0.0.0", port=port, ssl_certfile=str(cert), ssl_keyfile=str(key),
                proxy_headers=False, timeout_graceful_shutdown=3)  # open live streams must not hold up a stop
