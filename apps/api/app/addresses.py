"""What kind of network address is this? Used by the shell's access check (ADR 0029) and the tunnel checks (ADR 0026)."""
import ipaddress
import subprocess


def is_loopback(host: str) -> bool:
    """Is the client on this machine (or at the other end of an SSH tunnel)?"""
    try:
        return ipaddress.ip_address(host.partition("%")[0]).is_loopback
    except ValueError:
        return False


def public_addresses() -> list[str]:
    """IPv4 addresses of this machine that are reachable from the internet, as a VPS has; empty if they can't be listed."""
    try:
        words = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout.split()
    except (OSError, subprocess.SubprocessError):
        return []
    found = []
    for word in words:
        try:
            ip = ipaddress.ip_address(word)
        except ValueError:
            continue
        if ip.version == 4 and ip.is_global:
            found.append(word)
    return found
