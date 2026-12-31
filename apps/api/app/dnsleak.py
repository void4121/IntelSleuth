"""DNS leak check (ADR 0026): which servers answer this machine's name lookups?

Mullvad's own check: look up a random name under a domain only Mullvad serves, then ask Mullvad which DNS servers came
asking for it. The lookup uses the system resolver, like the scanner programs do.
"""
import asyncio
import re
import secrets
from typing import Any

import httpx

BASE = "https://am.i.mullvad.net"
LOOKUPS = 3             # different names, because several configured servers may take turns
TIMEOUT = 8.0
DOMAIN = re.compile(r"^(?:[a-z0-9-]+\.)+mullvad\.net$")


def servers(data: Any) -> list[dict[str, Any]]:
    """The DNS servers in one answer (a list, or an object keyed by address)."""
    rows = data.values() if isinstance(data, dict) else data if isinstance(data, list) else []
    return [r for r in rows if isinstance(r, dict) and isinstance(r.get("mullvad_dns"), bool)]


def judge(found: list[dict[str, Any]]) -> tuple[str, str]:
    """("ok" | "leak" | "unknown", explanation)."""
    if not found:
        return "unknown", "Mullvad's DNS check gave no answer"
    foreign = {f"{r.get('ip') or '?'} ({r.get('organization') or 'unknown owner'})" for r in found if not r["mullvad_dns"]}
    if foreign:
        return "leak", f"answered by {', '.join(sorted(foreign)[:3])}"
    return "ok", "only Mullvad's DNS servers answer"


async def _get(client: httpx.AsyncClient, url: str) -> Any:
    try:
        return (await client.get(url, headers={"Accept": "application/json"})).raise_for_status().json()
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError):
        return None


async def _one(client: httpx.AsyncClient, domain: str) -> list[dict[str, Any]]:
    name = secrets.token_hex(16)
    direct = servers(await _get(client, f"https://{name}.{domain}/"))   # looking the name up is what counts here
    return direct or servers(await _get(client, f"{BASE}/dnsleak/{name}"))


async def check() -> tuple[str, str]:
    """Run the check; never raises for network trouble. trust_env=False: a proxy would do the lookup elsewhere."""
    async with httpx.AsyncClient(timeout=TIMEOUT, trust_env=False) as client:
        conf = await _get(client, f"{BASE}/config")
        domain = conf.get("dns_leak_domain") if isinstance(conf, dict) else None
        if not isinstance(domain, str) or not DOMAIN.match(domain):
            return "unknown", "Mullvad's DNS check could not be reached"
        return judge([s for part in await asyncio.gather(*(_one(client, domain) for _ in range(LOOKUPS))) for s in part])
