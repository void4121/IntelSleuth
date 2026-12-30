# ADR 0024: Nothing runs without Mullvad, and a proxy for the app's own requests

Date: 2026-12-30 · Status: accepted

## Context
The owner uses Mullvad VPN and wants no lookup or scan to run without it. A proxy setting alone can't do that: nmap and
most other scanners ignore proxy settings, and a forgotten VPN would go unnoticed.

## Decision
- **Requirement, on by default.** `app/vpn.py` asks `ipv4.am.i.mullvad.net/json` whether the address it sees is a Mullvad
  exit. This works for the Mullvad app, plain WireGuard, and a virtual machine behind a host with Mullvad, where
  looking for a local tunnel would not. If the machine has a public IPv6 address, IPv6 is checked too. No answer = no VPN.
- **Where it is enforced.** Every job and web capture runs in `vpn.guarded()`; `fetch` and `run_process` also check, which
  covers plugin actions. Automations and queued jobs are checked when they really start.
- **While running.** Every second the watcher compares the local source address the kernel picks (no traffic), and at
  most every 15 s it asks Mullvad again. "Not Mullvad" interrupts the job at once (`VpnError`, programs are killed). An
  unreachable check service is tolerated for 60 s in a running job, but nothing new is sent meanwhile by `fetch`/`run_process`.
- **Offline programs** (exiftool, searchsploit) use `run_process(..., offline=True)` and work without the VPN. Transforms
  are all blocked, also the few that need no network: a declaration that may be wrong is worse than an extra click.
- **Proxy.** Optional, for `fetch` and captures (HTTP and Chromium), e.g. Mullvad's `socks5://10.64.0.1:1080`. Host names are
  resolved by the SOCKS proxy. Scanner programs do not use it. If it is set, its exit must be Mullvad as well. No credentials in
  the URL: it is shown in the UI and in Chromium's arguments (golden rule 5).
- Settings live in the plugin settings table under the reserved id `_core` (no migration). `OSINT_REQUIRE_VPN=0` changes the default.
- `httpx[socks]` is a new dependency: run `make setup` after updating.

## Limits
- Interrupting takes about a second (up to 15 s if the VPN runs on another machine). Only a firewall closes that gap:
  use Mullvad's Lockdown mode.
- It guards against forgetting or losing the VPN; it is not a firewall.
- Not covered: links opened in the browser, tool installs (apt/pipx), scans by a gvmd on another machine, and
  targets on the local network, which never go through a VPN.
- DNS leaks are not tested; the Mullvad app forces DNS through the tunnel itself.
- While the app is open in the browser it asks Mullvad about once a minute, also when the VPN is off (Mullvad then sees the real address).
