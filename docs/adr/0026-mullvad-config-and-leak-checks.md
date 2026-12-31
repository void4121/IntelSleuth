# ADR 0026: Import a Mullvad config, and check for leaks before anything runs

Date: 2026-12-31 · Status: accepted

## Context
The owner wants to give the app a Mullvad config, have it connect, and be sure that nothing leaks before any command runs.
They use the app from another PC on the home network (ADR 0025), so the tunnel must not cut off that access.

## Decision
- **NetworkManager runs the tunnel** (`app/tunnel.py`, `nmcli`). It is on Kali by default, needs no root for a desktop user in
  the sudo or netdev group, and stores the private key readable by root only. The app keeps no copy: the temporary file is
  0600 in a 0700 folder and deleted after the import. Errors never quote the file. `wg-quick` would need root and runs commands from the file.
- **The file is parsed and rewritten** with known fields only, so `PostUp` and the like are dropped. That includes the kill switch
  of Mullvad's generator, which would also block the home network. Only configs that route everything (0.0.0.0/0) are accepted.
- **One config.** Importing replaces the earlier one. It does not connect by itself after a reboot.
- **Confirmed or undone.** If Mullvad does not confirm the exit within 25 s, the tunnel is switched off again.
- **Remote access.** NetworkManager routes the tunnel by policy routing, which leaves routes to directly connected networks alone. A
  browser that reaches the app through a gateway would be cut off, so connecting is refused from there.
- Refused while the Mullvad app is connected: its firewall and a second tunnel get in each other's way.
- **DNS leak check** (`app/dnsleak.py`): Mullvad's own method, random names under a domain only Mullvad serves, resolved by the
  system resolver. It must pass before anything runs. A clean result counts for 5 minutes while the route and
  `/etc/resolv.conf` are unchanged. No answer blocks as well, except that running jobs get the 60 s of ADR 0024. Owners with their
  own DNS server can switch this part off (`dns_strict`).
- The VPN page lists each check with its result, and says what the checks can't show.

## Limits
- The checks show that the address is hidden, not that the user is anonymous: API keys, logins, and the browser on the other
  PC are outside them.
- No kill switch for an imported config: if the tunnel is taken down, running jobs are stopped within about a second. If the server
  stops answering, traffic is stuck in the tunnel and does not leak.
- Programs that bring their own DNS servers (e.g. subfinder) are not seen by the DNS check; their queries still use the tunnel.
