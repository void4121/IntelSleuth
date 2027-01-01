# ADR 0025: Opening the app from other PCs on the home network

Date: 2026-12-31 · Status: replaced by ADR 0031 (the home-network mode was removed)

## Context
The owner runs the app on one machine and wants to use it from another PC. It only listened on 127.0.0.1. Cases hold
sensitive data, and plain HTTP would show the password and the case data to anyone on the same network.

## Decision
- **Opt-in per start.** `make run-lan` (`app.cli serve-lan`, `app/lan.py`) listens on all IPv4 addresses. `make run` is unchanged.
- **HTTPS with a self-made certificate** in `<data>/tls/` (key 0600, 397 days, renewed 30 days before expiry), made with
  the `openssl` program. No new dependency. The browser warns once; the terminal prints the fingerprint to compare.
  The folder is left out of every backup.
- **An account must exist first**; the command asks for one in the terminal. Otherwise the first visitor could claim the app.
  It refuses to start with `OSINT_AUTH_DISABLED=1`.
- **Public client addresses get 403**, in case a router forwards the port. `X-Forwarded-For` is ignored.
- **Separate cookie name over HTTPS** (`osint_session_https`): browsers don't let an http page replace a cookie set over
  https, so switching back to `make run` would break the login. Also applies with `OSINT_COOKIE_SECURE=1` (one new login).
- The command reads Mullvad's local network sharing setting and warns when it is off. It never changes it.

## Limits
- Anyone on the network can see the login page. Failed logins are limited as before (ADR 0005). There are no roles.
- Behind a router or VM that hides the real client address, the public-address check sees only that router.
- Lookups and scans run on the host, through its VPN. Links opened in the browser use the other PC's own connection.
- Installing tools with apt from Profile → Tools asks for the password on the host's own screen.
- Not meant for access from the internet; use a VPN into the home network for that.
