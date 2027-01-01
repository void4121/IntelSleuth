# ADR 0031: No home-network mode, other PCs use SSH

Date: 2027-01-01 · Status: accepted · Replaces ADR 0025 and the `--lan` parts of ADR 0027 and 0029

## Context
`--lan` opened the app to the home network with its own certificate, browser warning and extra checks. The owner prefers
`ssh -L`, which already encrypts, asks for a login and works the same for a NUC and a VPS.

## Decision
- The app always listens on 127.0.0.1. `make run-lan`, `start|install|run --lan`, `shell on --lan` and `app/lan.py` are gone.
  `--lan` now answers with the `ssh -L` command; `start` and `status` print it too.
- One port is enough: `ssh -L 8000:127.0.0.1:8000 user@box`. The Shell tab and the OpenVAS pages come through it as well.
- **Existing installations**: the next `update`, `install`, `start` or `restart` closes a box that was open to the network, says so,
  and deletes its certificate and key. A shell that was on for the network stays on with the same password, but
  only for browsers on the machine or behind a tunnel.
- The separate cookie name with `OSINT_COOKIE_SECURE=1` stays, for anyone who runs their own HTTPS proxy (ADR 0005).

## Limits
- Whoever can log in to the box over SSH can reach the login page. So can every local account on it.
- A box that ran in home-network mode needs one new login in the browser.
