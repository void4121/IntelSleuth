# ADR 0029: A real shell in the web UI

Date: 2026-12-31 · Status: accepted, `--lan` removed by ADR 0031, its own password by ADR 0032

## Context
The command line of ADR 0028 only runs IntelSleuth's tools. The owner wants one that works with the machine itself. The
app may run as root, is opened from other PCs (ADR 0025), and a login that leaks would then give away the whole machine.

## Decision
- **A Shell tab in the command line dock**: the login shell of the account that runs the app, on a pseudo-terminal
  (`app/shell.py`), drawn with xterm.js 5.5 (6.0.0 breaks vi once esbuild minifies it). The Tools tab stays as it was.
- **Off by default, and only a terminal on the machine turns it on**: `intelsleuth shell on [--lan] | off | status`. No API
  route writes that setting. It is next to the launcher's settings, not in the data folder, because the web UI can
  restore a backup of the data folder.
- **Its own password**, chosen there and different from the login's. A stolen login or session is not enough. Wrong
  guesses are limited per client like logins.
- **Local by default.** `--lan` also lets other PCs on the network in, over HTTPS only. Public addresses are refused.
- **Tied to the login session that opened it.** It closes within seconds after logout, a password change or `shell off`, and after
  10 minutes without a browser watching. At most 4 at once. Stopping the app closes them.
- **HTTP + SSE, not a WebSocket**: the login, cross-site and home-network checks are HTTP middleware and so apply unchanged,
  and no new Python dependency is needed.
- Opening one is written to the server log and the case's activity log, never what is typed or shown.
- The server gets `--timeout-graceful-shutdown 3`, because an open stream would otherwise hold up every stop.

## Limits (accepted by design)
- **Commands are not covered by the Mullvad requirement, the leak checks or the scope check** (ADR 0024/0026). The UI says so.
  Mullvad's own lockdown mode (`mullvad lockdown-mode set on`) is what blocks all traffic without the VPN.
- Results do not go into the case or graph.
- Whoever has both the login and the shell password has everything the account has; with the app run as root, that is root.
- Programs that detach themselves (`nohup`, `tmux`) go on after the shell closes, unless systemd stops the whole service.
- `run_process` rules (ADR 0002) still hold for plugins; plugins must not use this.
