# ADR 0027: One command to install, run, update and uninstall

Date: 2026-12-31 · Status: accepted, `--lan` removed by ADR 0031

## Context
Installing took several commands, the app had to be started by hand in a terminal that stayed open, and there was no way
to uninstall it. The owner runs it on Kali, partly as root, sometimes for this PC only and sometimes for the home network.

## Decision
- **One bash script, `./intelsleuth`**, linked into the PATH by `install`. No new dependency; the `make` targets stay.
- **A systemd service** runs the app: a system service when root installs it, a user service otherwise, so it always runs as
  the account that owns the data folder. A non-root user who calls a root install is passed on to `sudo`; `sudo` on top of a
  normal user's data is refused. Root and a logged-in desktop user may both change NetworkManager connections (ADR 0026);
  a user service started over SSH may not, see ADR 0030.
- **The mode (`local` / `lan`) is remembered** in `/etc/intelsleuth` or `~/.config/intelsleuth`. `start --lan|--local` changes it.
  Local is the default. A service can't ask questions, so `start --lan` creates the first account in the terminal before
  it starts (`app.cli lan-setup`), and prints the addresses and fingerprint (`app.cli lan-info`).
- `OSINT_*` variables and `PATH` of the installing shell are saved in `env` there (mode 0600), because a service does not inherit them.
- **`install` is also repair and upgrade**: it keeps the data, mode and autostart. `update` = `git pull --ff-only` + `install`.
- **`uninstall` never deletes cases silently**: it asks, then wants `DELETE` typed in a terminal; `-y` alone keeps them.
  The imported Mullvad connection is mentioned and kept unless confirmed. The code folder and Kali packages are left alone.
- Missing Kali packages, `network-manager` included, are listed and installed with apt after a question. Without a desktop
  `network-manager` is left out, because it could take over a server's network setup.
- **Servers (VPS, NUC)**: `--lan` (and `make run-lan`) refuses to start on a machine with a public IPv4 address; the way in is
  `--local` plus an SSH tunnel, which the launcher prints. Through that tunnel the browser looks local, so importing or connecting a
  Mullvad config is refused there too: it would cut off SSH. User services get lingering, so they survive the end of the SSH session.

## Limits
- On a desktop, a user service starts at login and stops at logout.
- A VPS behind NAT (AWS and others) has only a private address, so these public-address checks don't see it. Public visitors still
  get 403 (ADR 0025), but a Mullvad import there can still cut off SSH.
- The imported Mullvad tunnel does not reconnect after a reboot (ADR 0026), so lookups stay blocked until it is connected.
- Without systemd (some WSL setups) only `intelsleuth run` works, in a terminal.
- The port is always 8000.
