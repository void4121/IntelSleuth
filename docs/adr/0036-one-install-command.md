# ADR 0036: One install command that leaves nothing to do by hand

Date: 2027-01-01 · Status: accepted · Extends ADR 0027, 0028, 0030. Changes ADR 0026 (reconnect after a restart).

## Context
A working setup took seven commands (gvm package, clone, `install`, `gvm-setup`, `openvas`, `vpn`, `shell on`), scanners were installed
one by one on the Tools page, and OpenVAS and Mullvad had to be started again after each reboot. `openvas` also kept a saved
login without testing it: the page said "login failed" while the command said all was well. On a box with 4 GB of memory,
OpenVAS's first load started over for hours without any message.

## Decision
- **`intelsleuth install` does everything after one question**, which lists each part, including the two that widen access (network
  permission, Shell tab). "No" asks per part. `--all` skips the question. `-y`, which `update` uses, adds nothing that was not there before.
  This replaces the rule of ADR 0030 that the installer never gives the network permission: it still never does so unasked.
- **Optional parts can't stop each other.** Each runs in its own subshell; a summary shows ok, FAILED or skipped. `install` again repairs.
- **The password is asked once**; a background loop renews sudo's ticket until the command ends.
- **One line per step** with elapsed time and the latest output. All output is in `install.log` next to the other launcher files
  (mode 0600), without the lines that contain a password.
- **Scanners**: `app.cli missing-tools` lists the packages from the plugin manifests (ADR 0015).
- **OpenVAS**: memory (with swap) and disk are checked first. Its services are enabled, so they start at boot. They are
  restarted after `gvm-setup`: a gvmd that was started before its database existed hangs.
- **A full disk is named as the cause.** The free space OpenVAS still needs is checked before every run that has to download, also when its
  package is already there: 60 GB, because gvmd refreshes its CVE data into a second copy next to
  the first (25 GB + 6 GB unfinished seen on Kali). The OpenVAS page also warns when less than 5 GB is left while it loads. After a failed step, and after `gvm-setup` (which goes on after errors and then reports success), the launcher
  looks for a full disk. The next run repeats an unfinished `gvm-setup` and starts a PostgreSQL cluster that is down: systemd's
  `postgresql` unit counts as active even when its cluster failed, so `gvm-setup` alone would never start it again.
  A stopped database, or one that needs `gvmd --migrate`, is no longer taken for "never set up", which downloaded everything again.
- **OpenVAS that the user disabled stays off** through `install` and `update`; only `intelsleuth openvas` turns it on.
- **Access to gvmd's socket is an ACL for one user**, set by gvmd's own service at each start (a systemd drop-in). This replaces joining the
  `_gvm` group and entering it with `sg` (ADR 0028): `sg` and `newgrp` are not installed on newer Debian-like systems (seen on Ubuntu 26.04), the
  failure was silent, and the access then only worked after a new login. It is also narrower than the group. `uninstall` removes it.
- **The login is tested** with the plugin's own code (`app.cli openvas-check`). A missing or refused one is replaced. Older accounts of the
  app are deleted with `gvmd --delete-user --inheritor`, so their scans move to the new account.
- Only "Authentication failed" from gvmd counts as a wrong login; a busy gvmd is reported as such.
- **Mullvad reconnects when the app starts** if it was connected before and the checkbox is on. NetworkManager's autoconnect stays
  off: it would skip the checks that protect SSH (public address, sessions from other networks). Those run before every attempt.

## Limits
- Right after a boot nobody is connected yet, so the SSH session check has nothing to see. Someone who reaches the box from another
  network through port forwarding, and connected Mullvad from the local network, has to clear the checkbox.
- Two IntelSleuth installations on one machine (root and a user) share OpenVAS. Replacing a login in one removes the other's
  account; `intelsleuth openvas` there repairs it.
- Loading progress comes from messages in gvmd's log; if Greenbone rewords them, the page only shows "loading".
- Tested with real gvmd 26.15 on Ubuntu 26.04 with a stand-in for the feed download. Not yet on Kali with the real feed.
