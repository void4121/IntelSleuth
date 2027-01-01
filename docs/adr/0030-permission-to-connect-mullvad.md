# ADR 0030: Permission for the background service to connect Mullvad

Status: accepted

## Context
Importing a Mullvad config (ADR 0026) goes through NetworkManager, which asks polkit. Kali allows root, and members of sudo or
netdev who are logged in at the machine's own screen. The installed app (ADR 0027) is often neither: a user service on a
machine reached over SSH or from another PC. NetworkManager then answers "Insufficient privileges".

## Decision
- **`intelsleuth vpn`**, run once in a terminal, writes one polkit rule with sudo. It allows one user two actions:
  `settings.modify.system` (add and delete a connection) and `network-control` (switch it on and off). `--off` and `uninstall`
  remove it. Root installs need no rule.
- It is a separate, explicit step: the installer and the web page never give this permission themselves.
  (Since ADR 0036 the installer gives it too, if the person agrees to its question.)
- The command also tries to make a WireGuard interface. In a container the host's kernel must have the module, and without this
  check the import would fail later with a less clear message.
- The app asks NetworkManager for its permissions when the VPN page opens and names the command there, before a config is chosen.

## Alternatives
- Running the whole app as root: far more access than a tunnel needs.
- A root helper with a sudoers entry limited to one connection: narrower, but it is our own privileged code that parses a
  file from the web app. A mistake there gives root.

## Consequences
- polkit can't limit these actions to one connection, so every program this user runs may change network connections. That
  is what a sudo or netdev user already has when logged in at the screen.
- The safeguards of ADR 0026 and 0028 are unchanged: refused when it would cut off the browser or an SSH session from another
  network, and undone if Mullvad does not confirm.
