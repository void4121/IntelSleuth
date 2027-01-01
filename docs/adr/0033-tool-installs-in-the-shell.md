# ADR 0033: Tool installs run in the Shell tab

Date: 2027-01-01 · Status: accepted · Changes how ADR 0015 installs run when the Shell tab (ADR 0029, 0032) is on.

## Context
`apt` installs need the user's password. They ran in the background through `pkexec`, whose password window needs a desktop session
with a polkit agent. Without one (a service, a box used over SSH) there was nowhere to type the password and the install failed.

## Decision
- **Shell tab on**: Install opens the Shell tab and types the same command the copy button gives (`sudo apt install -y <pkg>`, without
  `sudo` when the app runs as root, or `pipx install <pkg>`) into the user's shell. `sudo` asks there. Using one shell for all
  installs means `sudo` remembers the password for a while.
- `POST /tools/install` takes an optional `shell_id`. It goes through the same checks as every shell route, and the browser still
  can't choose the command: only packages declared in a manifest are typed.
- The app only types when the shell itself is in the foreground; otherwise the answer is 409. It never types into a running program.
- The app does not read the shell's output or keys. An install is over when the shell is back at its prompt, and it worked if the
  program is then found.
- **Shell tab off**: as before (`pkexec` in the background), and the page says how to turn the shell on.
- Reloading or leaving the page doesn't close a shell while an install runs in it, and Tools & installs offers to show it again.
  "Close shell", logging out and `intelsleuth shell off` still end it.
- The dock is now on every page, also without a case, because Tools & installs needs none. Its Tools tab still needs one.

## Limits
- Installs are not covered by the Mullvad check. That was already so for background installs: package servers see the normal
  address when the VPN is off.
- Closing the shell during an install interrupts it; `sudo dpkg --configure -a` repairs a half-finished one.
- Scans that need root (some nmap options) are still refused: the app itself never uses `sudo` for them.
