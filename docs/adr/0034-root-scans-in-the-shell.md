# ADR 0034: Scans that need root run in the Shell tab

Date: 2027-01-01 · Status: accepted · Builds on ADR 0029, 0032, 0033. Replaces the refusal of root-only options in ADR 0008.

## Context
The app runs as a normal user, so nmap's SYN, UDP and OS detection options were refused. The Shell tab has a terminal where `sudo`
can ask for the password, but what the user types there skips the scope and Mullvad checks. These scans must keep them.

## Decision
- A root scan is a normal job: `start_transform_job` checks the scope, `vpn.guarded` watches the VPN, and the results go to the graph
  and the scan history. Only the way the program is started differs.
- `run_process(argv, allow=..., root=True)`: if the app is root, it runs as before. Otherwise the job types `sudo <argv>` into the
  shell named by `shell_id` in `POST /cases/{id}/jobs` (`app/shell_root.py`). Without a shell (Shell tab off, automation rules, the
  Tools command line) the run fails and says why.
- The line is typed only at an idle prompt. Arguments are quoted, control characters are refused, and so are lines over 4000 bytes:
  some shells cut those off, which could turn the last target into another address.
- The app does not read the terminal. A program counts as running while a process with the same arguments exists, so Ctrl+Z or `bg`
  doesn't end the job. There is no exit code (`returncode` is None): the plugin checks that nmap's XML is complete. The plugin
  creates that file first, so that it stays the app's and not root's.
- The app can't signal a root program. To stop one (cancel, timeout, VPN lost) it presses Ctrl+C, bringing it to the foreground
  first if needed. If that fails it closes the terminal, and `sudo` passes the hang-up on. If the program is still there, the job
  says so and gives the command to stop it.
- Plugin tabs get `showShell()`, `host.shellRefusal()` and a shell id for `host.startJob`. After a page reload the Shell tab offers the
  shell the app is still using (`working` in `GET /shell`), which may be waiting for the password.

## Alternatives
- `pkexec` or a passwordless sudo rule for nmap: needs a desktop session, or gives every program of this user root (nmap scripts can
  run anything).
- `setcap` on nmap: lets every user of the machine use raw sockets, and is lost at each update.

## Limits
- nmap's live output is only in the Shell tab; the job's log has the command.
- Closing the shell, logging out or `intelsleuth shell off` ends the scan.
- One thing at a time per shell: a second root scan or an install in the same shell is refused until the first is over.
