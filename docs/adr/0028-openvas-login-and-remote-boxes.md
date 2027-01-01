# ADR 0028: OpenVAS login from the app, and boxes reached over SSH

Date: 2026-12-31 · Status: accepted

## Context
The owner installs the app on VPSs and NUCs. Greenbone's web page listens on 127.0.0.1 there, so it can't be opened to find a
login. The app doesn't need that page: it talks to gvmd's Unix socket and needs only an account (there are no API keys).

## Decision
- **`create_login` action** (OpenVAS page → *Create login*): runs `gvmd --create-user=intelsleuth` as `_gvm`, through `runuser` when
  the app is root, else `sudo -n`. gvmd generates the password and prints it once; the plugin stores it as its secret. It is never
  in argv, a log or an answer. If this can't work, the page shows the command to run by hand.
- A login that works is kept. If `intelsleuth` exists but its password is lost, a second account (`intelsleuth-xxxx`) is made:
  resetting needs the password in argv, and deleting would remove scans.
- **SDK addition**: `save_setting(key, value)` stores one of the calling plugin's own declared settings or secrets.
- **Mullvad config** (changes ADR 0026): connecting is also refused while anyone is connected to a listening port of this machine from
  beyond its own networks. A browser behind an SSH tunnel looks local, and a VPS behind NAT has no public address, so neither
  the client's address nor the machine's shows the danger.

## Limits
- gvmd accounts see only their own scans: importing reports made as `admin` needs the `admin` login.
- The session check sees connections at that moment. SSH that is idle but open counts; one opened later is not foreseen.
- An outgoing connection, such as a reverse SSH tunnel from a NUC, is not detected and would drop.
- Tested against a fake gvmd; the output format is from gvmd's source. Verify on Kali.

## Addition, same day: `intelsleuth openvas`
The app usually runs as a normal user's service, which may neither open gvmd's socket nor use `sudo`. The launcher can ask for the
password, so `intelsleuth openvas` adds the user to `_gvm`, starts the services, makes the login and restarts the app.
- A user service keeps its old groups until a reboot. `intelsleuth run` therefore enters `_gvm` with `sg` when the user is a member
  but the process is not, then enters the user's own group again, so new files keep their usual group.
- The password goes from gvmd to the app through stdin (`app.cli save-setting`), never through argv, and is not printed.
- A saved login is kept unless `--new-login` is given.

## Changed 2027-01-01: the owner's own account instead of a separate one
The owner does not want a second user with its own password. The `create_login` action, the **Create login** button and
`app.cli save-setting` are gone. `intelsleuth openvas` and the OpenVAS page ask for an existing account (default `admin`) and pass it to the new
`use_login` action, which saves it only after gvmd accepts it (`app.cli action`, parameters on stdin; `app.cli get-setting` refuses secrets).
- An existing password is never changed without a question. For a forgotten one, the launcher offers to set a new one. It goes through stdin
  so that sudo doesn't log it, but gvmd only takes it in argv, so `ps` can show it for a moment.
- Accounts made by the earlier version are offered for removal, with `--inheritor` so their scans move to the chosen account.
- Scans made in Greenbone's web page are now visible in the app, because it uses the same account.
