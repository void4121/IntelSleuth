# OpenVAS / Greenbone
Runs vulnerability scans with the OpenVAS (gvmd) installed on this machine and turns the findings into graph
data. It speaks GMP (Greenbone Management Protocol) directly over gvmd's Unix socket or TLS port using only the
Python standard library (`backend/gmp.py`): the password never appears in argv or logs. The only program it starts is `gvmd --create-user`, to make its login.

## Setup on Kali
`intelsleuth install` offers it, or run `intelsleuth openvas` in a terminal. It does whatever is missing and can be repeated:
1. Checks memory (about 8 GB) and disk space (about 20 GB). With too little memory gvmd starts its first load over and over, without an error.
2. Installs `gvm` and runs `gvm-setup`, which makes the database and downloads the tests (up to an hour).
3. Starts OpenVAS, also after every restart of the machine.
4. Lets your user open gvmd's socket (an access rule that gvmd sets at each start; no new login needed) and makes the app its own OpenVAS account.
5. Signs in with it. A saved login that OpenVAS refuses is replaced, and the scans of the old account go to the new one.

OpenVAS has no API keys, only accounts. After this gvmd loads the tests, which takes from minutes to hours the first time. The page
shows that, updates by itself, and says so when the load keeps starting over (`backend/loading.py` reads `/var/log/gvm/gvmd.log`).
When the app runs as root, **Connect** on the page makes a login too.

The app's account sees only its own scans: to import scans made in Greenbone's web UI, enter the account that made them in
profile menu → **Plugins & API keys** → OpenVAS (`admin`; `sudo gvm-reset-passwd admin` sets a new password).

With `make run` instead of the service: `./intelsleuth openvas`, then start the app from a new login session.

## VPS or NUC without a desktop
Do the same over SSH, with the app opened through `ssh -L 8000:127.0.0.1:8000 user@box`. Greenbone's web page is never
needed and OpenVAS can stay on 127.0.0.1. To look at it anyway, run `ssh -L 9392:127.0.0.1:9392 user@box` and open
https://127.0.0.1:9392 (https; its certificate is self-made).

## Transforms
| Transform | Kind | What it does |
|---|---|---|
| `scan` | **active** (scope-checked) | create target + task in gvmd (default *Full and fast*, *All IANA assigned TCP*, *OpenVAS Default*), start it, stream progress, import the report |
| `import_report` | passive (reads gvmd only) | import a finished report (e.g. from Greenbone's web UI) for the selected entities; started from the tab |

Targets: ip, host, domain, netblock (max /16 IPv4, /112 IPv6), validated before they reach gvmd. Cancelling the job
stops the gvmd task; a task that ends *Stopped*/*Interrupted* still imports its partial results.

## Graph output
`ip` → `port` (`192.0.2.10:443/tcp`) → `vulnerability`, or `ip` → `vulnerability` for host-level findings
(`general/tcp`). One vulnerability entity per NVT name, shared by every affected port/host; attributes: severity,
threat (Critical ≥ 9, High ≥ 7, Medium ≥ 4, Low > 0), CVEs, OID, summary, impact, solution, QoD. Host names from the
report become `host` entities (`resolves_to`). Filters: *Import findings of* (default Low and above) and *Minimum QoD*
(default 70). The full report XML is kept in `<data>/plugins/openvas/reports/case_<id>/<report id>.xml`.

## Tests
`apps/api/tests/test_openvas.py` runs everything against a fake gvmd (`tests/fixtures/fake_gvmd.py`). Real gvmd: verify on Kali.
