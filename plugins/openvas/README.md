# OpenVAS / Greenbone
Runs vulnerability scans with the OpenVAS (gvmd) installed on this machine and turns the findings into graph
data. It speaks GMP (Greenbone Management Protocol) directly over gvmd's Unix socket or TLS port using only the
Python standard library (`backend/gmp.py`): the password never appears in argv or logs. No program is started.

## Setup on Kali
1. Once: `sudo apt install gvm && sudo gvm-setup`. The first feed download can take an hour or more; `sudo gvm-check-setup` diagnoses.
2. `intelsleuth openvas` in a terminal. It adds your user to the `_gvm` group (gvmd's socket is for that group), starts
   OpenVAS, asks for your OpenVAS account (`admin`, made by `gvm-setup`) and restarts the app. No reboot needed.
3. Open the **OpenVAS** page (sidebar → Tools): it shows "connected · gvmd <version>".

OpenVAS has no API keys, only accounts. The login is saved only if it works. Forgot the password? Press Enter when it asks, and it
offers to set a new one (which then also counts for Greenbone's web page). To use another account, add `--new-login` or sign in under
profile menu → **Plugins & API keys** → OpenVAS. After a reboot, run `intelsleuth openvas` again to start OpenVAS.

Earlier versions made a separate account `intelsleuth`. The command offers to switch to your own account, and to remove the separate
one with its scans moved to yours.

With `make run` instead of the service: `./intelsleuth openvas`, then start the app from a new login session.

## VPS or NUC without a desktop
Do all of the above over SSH, with the app opened through `ssh -L 8000:127.0.0.1:8000 user@box`. Greenbone's web page is never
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
