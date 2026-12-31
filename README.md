# IntelSleuth
Modular, self-hosted OSINT workbench for Kali Linux: cases, a link-analysis graph, and plugins that run
tools (nmap, recon-ng, ...) as background jobs with live output. See `AGENTS.md` (rules) and `docs/` (design).

## Screenshots
*All data below is fabricated for the demo (reserved `example`/`198.51.100.x` addresses, invented people).*

**Link-analysis graph** — a case's entities and relationships; drag the palette onto the canvas, right-click for transforms.
![Link-analysis graph](docs/screenshots/graph.png)

| Attack surface | Subject dossier |
|---|---|
| Per-domain rollup + CVEs ranked by severity/KEV/EPSS | Everything linked to a person, each link rated for confidence |
| ![Attack surface](docs/screenshots/attack-surface.png) | ![Subject dossier](docs/screenshots/dossier.png) |

**Exploitation (record & plan only)** — tracks what was tried against which finding and the outcome; the app never launches an exploit.
![Exploitation planner](docs/screenshots/exploitation.png)

## Quick start (Kali)
```
git clone https://github.com/void4121/IntelSleuth && cd IntelSleuth
./intelsleuth install
```
The installer gets the Kali packages it needs, asks whether only this PC or your home network may open the app, and whether
it should start with the PC. It then runs in the background; **IntelSleuth** in the applications menu opens it.

| Command | What it does |
|---|---|
| `intelsleuth start` / `stop` / `restart` / `status` | control it (`start` keeps the last choice below) |
| `intelsleuth start --local` | only this PC can open it, at http://127.0.0.1:8000 |
| `intelsleuth start --lan` | other PCs on your home network can open it too |
| `intelsleuth autostart on` / `off` | start by itself when the PC starts |
| `intelsleuth vpn` | let the app connect Mullvad on this machine (once; `--off` undoes it) |
| `intelsleuth openvas` | connect the app to OpenVAS on this machine (after `sudo gvm-setup`) |
| `intelsleuth update` | get the newest version, rebuild and restart |
| `intelsleuth logs` | follow its messages |
| `intelsleuth uninstall` | remove the app; it keeps your cases unless you choose to delete them |

Already running it with `make run`? Stop that, `git pull`, and run `./intelsleuth install` in the same folder **as the same user**
(root if you ran it as root): your cases and account are kept. After a reboot a Mullvad config imported in the app has to be
connected again in Profile → VPN & proxy.

**On a VPS or another box without a desktop:** install it the same way and choose *only this PC*. On your own PC run
`ssh -L 8000:127.0.0.1:8000 user@box`, keep it open, and go to http://127.0.0.1:8000. `--lan` refuses to start on a machine
with a public internet address. OpenVAS can be set up the same way, without its web page: run `sudo gvm-setup` and then
`intelsleuth openvas` over SSH (see `plugins/openvas/README.md`). Mullvad is required by default, but importing a
Mullvad config is refused on a VPS or while you are connected over SSH from another network, because it would cut you off.
For scans that must come from the box's own address, turn the requirement off in Profile → VPN & proxy.

**From another PC on your home network:** use `intelsleuth start --lan`. It prints the address to
open there, such as `https://192.168.1.20:8000`. Log in with the same account. The browser warns once about the
self-made certificate; compare the fingerprint with the one in the terminal, then continue. If it doesn't connect:
- **Mullvad** blocks other PCs until you turn on *Settings → VPN settings → Local network sharing* (or
  `mullvad lan set allow`). Do this on both PCs if both run Mullvad.
- **Kali in a virtual machine** with NAT networking can't be reached directly: forward port 8000 to it in the VM settings
  and open the address of the PC that runs the VM. Bridged networking also works, but then a Mullvad app on that PC
  no longer covers the VM, so Kali needs its own.

Without the service: `make setup && make build`, then `make run` or `make run-lan` in a terminal.
Development: `make dev-api` and `make dev-web` in two terminals (UI on http://127.0.0.1:5173).
Forgot your password: `make reset-password u=admin`.

## What's inside
- Cases with scope; entities and relationships in a graph (views, type filter, path finding, Ctrl+K palette).
- Transforms from plugins run as jobs: live output, cancel, history. Active transforms are refused outside scope.
- **Command line** (top bar or Ctrl+`): `subfinder example.com`, `nmap -sV -p 22,80 192.0.2.10`, `ls ip`, `help`. Runs the
  app's own tools with the same scope and VPN checks.
- **Shell** (second tab there): a real shell on the machine, off until you run `./intelsleuth shell on` in a terminal on it (add
  `--lan` for other PCs) and choose a separate password. It skips the app's VPN and scope checks.
- Plugins: `dns_basic` (+ Bulk import tab), `nmap` (presets, scan builder, history/diff), `recon_ng`
  (workspace per case, marketplace, API keys), `openvas` (vulnerability scans via your local gvmd, report import),
  `passive_intel` (ReconUI merged in: keyless subdomains, DNS/mail profile, RDAP, RIPEstat, Shodan InternetDB, org search, light probe).
- **Assets** page (Censys-style host search: `port:443 -shared:true has:vuln`, facets, CSV) and **Domains** page (mail security, dangling CNAMEs).
- Notes and evidence files per case/entity, printable HTML / Markdown reports.
- Maltego-style graph: entity palette (drag onto the canvas), hierarchical tree layout with orthogonal links, right-click transforms, resizable panels.
- Several graphs per case (right-click a node → **Break out**), rename entities (double-click a node).
- **People OSINT** (maigret, sherlock, holehe, theHarvester, phoneinfoga, Gravatar, HIBP) and **Kali recon tools**
  (subfinder, amass, dnsrecon, whatweb, httpx, gowitness screenshots); install them from Profile → Tools & installs.
- **Automations**: auto-run a transform on every new entity of a type (Case → Automations), scope-checked.
- **Person investigations**: subjects with a dossier, confidence on every link (confirmed / likely / possible /
  ruled out), search launcher, web capture as hashed evidence, client & authorization block, activity log,
  confirmed-only client report (Case → Subjects).
- **Breaches**: HIBP breaches and ransomware / extortion claims from ransomware.live + RansomLook (Case → Breaches).
- **Vulnerability analysis**: asset-criticality tags, an attack-surface summary per domain, extra scanners
  (`vuln_tools`: nuclei, nikto, testssl.sh), and CVEs ranked by severity + exploit likelihood (EPSS) + CISA KEV.
- **Exploitation planner** (Case → Exploitation): **record & plan only** — links findings to candidate exploits
  (searchsploit) and logs what was tried and the outcome for the report. The app never launches an exploit.
- **More person OSINT**: company-registry & sanctions/PEP lookups (OpenCorporates, OpenSanctions — bring your own
  key), likely-email guesses, photo EXIF/GPS from evidence, and a per-subject chronology.
- **Mullvad required by default**: lookups, scans, captures and automations refuse to run unless traffic leaves
  through Mullvad VPN, and running jobs stop if it drops. DNS leaks block too. Change it, set a proxy,
  or import a Mullvad WireGuard config and connect in Profile → VPN & proxy (ADR 0024, 0026). If the app may not change
  the network yet, that page says to run `intelsleuth vpn` once (ADR 0030).
- Local login. Data lives OUTSIDE the code in `~/.local/share/intelsleuth/` (DB, `secrets.json`, `evidence/`,
  plugin files incl. recon-ng modules, and `cases/` = every case as plain text): updating the code keeps it.
  `make where` shows it, `make backup` / `make restore f=...` back it up (ADR 0016).
  A folder from before the rename (`osint-platform`) is moved there on the first start (ADR 0021).

Only use against targets you own or are authorised to assess. The app listens on 127.0.0.1 only,
unless you start it with `--lan` (home network, HTTPS + login; ADR 0025). Don't forward its port to the internet.

## License
[MIT](LICENSE) — free to use, modify, and distribute; keep the copyright notice, no warranty.
