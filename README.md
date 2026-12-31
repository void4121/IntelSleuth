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
sudo apt install python3-venv nodejs npm      # Node 18+ is needed only to BUILD the UI
make setup
make build && make run                        # open http://127.0.0.1:8000 and create your account
```
**From another PC on your home network:** stop `make run` and start `make run-lan` instead. It prints the address to
open there, such as `https://192.168.1.20:8000`. Log in with the same account. The browser warns once about the
self-made certificate; compare the fingerprint with the one in the terminal, then continue. If it doesn't connect:
- **Mullvad** blocks other PCs until you turn on *Settings → VPN settings → Local network sharing* (or
  `mullvad lan set allow`). Do this on both PCs if both run Mullvad.
- **Kali in a virtual machine** with NAT networking can't be reached directly: forward port 8000 to it in the VM settings
  and open the address of the PC that runs the VM. Bridged networking also works, but then a Mullvad app on that PC
  no longer covers the VM, so Kali needs its own.

Development: `make dev-api` and `make dev-web` in two terminals (UI on http://127.0.0.1:5173).
Forgot your password: `make reset-password u=admin`.

## What's inside
- Cases with scope; entities and relationships in a graph (views, type filter, path finding, Ctrl+K palette).
- Transforms from plugins run as jobs: live output, cancel, history. Active transforms are refused outside scope.
- **Command line** (top bar or Ctrl+`): `subfinder example.com`, `nmap -sV -p 22,80 192.0.2.10`, `ls ip`, `help`. Runs the
  app's own tools with the same scope and VPN checks; it is not a system shell.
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
  or import a Mullvad WireGuard config and connect in Profile → VPN & proxy (ADR 0024, 0026).
- Local login. Data lives OUTSIDE the code in `~/.local/share/intelsleuth/` (DB, `secrets.json`, `evidence/`,
  plugin files incl. recon-ng modules, and `cases/` = every case as plain text): updating the code keeps it.
  `make where` shows it, `make backup` / `make restore f=...` back it up (ADR 0016).
  A folder from before the rename (`osint-platform`) is moved there on the first start (ADR 0021).

Only use against targets you own or are authorised to assess. The app listens on 127.0.0.1 only,
unless you start it with `make run-lan` (home network, HTTPS + login; ADR 0025). Don't forward its port to the internet.

## License
[MIT](LICENSE) — free to use, modify, and distribute; keep the copyright notice, no warranty.
