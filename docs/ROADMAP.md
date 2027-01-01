# Roadmap and intentional extension points

## Done
- Phase 1: core API, SQLite models, plugin loader + reference plugin, scope check, React shell, graph, plugin list.
- Jobs: background runs, live SSE output, cancel, history (ADR 0001).
- `run_process` safe subprocess helper, per-transform timeouts, netblock scope check, nmap plugin (ADR 0002).
- Alembic migrations, SQLite pragmas, job-history pruning (ADR 0003).
- Plugin UI host: plugin tabs, `@action`s, `current_run()`, multi-file plugins (ADR 0004).
- Local accounts / login / sessions (ADR 0005).
- Plugin settings + secrets store (ADR 0006).
- recon-ng plugin: workspace per case, marketplace, keys, module transforms (ADR 0007) - tested with a fake recon-cli.
- nmap scan builder, presets, per-case history and diff (ADR 0008).
- Notes, evidence files, timeline, HTML/Markdown reports (ADR 0009). Audit log dropped (single user).
- Typed API client, command palette, saved graph views, path finding (ADR 0010).

- UI redesign (ADR 0011), OpenVAS plugin (ADR 0012), `app.sdk.fetch` + ReconUI merged as `passive_intel`, Assets and Domains pages (ADR 0013).
- Graph Select/Pan modes, own wheel zoom, keyboard shortcuts, bulk delete (ADR 0014).
- Command line panel (Ctrl+`): run the app's tools by typing; not a system shell (ADR 0028).
- Shell tab: a real shell on the machine, off until turned on in a terminal there (ADR 0029).
- Profile → Tools & installs (manifest `tools:`, pkexec/pipx installs) and Appearance themes (ADR 0015).
- Data folder outside the repo + backups + plain-text case files, several graphs per case (break out), entity rename (ADR 0016).
- People OSINT + Kali recon tools plugins, more passive sources, automations (event bus), merge on rename, web restore, typed routes (ADR 0017).
- PI workflow: subjects & dossiers, link confidence, case intake, activity log, web capture, search launcher, breach & ransomware intel, gowitness results file (ADR 0018).
- Vuln analysis & exploitation: asset criticality, attack-surface summary, nuclei/nikto/testssl scanners, EPSS+CISA KEV CVE prioritisation, record-only exploitation planner (searchsploit) (ADR 0019).
- PI round 2: OpenCorporates + OpenSanctions transforms (key-gated), person → likely emails, photo EXIF/GPS, subject chronology, entity types photo/vehicle/event (ADR 0020).
- Whole-code bug review: URLs scope-checked and case-preserving, merge keeps ratings, case switching, long tool output (ADR 0022).
- Partial results of stopped runs are kept, undo for deleted entities, every source of a finding with dates (ADR 0023).
- Mullvad requirement for everything that sends traffic, proxy for the app's own requests (ADR 0024).
- Mullvad config import (NetworkManager) and DNS leak check before anything runs (ADR 0026); `intelsleuth vpn` gives the
  background service permission for it (ADR 0030).
- `intelsleuth` launcher: install, start, autostart, update, uninstall as a systemd service (ADR 0027).
- OpenVAS login made from the app, no web page needed; Mullvad config refused while it would cut off SSH (ADR 0028).
- Home-network mode removed; other PCs use `ssh -L` (ADR 0031).
- Shell tab: no separate password any more, the login is enough (ADR 0032).
- Tool installs run in the Shell tab, where `sudo` can ask for the password (ADR 0033).
- Nmap scans that need root (SYN, UDP, OS detection) run there too, with the scope and Mullvad checks (ADR 0034).
- `intelsleuth install` sets up everything after one question (scanners, OpenVAS, Mullvad permission, Shell tab); OpenVAS and Mullvad come back after a reboot (ADR 0036).
- Delete a whole case with all its files, after typing its name (ADR 0037).

## Next (suggestions, not agreed yet)
1. Verify on Kali against the real programs/APIs: recon-ng, OpenVAS, passive footprint, the people tools
   (maigret, sherlock, holehe, theHarvester, phoneinfoga) and recon tools (subfinder, amass, dnsrecon, whatweb,
   httpx-toolkit, gowitness), and the ADR 0019/0020 additions (nuclei, nikto, testssl.sh, searchsploit, exiftool;
   cve_enrich against live FIRST.org/CISA; OpenCorporates/OpenSanctions once the owner adds keys); fix parser
   differences in each plugin's `backend/parse.py`.
2. Case archive, import/export of one case: NOT wanted for now (owner, 2026-12-21).
3. Check the Mullvad requirement on the real Kali machine: badge, blocked run, disconnect during a scan (ADR 0024).
4. Possible: import a Metasploit workspace export into the exploitation record; post-exploitation record-keeping.

## Seams left open on purpose
Alternate graph backend (`graph.py`, incl. `shortest_path`), alternate DB (`OSINT_DB_URL`), extra entity types
(free-form `type` string), auth providers (`routes/auth.py`), AI-assist features.
