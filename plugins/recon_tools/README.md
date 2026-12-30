# Recon tools (Kali)
Kali programs as transforms. Install them from **Profile → Tools & installs**.

| Transform | Kind | Input → output | Program |
|---|---|---|---|
| `subfinder` | passive | domain → host | subfinder |
| `amass` | passive | domain → host (time limit setting) | amass `enum -passive` |
| `dnsrecon` | **active** | domain → host, ip (A/NS/MX/SRV), `zone_transfer` attr | dnsrecon `-t std` |
| `whatweb` | **active** | domain/host/ip → url (title, status), software | whatweb |
| `httpx` | **active** | domain/host/ip → url, software, ip | httpx-toolkit |
| `gowitness` | **active** | domain/host/ip → url (`screenshot` attr); see the **Screenshots** tab | gowitness (+ Chromium) |

Active transforms take domain/host/ip entities and are checked against the case scope. Output files: `<data>/plugins/recon_tools/<tool>/case_<id>/`, screenshots in `.../screenshots/case_<id>/`.
Tested with fake programs; check the real ones on Kali (gowitness 3.x and 2.x command lines are both tried).
