# ADR 0028: Command line in the web UI

Date: 2026-12-31 · Status: accepted

## Context
The owner wants a CLI inside the GUI. The app often runs as root on Kali, is opened from other PCs (ADR 0025) and may
be installed on remote test boxes, so whoever gets past the login gets whatever this panel can do.

## Decision
- **It runs IntelSleuth's tools, not a system shell.** A fixed list of commands plus the loaded transforms.
- **Parsed in the browser, no new API.** `apps/web/src/cli/` turns a line into calls the UI already makes
  (`/entities`, `/jobs`, plugin actions). The panel adds no server-side power: login, scope check, the Mullvad and leak
  checks, target validation, `run_process` allowlists and the activity log apply unchanged, because they are the server's.
- **Shell syntax is refused**, not ignored: `;`, `|`, `&&`, `>` as separate words (or a word ending in `;`) are an error.
  `$(...)` and backticks are plain text, never expanded.
- **nmap takes real flags**, looked up in the nmap plugin's `catalog` action and sent as a scan builder selection.
  Flags outside the catalog (`-iL`, `-oN`, own scripts) can't be expressed. Defaults follow nmap (SYN as root, `-T3`).
  Other tools take `--opt key=value`, passed as the transform's options.
- **Active tools ask `Run it? [y/N]`** first, like the buttons do.
- Command history and output stay in memory and are dropped on a case switch or reload: they hold case data.
- Terminal escape codes are stripped, because scanned servers control parts of the output.

## Limits
- A new target is added to the case before the scope check refuses a run, and then stays there. Same as in the graph.
- The parser tests (`make test-web`) need Node 22.18 or newer. Building the UI does not.
