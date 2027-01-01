# 0035 - Tools with another name: manifest `aliases:`

Date: 2027-01-01 · Status: accepted

## Context
Kali's and Debian's `testssl.sh` package installs the command as `/usr/bin/testssl`; the upstream project calls it
`testssl.sh`. The scan already tried both names, but the Tools page only looked for `testssl.sh`: it kept asking to
install a tool that was there, and an install in the Shell tab was reported as failed.

## Decision
- A `tools:` entry may list `aliases:` (at most 4 program names, same validation as `bin`). The tool counts as
  installed if `bin` or any alias is found, in that order (`app.tools.find`). The Tools page shows the path found.
- `bin` stays the tool's identity in the API and the UI.
- The version shown is the first line of output with a letter or digit, without colour codes: testssl starts with a
  coloured `#####` banner.

## Consequences
- `run_process` does not know aliases: a transform still has to try the names it accepts, as `testssl` does.
