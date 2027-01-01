# ADR 0032: The Shell tab uses the normal login

Date: 2027-01-01 · Status: accepted · Replaces the "own password" part of ADR 0029. Depends on ADR 0031.

## Context
The Shell tab asked for a separate password each time. The owner does not want to sign in twice. That password mainly guarded
against a leaked login used from another PC, and since ADR 0031 the app can only be reached on the machine or through SSH.

## Decision
- Being logged in to IntelSleuth is enough to open a shell. `shell on` no longer asks for anything.
- Unchanged: off until `intelsleuth shell on` is run in a terminal on the machine, no API route writes that setting, only loopback
  clients, tied to the login session, opening one is logged.
- **Existing installations**: a shell that was on stays on and no longer asks for its password. The stored hash is ignored,
  and disappears with the next `shell on` or `shell off`.

## Limits
- **Whoever has the login, or an unlocked browser that is logged in, has everything the account that runs the app has**; with the
  app run as root, that is root. `intelsleuth shell off` is the way to rule that out.
