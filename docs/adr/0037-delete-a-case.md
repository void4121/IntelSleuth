# ADR 0037: Delete a whole case

Date: 2027-01-01 · Status: accepted

## Context
A case could not be deleted, so client data stayed on the machine after an engagement. The owner now wants this
(it was "not wanted for now" in the roadmap). A case is more than its rows: evidence files, the plain-text copy, and
raw scan output that plugins keep per case. SQLite can also give the id of a deleted case to the next new one, so a
forgotten `case_<id>` folder (say, of the Nmap history) would show up in another client's case.

## Decision
- `POST /cases/{id}/delete` with `{"confirm_name": ...}`: permanent, no undo. The server checks the name too, so a browser
  tab that still shows a deleted case can't delete the one that got its id.
- In the UI: case menu and command palette, then a dialog in which the name has to be typed.
- Running jobs of the case are stopped first. Rows go by `ON DELETE CASCADE`, including the activity log.
- **Files are moved aside, then erased** (`app/case_delete.py`). If a folder can't be moved, nothing is deleted. If one
  can't be erased, the answer says so in `problems`, and the next start tries again. Backups skip `<data>/.deleted/`.
- **Plugins**: folders `<plugin data>/case_<id>` and `<plugin data>/<name>/case_<id>` are found without help. A plugin
  that keeps files elsewhere marks a function with `@case_folders` (new in `app.sdk`); recon-ng does, for its workspaces.
  A plugin whose function fails does not block the deletion; it is listed in `problems`.

## Limits
- Backups and downloaded reports keep the case. So does OpenVAS: its tasks and reports stay in gvmd.
- Files are unlinked, not overwritten: forensic recovery from the disk is possible.
- Anyone with a login can delete any case, as with everything else in the app.
