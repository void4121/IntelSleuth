# 0021 - The app is called IntelSleuth

Date: 2026-12-30 · Status: accepted

## Context
The owner renamed the project from "OSINT Platform" (GitHub repository `TheBasilisk`) to **IntelSleuth**.
The old name was also in the default data folder, which holds every case, the account and the API keys.

## Decision
- The UI, page title, API title, docs, backup file names (`intelsleuth-backup-*.zip`), HTTP user agents and the
  comment on OpenVAS tasks use the new name.
- `config.DATA_DIR` defaults to `$XDG_DATA_HOME/intelsleuth` (= `~/.local/share/intelsleuth`). When
  `OSINT_DATA_DIR` is not set, `app.datadir.adopt_old_name` MOVES an existing `osint-platform` folder there on the
  first start and leaves a symlink at the old path. It is a rename, not a copy: evidence can be large. It never
  touches a new folder that already has content, and a failed move stops the start instead of opening an empty app.
- Unchanged on purpose, because they are contracts or stored state and "osint" there names the field, not the app:
  `OSINT_*` environment variables, `osint.db`, the `osint_session` cookie, `osint.ui.*` browser storage,
  `@osint/plugin-ui`, `osint_plugin_<id>` packages and the `osint_case_<id>` recon-ng workspaces.

## Consequences
- Old backups restore as before (the zip contents did not change).
- Going back to an older version of the code keeps working through the symlink.
