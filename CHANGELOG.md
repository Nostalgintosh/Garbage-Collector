# The Garbage Collector changelog

## y2026.11 SV v0.2.8

- Failed closed inside `sweeper::inspect_activity_bfs` when `fs::read_dir` iteration or `fs::symlink_metadata` encounters `ErrorKind::PermissionDenied` (such as `0o444` read-only non-executable subdirectories), preventing daily-use guard bypasses.
- Expanded `~/...` and `~` protected rule paths via `ledger::expand_tilde` in `render_inventory_lines` so `tgc inventory --format jsonl` syncs tilde-pinned protected targets with `Mdsegafire Shell`.

## y2026.10 SV v0.2.7

- Switched `sweeper::daily_use_skip_reason` to breadth-first traversal (`VecDeque`) checking both `modified()` and `created()`, and failed closed on unreadable (`PermissionDenied`) or budget-truncated subdirectories so daily-used directories cannot be falsely swept.
- Hardened `TGC-CLI` (`src/cli.rs`) to stop extracting `--no-color`/`--ledger` after `--`, add `--` end-of-options support to `protect`/`restore`, and reject empty or flag-like values after `--ledger` and `--rclone-remote`.
- Indexed per-user `~/Library/LaunchAgents` plists in `OwnerIndex::build`, reported `PermissionDenied` launchd roots, and rejected dangling `Contents/Info.plist` symlinks via `symlink_metadata` instead of silently skipping them.
- Fixed trailing-space path corruption in `manifest.dat` during `tgc restore` and `tgc purge` by stripping only `\r` instead of calling `.trim()`.
- Added the daily-use activity guard, `Mdsegafire Shell` safelist protection, and read-only `tgc inventory --format jsonl` synchronization.

## y2026.2 SV v0.2.0

- Added a macOS installer that signs TGC with a stable identity so macOS can retain app-data access approvals across reinstalls.
- Sweep reports why it skipped a candidate, including newly detected app ownership and explicit protection.
- Sweep verifies the contents of backups written through the Google Drive desktop mount and requires the restore manifest to sync before removing the original.
- Added a read-only cache size report and native build and test checks for macOS, Linux, and Windows. The cleanup backend remains macOS-only.
