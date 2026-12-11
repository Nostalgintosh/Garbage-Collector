# The Garbage Collector changelog

## y2026.6 SV v0.2.4

- Hardened `step_0000_load_ledger` and `TGCSWEEP` to fail closed (`RC = 12`) when an existing `ignore.dat` cannot be read or when `.app` owner indexing reports unreadable app-root/plist errors (unless `--force`).
- Preserved existing quarantine 30-day TTLs during `Ledger::reconcile_preserving` when a `~/Library/<category>` fails with `PermissionDenied`, and made `OwnerIndex::owns_path` err toward keeping unreadable vendor directories.
- Escaped C0/C1 control and ANSI/OSC escape sequences across CLI diagnostics (`src/diag.rs`) and status/protect listings (`src/main.rs`).
- Removed the silent `"orphan"` filename fallback in `step_4300_compact_and_drop`, rejected empty/symlinked source archives in `step_4350_backup_to_gdrive`, and normalized trailing-slash and canonical-home queries in `tgc restore`.
- Preserved trailing spaces in fixed-width `ledger.dat` identifiers via `\s` escaping, rejected conflicting `tgc protect --list` flag combinations, drained multi-byte CSI sequences in `tui::read_key`, and moved `launchd` logs out of `/tmp` into `$HOME/Library/Logs/tgc/`.

## y2026.2 SV v0.2.0

- Added a macOS installer that signs TGC with a stable identity so macOS can retain app-data access approvals across reinstalls.
- Sweep reports why it skipped a candidate, including newly detected app ownership and explicit protection.
- Sweep verifies the contents of backups written through the Google Drive desktop mount and requires the restore manifest to sync before removing the original.
- Added a read-only cache size report and native build and test checks for macOS, Linux, and Windows. The cleanup backend remains macOS-only.
