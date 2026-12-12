# The Garbage Collector changelog

## y2026.9 SV v1.0.0-rc.2

- Added the Aged Caches preview to the macOS terminal menu. Reversible apply uses the CLI and a saved preview.
- Limited the aged sweep to recognized cache folders, including Edge. The selector preserves browser profile data, Visual Studio Code settings and extensions, application bundles, and unrelated paths.
- Applied the 365-day cutoff at filesystem timestamp precision and confined aged archival and removal to the selected file.

## y2026.8 SV v1.0.0-rc.1

- Integrated all five December 9–11 bounty branches with their original Git provenance and audit reports. Addressed the overlap in restore confinement, scanning, open-handle detection, protection, ledger updates and argument handling. Protection matches descendants using platform path components, including mixed separators on Windows.
- Added a macOS preview for individual cache files last modified at least 365 days ago. Apply requires a saved preview and skips files that changed, became protected or opened. Library categories outside Caches remain available in read-only reports.
- Required direct Google Drive readback for cloud-backed sweep. Each backup includes the archive and a versioned recovery record with the path relative to home, size and SHA-256. Desktop mount visibility alone cannot satisfy the gate. The explicit local-only mode uses the same recovery format.
- Added archive listing and explicit selection when a legacy query matches several archives. Restore stages and verifies data, preserves an existing destination, and can recover from a downloaded pair after local state loss. Existing flat-manifest archives continue to work.
- Kept macOS cleanup and the read-only Linux and Windows cache report. The bundled launchd example continues to run only the ledger-writing check.

The hybrid label uses a year and sequence alongside the Cargo software version. The `-rc.N` suffix marks candidates. Stable `1.0.0` requires the combined macOS, Linux and Windows checks and an approved synthetic upload, download and restore through real Google Drive. Historical bounty checks apply only to their source revisions.


## y2026.7 SV v0.2.5

- Blocked symlinked and non-directory `tgc_backups` subdirectories inside `My Drive` during `step_4350_backup_to_gdrive` and added `sync_all()` before readback verification.
- Enforced Unix device-ID (`dev()`) filesystem mount boundaries in `scanner::entry_size_bytes` (`3000-COMPUTE-ENTRY-BYTES`).
- Enforced strictly ASCII digit parsing (`parse_ascii_u64`) for `PIC 9` numeric fields in `LedgerRecord::from_fixed_line` and `purge_trash` timestamps, rejecting `+`-prefixed inputs.
- Added `--` end-of-options support to `tgc protect` and `tgc restore`, and added trailing-slash normalization fallback to `Ledger::unprotect`.

## y2026.6 SV v0.2.4

- Hardened `step_0000_load_ledger` and `TGCSWEEP` to fail closed (`RC = 12`) when an existing `ignore.dat` cannot be read or when `.app` owner indexing reports unreadable app-root/plist errors (unless `--force`).
- Preserved existing quarantine 30-day TTLs during `Ledger::reconcile_preserving` when a `~/Library/<category>` fails with `PermissionDenied`, and made `OwnerIndex::owns_path` err toward keeping unreadable vendor directories.
- Escaped C0/C1 control and ANSI/OSC escape sequences across CLI diagnostics (`src/diag.rs`) and status/protect listings (`src/main.rs`).
- Removed the silent `"orphan"` filename fallback in `step_4300_compact_and_drop`, rejected empty/symlinked source archives in `step_4350_backup_to_gdrive`, and normalized trailing-slash and canonical-home queries in `tgc restore`.
- Preserved trailing spaces in fixed-width `ledger.dat` identifiers via `\s` escaping, rejected conflicting `tgc protect --list` flag combinations, drained multi-byte CSI sequences in `tui::read_key`, and moved `launchd` logs out of `/tmp` into `$HOME/Library/Logs/tgc/`.

## y2026.5 SV v0.2.3

- Hardened `TGC-GUARD`, `TGC-SCANNER`, and `TGC-SWEEPER` against symlinked `~/Library`, `~/Library/<category>`, and `~/.tgc_trash` jail bypasses (`step_4200`, `step_4210`, `scan_library`, `purge_trash`).
- Fixed UTF-8 byte-slice panic in `TGC-ROOTS` (`step_1100_walk_app_dir`) and filtered relative `$PATH` directories from owner resolution.
- Fixed case-sensitive `.savedState` / `.binarycookies` suffix stripping in `strip_known_suffixes` / `is_safelisted`.
- Fixed partial-sweep `ledger.dat` desync on `RC = 12` aborts in `step_4000_sweep_expired` and rejected empty/relative `HOME` and empty `TGC_DD_*` env vars.
- Hardened `manifest.dat` and `audit.log` against symlink overwrites and newline line-splitting injection, and prevented dangling/symlink hijacking in `Ledger::load` and `Ledger::reorg`.
- Verified live `My Drive` directory presence in `find_macos_gdrive_mount`, added global `--verbose` / `-v` CLI support, and rejected empty or flag-like `--ledger` / `--rclone-remote` values.

## y2026.4 SV v0.2.2

- Fixed the macOS `lsof +D` open-handle guard (`sweeper::has_open_handles`) to use `-t` PID output, handle macOS exit code `1` with matching stdout PIDs, and fail closed if `lsof` cannot run.
- Converted `guard::dir_size_bytes` to iterative heap traversal with Unix same-filesystem (`dev()`) confinement to eliminate stack-overflow crashes on deeply nested directories.
- Hardened `ledger.dat` and CLI validation: rejected empty/whitespace/control-char `tgc protect` and `tgc restore` queries, clamped fixed-width `PIC 9(10)`/`PIC 9(15)` fields on serialization, capped `ledger.dat`/`ignore.dat` read sizes, and switched `Ledger::save` to symlink rejection + exclusive `O_EXCL` unique temp files.
- Hardened `Info.plist` parsing (`src/roots.rs`): enforced top-level `<dict>` depth tracking, skipped XML comments, fixed `&amp;` double-unescaping order, rejected symlinked/oversized plists, and added `--` before `path` in `/usr/bin/plutil`.
- Hardened the macOS TUI (`src/tui.rs`, `src/tui/library_report.rs`, `src/tui/ledger_reports.rs`) against `panic = "abort"` terminal corruption: removed unchecked map indexing, switched `Frame` math to saturating arithmetic, stripped control/escape characters in `Frame::draw_row`, and used checked `i64::try_from` for timestamps.
- Hardened `sweeper.rs` (dangling-symlink collision checks via `symlink_metadata`, bounded collision index), `main.rs` (ignore empty `TGC_RCLONE_REMOTE`), `cache_preview.rs` (check `~/Library` on macOS), and `scripts/install.sh` (`mktemp` staging + `< 2.88 MB` binary size check).
- Note: `y2026.3 SV v0.2.1` was assigned to the earlier `bounty/daily-2026-12-09` PR branch (`BH-01`..`BH-05`).

## y2026.3 SV v0.2.1

- Hardened `tgc restore` with canonical `~/.tgc_trash` and `~/Library/<category>` jail validation, dangling-symlink rejection, pre-extraction `.tar.gz` member/link allow-listing, and `sync_all()` manifest rewrites.
- Added `--` option terminators for `/usr/bin/tar` and `rclone` plus validation against flag-like `rclone` remotes.
- Sanitized generated archive names for `|` filenames and rejected control-character paths to prevent `manifest.dat` corruption and log injection.
- Normalized trailing slashes and canonical paths in `Ledger::is_protected` so `tgc protect <dir>/` reliably protects matching directories and children.
- Added pre-delete `symlink_metadata` checks in `sweeper` and symlink-target rejection with partial-backup cleanup in Google Drive backup.

## y2026.2 SV v0.2.0

- Added a macOS installer that signs TGC with a stable identity so macOS can retain app-data access approvals across reinstalls.
- Sweep reports why it skipped a candidate, including newly detected app ownership and explicit protection.
- Sweep verifies the contents of backups written through the Google Drive desktop mount and requires the restore manifest to sync before removing the original.
- Added a read-only cache size report and native build and test checks for macOS, Linux, and Windows. The cleanup backend remains macOS-only.
