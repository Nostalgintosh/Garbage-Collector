# The Garbage Collector changelog

## y2026.7 SV v0.2.5

- Blocked symlinked and non-directory `tgc_backups` subdirectories inside `My Drive` during `step_4350_backup_to_gdrive` and added `sync_all()` before readback verification.
- Enforced Unix device-ID (`dev()`) filesystem mount boundaries in `scanner::entry_size_bytes` (`3000-COMPUTE-ENTRY-BYTES`).
- Enforced strictly ASCII digit parsing (`parse_ascii_u64`) for `PIC 9` numeric fields in `LedgerRecord::from_fixed_line` and `purge_trash` timestamps, rejecting `+`-prefixed inputs.
- Added `--` end-of-options support to `tgc protect` and `tgc restore`, and added trailing-slash normalization fallback to `Ledger::unprotect`.

## y2026.2 SV v0.2.0

- Added a macOS installer that signs TGC with a stable identity so macOS can retain app-data access approvals across reinstalls.
- Sweep reports why it skipped a candidate, including newly detected app ownership and explicit protection.
- Sweep verifies the contents of backups written through the Google Drive desktop mount and requires the restore manifest to sync before removing the original.
- Added a read-only cache size report and native build and test checks for macOS, Linux, and Windows. The cleanup backend remains macOS-only.
