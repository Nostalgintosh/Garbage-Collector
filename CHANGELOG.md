# The Garbage Collector changelog

## y2026.5 SV v0.2.3

- Hardened `TGC-GUARD`, `TGC-SCANNER`, and `TGC-SWEEPER` against symlinked `~/Library`, `~/Library/<category>`, and `~/.tgc_trash` jail bypasses (`step_4200`, `step_4210`, `scan_library`, `purge_trash`).
- Fixed UTF-8 byte-slice panic in `TGC-ROOTS` (`step_1100_walk_app_dir`) and filtered relative `$PATH` directories from owner resolution.
- Fixed case-sensitive `.savedState` / `.binarycookies` suffix stripping in `strip_known_suffixes` / `is_safelisted`.
- Fixed partial-sweep `ledger.dat` desync on `RC = 12` aborts in `step_4000_sweep_expired` and rejected empty/relative `HOME` and empty `TGC_DD_*` env vars.
- Hardened `manifest.dat` and `audit.log` against symlink overwrites and newline line-splitting injection, and prevented dangling/symlink hijacking in `Ledger::load` and `Ledger::reorg`.
- Verified live `My Drive` directory presence in `find_macos_gdrive_mount`, added global `--verbose` / `-v` CLI support, and rejected empty or flag-like `--ledger` / `--rclone-remote` values.

## y2026.2 SV v0.2.0

- Added a macOS installer that signs TGC with a stable identity so macOS can retain app-data access approvals across reinstalls.
- Sweep reports why it skipped a candidate, including newly detected app ownership and explicit protection.
- Sweep verifies the contents of backups written through the Google Drive desktop mount and requires the restore manifest to sync before removing the original.
- Added a read-only cache size report and native build and test checks for macOS, Linux, and Windows. The cleanup backend remains macOS-only.
