# The Garbage Collector changelog

## y2026.8 SV v0.2.6

- Enforced private `0700` directory and `0600` file permissions on `~/.tgc_trash`, `.tar.gz` archives, `manifest.dat`, `ledger.dat`, `audit.log`, and `~/Library/Application Support/tgc`.
- Fixed `create_dir_all("")` `ENOENT` aborts when saving `ledger.dat` or `audit.log` to bare relative filenames (e.g. `--ledger myledger.dat`).
- Truncated long archive stem filenames safely on UTF-8 boundaries in `step_4300_compact_and_drop` so `archive_name` stays within macOS APFS 255-byte `NAME_MAX`.
- Prevented `tgc check --execute` from writing false-positive quarantines to `ledger.dat` when application root directories fail with `PermissionDenied` (`app_dir_errors > 0`).

## y2026.2 SV v0.2.0

- Added a macOS installer that signs TGC with a stable identity so macOS can retain app-data access approvals across reinstalls.
- Sweep reports why it skipped a candidate, including newly detected app ownership and explicit protection.
- Sweep verifies the contents of backups written through the Google Drive desktop mount and requires the restore manifest to sync before removing the original.
- Added a read-only cache size report and native build and test checks for macOS, Linux, and Windows. The cleanup backend remains macOS-only.
