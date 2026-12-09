# The Garbage Collector changelog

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
