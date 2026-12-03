# The Garbage Collector (`tgc`) — macOS Edition

[![BRIEF: Multi-Licensed](https://img.shields.io/badge/BRIEF-Multi--Licensed%20%7C%20Choose%20Track-007EC6?style=flat-square)](./BRIEF.md)

**Version:** `y2026.1 SV v0.1.0` · **PROGRAM-ID:** `TGC-MAC`

`tgc` treats the macOS filesystem like Rust's memory model, built with **COBOL division discipline**, a native **JCL-style Rust** batch job engine, **blast-radius circuit breakers**, **zero-crate Google Drive backup gating**, and **reversible `.tar.gz` trash staging**.

> **Warning:** Never enable `tgc sweep --execute` in `launchd` until you have audited at least **30 days** of `tgc check --execute` and `tgc status` output and confirmed zero false positives against your active apps.

## Highlights
- **Zero External Crates:** Pure Rust `std` only (~480 KB stripped release binary; ceiling: 2.88 MB).
- **Nested App & Vendor Indexing:** Recursively scans `/Applications` up to depth 3 (catching suites like `/Applications/Autodesk/maya2027/Maya.app`), indexes vendor names from `CFBundleIdentifier` and vendor folders, and protects Apple/macOS system paths (`com.apple.*`, `group.com.apple.*`, `CloudDocs`, `MobileSync`, `LaunchServices`, `Application Support/tgc`).
- **Circuit Breakers & Safety Locks ([`src/guard.rs`](src/guard.rs) / `TGC-GUARD`):**
  - **Zero-Root Abort (`step_1900_verify_root_floor`, `RC = 12`):** Aborts immediately if fewer than 10 active `.app` bundles are indexed.
  - **Max Sweep Cap (`step_4100_check_sweep_cap`, `RC = 12`):** Refuses to sweep more than **15 items** or **2 GiB** in one run without `--force`, and feeds live reclaimable bytes into `SYSPRINT`.
  - **Open-Handle Guard (`lsof`):** Skips paths with active file handles (`RC = 04`).
  - **Canonical Path Lock (`step_4200_canonical_path_lock`, `RC = 12`):** Rejects symlinks before canonicalization, blocks `tgc`'s own state dir, and asserts strict containment inside `$HOME/Library/` (and `~/.tgc_trash/` for purge).
- **Archive-Before-Purge, Google Drive Backup Gate & Ledger `REORG`:**
  - `STEP3900 (TGC-REORG)` compacts `ledger.dat` before every sweep (dropping ghost entries that no longer exist on disk and deduplicating paths while preserving the earliest `orphaned_epoch`).
  - `tgc sweep --execute` compacts each expired item into `~/.tgc_trash/<timestamp>_<name>.tar.gz` via native macOS `/usr/bin/tar` (zero extra crates, typically 60%–85% space reduction), runs `STEP4350 (TGC-BACKUP)` ([`src/backup.rs`](src/backup.rs)) to copy & byte-verify the archive to `~/Library/CloudStorage/GoogleDrive-*/My Drive/tgc_backups/` (or `--rclone-remote gdrive:tgc_backups`; aborts with `RC = 12` before deleting if backup fails), and appends `<ARCHIVE_FILENAME>|<ORIGINAL_ABS_PATH>` to `~/.tgc_trash/manifest.dat`.
  - `tgc restore <path-or-id>` ([`src/restore.rs`](src/restore.rs) `step_5000_restore_archive` + `step_5100_mark_protected`) extracts the latest matching `.tar.gz` archive back to its exact original path and automatically pins it `[P]` (Protected) in `ledger.dat`.
  - `tgc purge --execute` permanently deletes trash archives older than **7 days** (or immediately with `--force`).
- **COBOL & JCL-Style Rust (`src/jcl.rs`):** Declarative `Job`, `Dd`, `Disp`, `Step`, and `Cond` gates, fixed-width `LedgerRecord` (`ledger.dat`), JCL exit codes (`00` / `04` / `08` / `12`), and tabular `SYSPRINT` summary.

## Build

```bash
cargo build --release
```

## 30-Day Soak Test & Usage

```bash
# 1. Run once daily for 30 days (updates ledger.dat without deleting anything)
tgc check --execute

# 2. Review quarantined [Q] and protected [P] entries, pinning any needed folders
tgc status
tgc protect "~/Library/Application Support/SomeTool"

# 3. Preview expired items (safe --dry-run default)
tgc sweep

# 4. Compact to .tar.gz, back up to Google Drive, and drop expired originals
tgc sweep --execute
# (Or with headless rclone fallback:)
tgc sweep --execute --rclone-remote gdrive:tgc_backups

# 5. Undo a sweep if needed (extracts .tar.gz back + marks [P] Protected)
tgc restore com.example.app

# 6. Permanently erase ~/.tgc_trash/ archives older than 7 days
tgc purge
tgc purge --execute
```

See [SPEC.md](SPEC.md) for the full technical specification.

## License

> **SOURCE CODE DISCLOSURE NOTICE:**
> - **Choose `MIT` or `Apache-2.0`:** You **CAN** use and modify this code **without showing your source code**.
> - **Choose `GPL-3.0`:** You **MUST show your source code** if you modify, change, and distribute this software.

This project is multi-licensed under **[MIT / Apache-2.0 / GPL-3.0]** (choose the track that fits your use case).

**Before you use this code:**
- **Commercial & internal use:** Permitted under all tracks.
- **Closed-source distribution:** Permitted under **MIT** or **Apache 2.0**; prohibited under **GPL v3**.
- **Attribution & notices:** You must retain the original copyright and license notices (and document modified files under Apache 2.0 or GPL v3).
- **Warranty:** Provided "as-is" with no liability.

👉 **[Read BRIEF.md](./BRIEF.md)** for the full plain-English compliance breakdown and track comparison before integrating this project.  
⚖️ **Official Legal Texts:** [MIT](./licenses/MIT.txt) | [Apache 2.0](./licenses/APACHE-2.0.txt) | [GPL v3](./licenses/GPL-3.0.txt)
