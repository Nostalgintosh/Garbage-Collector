# The Garbage Collector (`tgc`) — macOS Edition

[![BRIEF: Proprietary-Safe](https://img.shields.io/badge/BRIEF-Proprietary--Safe%20%28No%20Source%20Disclosure%29-2EA44F?style=flat-square)](./BRIEF.md)

**Version:** `y2026.11 SV v0.2.8` · **PROGRAM-ID:** `TGC-MAC`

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
  - `tgc sweep --execute` compacts each expired item into `~/.tgc_trash/<timestamp>_<name>.tar.gz` via native macOS `/usr/bin/tar` (zero extra crates, typically 60%–85% space reduction), runs `STEP4350 (TGC-BACKUP)` ([`src/backup.rs`](src/backup.rs)) to copy the archive and verify its contents through `~/Library/CloudStorage/GoogleDrive-*/My Drive/tgc_backups/` (or `--rclone-remote gdrive:tgc_backups`; aborts with `RC = 12` before deleting if backup fails), and syncs the restore record in `~/.tgc_trash/manifest.dat` before deleting. Verification through the local Google Drive mount confirms the readable copy. Cloud sync is handled by Google Drive for Desktop.
  - `tgc restore <path-or-id>` ([`src/restore.rs`](src/restore.rs) `step_5000_restore_archive` + `step_5100_mark_protected`) extracts the latest matching `.tar.gz` archive back to its exact original path and automatically pins it `[P]` (Protected) in `ledger.dat`.
  - `tgc purge --execute` permanently deletes trash archives older than **7 days** (or immediately with `--force`).
- **COBOL & JCL-Style Rust (`src/jcl.rs`):** Declarative `Job`, `Dd`, `Disp`, `Step`, and `Cond` gates, fixed-width `LedgerRecord` (`ledger.dat`), JCL exit codes (`00` / `04` / `08` / `12`), and tabular `SYSPRINT` summary.

## Platform support

The macOS build supports the full quarantine, sweep, and restore workflow. On Linux and Windows the build supports read-only cache measurements. Cleanup commands are blocked until those platforms have their own ownership and recovery checks.

```text
tgc cache-preview <application-directory>
```

Pass a single directory name. On macOS, TGC looks under `~/Library/Caches`. On Linux it uses an absolute `XDG_CACHE_HOME`, falling back to `~/.cache`. On Windows it measures the `Cache` subdirectory under `%LOCALAPPDATA%/<application-directory>`. The command shows logical file bytes and leaves the ledger untouched. It skips symlinks, Windows reparse points, and nested Unix filesystems.

## Build

```bash
cargo build --release
```

### Install (signed)

```bash
scripts/install.sh
```

Builds, signs with a stable identity (identifier `com.local.tgc`), and installs to `~/.local/bin/tgc`. macOS remembers privacy approvals by code signature; the default ad-hoc signature changes on every rebuild, so an unsigned reinstall re-prompts for access to other apps' data. A self-signed certificate named `tgc Local Code Signing` in the login keychain is enough (Keychain Access → Certificate Assistant → Create a Certificate, type *Code Signing*), or set `TGC_SIGN_IDENTITY`.

## Terminal interface

Type `tgc` in an interactive macOS terminal to open the navy console menu.
Press **1–3** to open a report directly, or use **↑/↓** or **k/j** and
**Enter**. In a report, scroll with **↑/↓** or **k/j**, use **Page Up** and
**Page Down** to skip a page, and press **B** to return. Press **Q** to quit. The frame follows the terminal as it resizes.
Set `NO_COLOR=1` for a monochrome display.

Library Check lists every dangling reference with permissions, link count,
owner and group, modification time, and its full path and TGC status.
`ENTRY B` shows the filesystem metadata size. `EST. B` estimates the
contents, including files under a directory. Ledger Status lists every
tracked entry with the saved estimate and time remaining, plus tracked and
ready totals. Both screens show a combined estimate for identifiers with
multiple entries. Protected Rules includes both ledger pins and ignore-file
rules. Size is unavailable there because the scanner skips protected
entries. Long paths wrap and remain readable in narrow terminals. The
three views leave the ledger and files untouched.
Use explicit subcommands for changes to the ledger, sweep, restore, or purge.
Bare `tgc` with redirected input or output prints the usual CLI help.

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

<p>
  <a href="./BRIEF.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="./licenses/brief-logo-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="./licenses/brief-logo.svg">
      <img alt="BRIEF — Baseline Rights, Intent, and Explanation File" src="./licenses/brief-logo.svg" width="260">
    </picture>
  </a>
</p>

> **SOURCE CODE DISCLOSURE NOTICE:**  
> You **CAN** use, modify, and integrate this code into private or commercial projects **without showing your source code**, as long as you keep the original copyright and license notices.

This project is dual-licensed under **[MIT / Apache-2.0]** (choose the permissive track that fits your use case).

**Before you use this code:**
- **Commercial & internal use:** Permitted under all tracks.
- **Closed-source distribution:** Permitted under **MIT** and **Apache 2.0** (no source code disclosure required).
- **Attribution & notices:** You must retain the original copyright and license notices (and document modified files under Apache 2.0).
- **Warranty:** Provided "as-is" with no liability.

👉 **[Read BRIEF.md](./BRIEF.md)** for the full plain-English compliance breakdown and track comparison before integrating this project.  
⚖️ **Official Legal Texts:** [MIT](./licenses/MIT.txt) | [Apache 2.0](./licenses/APACHE-2.0.txt)
