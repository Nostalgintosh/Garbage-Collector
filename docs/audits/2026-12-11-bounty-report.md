# Garbage Collector (`tgc`) Security & Reliability Bounty Report — 2026-12-11

**Project:** The Garbage Collector (`tgc` — `y2026.7 SV v0.2.5`)  
**Repository:** `Nostalgintosh/Garbage-Collector`  
**Branch:** `bounty/daily-2026-12-11` (branched from `main` at `a59953a`)  
**License:** `MIT OR Apache-2.0` (see [`BRIEF.md`](../../BRIEF.md) and [`AGENTS.md`](../../AGENTS.md))  
**Test Environment:** Isolated temporary directories only (`std::env::temp_dir()`); zero live `~/Library` or `~/.tgc_trash` entries touched  
**Zero-Crate & Binary-Size Invariants:** Pure Rust `std` only (`Cargo.toml` unchanged zero dependencies); signed release binary verified at **536,976 bytes (~524 KB)**, strictly under 2.88 MB

> **Relation to Prior Bounty Branches:** Because `main` (`a59953a`) has not yet merged the 2026-12-09 and 2026-12-10 bounty branches (`y2026.3 SV v0.2.1` / `BH-01`–`BH-05`, `y2026.4 SV v0.2.2` / `BH2-01`–`BH2-06`, `y2026.5 SV v0.2.3` / `BH3-01`–`BH3-06`, and `y2026.6 SV v0.2.4` / `BH4-01`–`BH4-06`), this pass branches cleanly from `main`, avoids duplicating all prior findings, addresses four new security and reliability defects (`BH5-01`–`BH5-04`), and bumps the project version to `y2026.7 SV v0.2.5`.

---

## Executive Summary

| ID | Severity | Subsystem / JCL Step | Status | Regression Test |
| :--- | :--- | :--- | :--- | :--- |
| **BH5-01** | **High** | `TGC-BACKUP` (`step_4350_backup_to_gdrive`, `src/backup.rs`) | **Fixed & Verified** | `backup::tests::aborts_rc_12_if_tgc_backups_subdir_is_symlink` |
| **BH5-02** | **Medium** | `TGC-SCANNER` (`3000-COMPUTE-ENTRY-BYTES`, `src/scanner.rs`) | **Fixed & Verified** | `scanner::tests::entry_size_bytes_ignores_cross_device_entries_and_symlinks` |
| **BH5-03** | **Low/Medium** | `TGC-LEDGER` / `TGC-SWEEPER` (`src/ledger.rs`, `src/sweeper.rs`) | **Fixed & Verified** | `ledger::tests::rejects_plus_prefixed_pic9_and_unprotects_trailing_slash`, `sweeper::tests::purge_trash_ignores_plus_prefixed_archive_filenames` |
| **BH5-04** | **Low** | `TGC-CLI` / `TGC-LEDGER` (`src/cli.rs`, `src/ledger.rs`) | **Fixed & Verified** | `cli::tests::protect_and_restore_support_double_dash_for_leading_dash_targets`, `ledger::tests::rejects_plus_prefixed_pic9_and_unprotects_trailing_slash` |

---

## Detailed Findings & Fixes (What, Where, Who, Why)

### BH5-01 — Symlinked `My Drive/tgc_backups` Subdirectory Bypasses Google Drive Backup Gate (`TGC-BACKUP`)

- **Severity:** High (`CWE-59`: Improper Link Resolution Before File Access, `CWE-636`: Not Failing Securely)
- **What:**
  - `backup::step_4350_backup_to_gdrive` constructed `dest_dir = gdrive_dir.join("My Drive").join("tgc_backups")` and called `fs::create_dir_all(&dest_dir)` followed by `fs::copy(archive_path, &dest_file)` without verifying `dest_dir` via `fs::symlink_metadata` and without calling `sync_all()` on the copied destination before byte-for-byte verification.
  - If `My Drive/tgc_backups` was replaced with a symlink pointing outside Google Drive (e.g., to a local scratch folder or `/tmp`), `fs::create_dir_all` followed the symlink, `fs::copy` wrote the archive locally outside Google Drive, `archives_match` read back the local copy and succeeded, and `step_4300_compact_and_drop` permanently deleted the original `~/Library` folder without an off-host Google Drive backup.
  - **Minimal reproduction:** Create a symlink `GoogleDrive-example/My Drive/tgc_backups -> <outside_trap>` in `std::env::temp_dir()` and call `step_4350_backup_to_gdrive`. Previously, it returned `Ok(())` and wrote the backup into `<outside_trap>`.
  - **Fix applied:** Checked `fs::symlink_metadata(&dest_dir)` before `create_dir_all` (aborting with `RC_SEVERE` if `dest_dir` is a symlink or non-directory) and called `sync_all()` on the copied destination file before `archives_match`.
- **Where:**
  - [`src/backup.rs`](../../src/backup.rs#L41-L82) — `step_4350_backup_to_gdrive` (`STEP 4350`, `TGC-BACKUP`).
- **Who:**
  - **Affected users/threat model:** macOS users relying on `step_4350_backup_to_gdrive` as the hard pre-deletion safety gate when a `My Drive/tgc_backups` symlink exists.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0` per [`AGENTS.md`](../../AGENTS.md) and [`BRIEF.md`](../../BRIEF.md).
- **Why:**
  - `TGC-BACKUP` is the final mandatory safety gate before `step_4300_compact_and_drop` deletes an original directory. Allowing a symlinked `tgc_backups` folder to divert the copy outside Google Drive defeats the backup invariant while reporting success.

---

### BH5-02 — Cross-Mount Filesystem Traversal in `TGC-SCANNER` (`3000-COMPUTE-ENTRY-BYTES`)

- **Severity:** Medium (`CWE-400`: Uncontrolled Resource Consumption)
- **What:**
  - `scanner::entry_size_bytes` (`3000-COMPUTE-ENTRY-BYTES`) recursively walked subdirectories inside `~/Library/<category>/<entry>` (up to depth 16) without checking Unix device IDs (`meta.dev() == root_dev`), unlike `cache_preview::measure`.
  - If an external DMG, sparsebundle, or network share is mounted inside a scanned `~/Library` subdirectory, `scan_library` traverses across the mount point, stalling scans or inflating `reclaimable_bytes` with external volume contents.
  - **Minimal reproduction:** Invoke `entry_size_bytes_bounded` with a simulated foreign `root_dev` (`meta.dev().wrapping_add(1)`). Previously, it walked the directory and returned its bytes instead of stopping at the mount boundary.
  - **Fix applied:** Passed the entry's `root_meta` into `entry_size_bytes` / `entry_size_bytes_bounded` and returned `0` whenever `meta.dev() != root_dev` on Unix.
- **Where:**
  - [`src/scanner.rs`](../../src/scanner.rs#L124) (`scan_library`), [`src/scanner.rs`](../../src/scanner.rs#L262-L342) (`entry_size_bytes`, `entry_size_bytes_bounded`).
- **Who:**
  - **Affected users/threat model:** macOS users with disk images or external/network volumes mounted beneath `~/Library/`.
  - **Provenance:** Original pure-Rust `std` fix; zero external crates added.
- **Why:**
  - Enforcing single-device traversal prevents `tgc check` and `tgc status` from crossing mount boundaries or reporting unrelated volume sizes as reclaimable `~/Library` space.

---

### BH5-03 — Non-Digit `+` Prefix Accepted in `TGC-LEDGER` `PIC 9` Fields & `TGC-SWEEPER` `purge_trash` Timestamps

- **Severity:** Low/Medium (`CWE-20`: Improper Input Validation)
- **What:**
  - Rust's `str::parse::<u64>()` accepts a leading `'+'` sign (e.g. `"+000001000".parse::<u64>() == Ok(1000)`).
  - `LedgerRecord::from_fixed_line` accepted `'+'`-prefixed `PIC 9(10)` / `PIC 9(15)` columns instead of rejecting non-digit corruption, and `sweeper::purge_trash` parsed `+0_important.tar.gz` or `+1000/` as valid epoch timestamps (`0` or `1000`) eligible for permanent deletion.
  - **Minimal reproduction:** Parse a ledger line containing `+000001000` in `orphaned_epoch` and run `purge_trash` on a trash directory containing `+0_important.tar.gz`.
  - **Fix applied:** Added `ledger::parse_ascii_u64` requiring `!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())` before `parse::<u64>()`, and applied it across `LedgerRecord::from_fixed_line` and `sweeper::purge_trash`.
- **Where:**
  - [`src/ledger.rs`](../../src/ledger.rs#L207-L225) (`LedgerRecord::from_fixed_line`), [`src/ledger.rs`](../../src/ledger.rs#L555-L561) (`parse_ascii_u64`).
  - [`src/sweeper.rs`](../../src/sweeper.rs#L489-L550) (`purge_trash`).
- **Who:**
  - **Affected users/threat model:** Users with tampered/corrupted `ledger.dat` lines or non-standard filenames in `~/.tgc_trash/`.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0`.
- **Why:**
  - COBOL `PIC 9` fields and epoch filename prefixes are strictly unsigned ASCII digits; rejecting leading `'+'` ensures strict schema enforcement and avoids treating arbitrary `+`-prefixed filenames as expired trash archives.

---

### BH5-04 — Missing `--` End-of-Options Support in `TGC-CLI` `protect` / `restore` & Unnormalized `protect --remove` Matching

- **Severity:** Low (`CWE-88`: Improper Neutralization of Argument Delimiters, Usability/Safety Consistency)
- **What:**
  1. `cli::parse_protect` and `cli::parse_restore` treated any argument starting with `'-'` as an unexpected flag without honoring the standard POSIX `--` end-of-options delimiter, making it impossible to run `tgc protect -- -name` or `tgc restore -- -name`.
  2. `Ledger::unprotect` matched only exact HashMap/BTreeMap keys, so `tgc protect ~/Library/Caches/Foo/` followed by `tgc protect --remove ~/Library/Caches/Foo` (without the trailing slash) failed to unpin the rule.
  - **Minimal reproduction:** Invoke `cli::parse_args(&["protect", "--", "-leading-dash"])`, `cli::parse_args(&["restore", "--", "-leading-dash"])`, and `ledger.protect("~/Library/Caches/com.example.foo/", ...)` followed by `ledger.unprotect("~/Library/Caches/com.example.foo")`.
  - **Fix applied:** Added `--` end-of-options tracking to `parse_protect` and `parse_restore`, and added a trailing-slash normalized lookup fallback in `Ledger::unprotect`.
- **Where:**
  - [`src/cli.rs`](../../src/cli.rs#L293-L386) (`parse_protect`, `parse_restore`).
  - [`src/ledger.rs`](../../src/ledger.rs#L450-L465) (`Ledger::unprotect`).
- **Who:**
  - **Affected users/threat model:** CLI users targeting leading-dash names or removing rules added via shell tab-completion.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Standard `--` support lets users protect or restore leading-dash identifiers cleanly without flag parsing collisions, and trailing-slash normalization keeps `protect` and `protect --remove` symmetric.

---

## Verification Summary

- `cargo check --all-targets`: **0 errors, 0 warnings**.
- `cargo test`: **43 unit tests passed, 0 failed** + **1 integration test (`tests/cache_preview.rs`) passed, 0 failed**.
- **Zero-crate invariant:** Verified [`Cargo.toml`](../../Cargo.toml) declares zero external crates (pure Rust `std` only).
- **Signed macOS install (`/Users/nostalgintosh/Developer/tgc/scripts/install.sh`):**
  - Built stripped release binary (`target/release/tgc`: ~510 KB; signed `~/.local/bin/tgc`: **536,976 bytes** / ~524 KB — strictly under the 2.88 MB ceiling).
  - Signed with identifier `com.local.tgc` (`certificate leaf = H"c822d9875f3e5cde006a810a9398be11977c40ad"`), verified with `codesign --verify --strict`.
  - Confirmed `~/.local/bin/tgc --version` outputs: `tgc y2026.7 SV v0.2.5 (PROGRAM-ID: TGC-MAC)`.
- **License & Provenance Review (`AGENTS.md` & `BRIEF.md`):** Verified [`BRIEF.md`](../../BRIEF.md) updated for `y2026.7 SV v0.2.5`, all changes are original pure-Rust `std` code, no third-party code or copyleft material was introduced, and `MIT OR Apache-2.0` licensing is preserved.
