# Garbage Collector (`tgc`) Security & Reliability Bounty Report — 2026-12-10 (Pass 2)

**Project:** The Garbage Collector (`tgc` — `y2026.6 SV v0.2.4`)  
**Repository:** `Nostalgintosh/Garbage-Collector`  
**Branch:** `bounty/daily-2026-12-10-2` (branched from `main` at `a59953a`)  
**License:** `MIT OR Apache-2.0` (see [`BRIEF.md`](../../BRIEF.md) and [`AGENTS.md`](../../AGENTS.md))  
**Test Environment:** Isolated temporary directories only (`std::env::temp_dir()`); zero live `~/Library` or `~/.tgc_trash` entries touched  
**Zero-Crate & Binary-Size Invariants:** Pure Rust `std` only (`Cargo.toml` unchanged zero dependencies); signed release binary verified at **536,976 bytes (~524 KB)**, strictly under 2.88 MB

> **Relation to Prior Bounty Branches (`bounty/daily-2026-12-09`, `bounty/daily-2026-12-09-2`, `bounty/daily-2026-12-10`):** Because `main` (`a59953a`) has not yet merged the three earlier bounty branches (`y2026.3 SV v0.2.1` / `BH-01`–`BH-05`, `y2026.4 SV v0.2.2` / `BH2-01`–`BH2-06`, and `y2026.5 SV v0.2.3` / `BH3-01`–`BH3-06`), this pass starts cleanly from `main`, avoids duplicating all prior findings, addresses six newly discovered security and reliability defects (`BH4-01`–`BH4-06`), and bumps the project version to `y2026.6 SV v0.2.4`.

---

## Executive Summary

| ID | Severity | Subsystem / JCL Step | Status | Regression Test |
| :--- | :--- | :--- | :--- | :--- |
| **BH4-01** | **Critical** | `TGC-MAC` (`STEP0000`, `STEP1900`), `TGC-ROOTS` (`src/main.rs`, `src/roots.rs`) | **Fixed & Verified** | `tests::unreadable_ignore_file_aborts_rc_12_and_blocks_sweep` |
| **BH4-02** | **High** | `TGC-SCANNER`, `TGC-LEDGER`, `TGC-ROOTS` (`src/scanner.rs`, `src/ledger.rs`, `src/roots.rs`, `src/main.rs`) | **Fixed & Verified** | `ledger::tests::trailing_space_identifier_roundtrips_and_skipped_categories_preserve_ttl`, `scanner::tests::scan_library_records_unreadable_category_in_skipped_categories`, `roots::tests::vendor_folder_owned_only_by_a_specific_installed_child` |
| **BH4-03** | **High** | `TGC-DIAG`, `TGC-MAC` (`src/diag.rs`, `src/main.rs`) | **Fixed & Verified** | `diag::tests::render_escapes_terminal_control_and_ansi_sequences` |
| **BH4-04** | **High** | `TGC-SWEEPER`, `TGC-RESTORE`, `TGC-BACKUP` (`src/sweeper.rs`, `src/restore.rs`, `src/backup.rs`) | **Fixed & Verified** | `sweeper::tests::compact_rejects_missing_or_non_utf8_filename_without_orphan_fallback`, `restore::tests::restores_latest_matching_archive_and_pins_protected_in_ledger`, `backup::tests::rejects_empty_and_symlinked_source_archives` |
| **BH4-05** | **Medium** | `TGC-LEDGER`, `TGC-CLI`, `TGC-TUI` (`src/ledger.rs`, `src/cli.rs`, `src/tui.rs`) | **Fixed & Verified** | `ledger::tests::trailing_space_identifier_roundtrips_and_skipped_categories_preserve_ttl`, `cli::tests::protect_requires_target_or_list`, `tui::tests::read_key_drains_parameterized_csi_sequences_without_leaking_digits` |
| **BH4-06** | **Medium** | `launchd/com.local.tgc.plist` + Concurrent `ledger.dat` Locking | **Hardened + Patch Recommendation** | `/usr/bin/plutil -lint launchd/com.local.tgc.plist` + `flock(2)` design below |

---

## Detailed Findings & Fixes (What, Where, Who, Why)

### BH4-01 — Fail-Open `ignore.dat` Load (`RC = 08`) & Incomplete `.app` Owner Index Allow `tgc sweep --execute` to Delete Protected/Owned Data

- **Severity:** Critical (`CWE-636`: Not Failing Securely / Fail Open, OWASP A04: Insecure Design)
- **What:**
  1. When `FD IGNORE-FILE` (`~/Library/Application Support/tgc/ignore.dat`) exists on disk but fails to load (e.g., `PermissionDenied`, invalid UTF-8, or I/O error), `step_0000_load_ledger` emitted a warning and returned `RC_PARTIAL_ERR (08)`. Because `STEP2000`, `STEP3000`, and `STEP4000 (TGC-SWEEP)` all gate on `Cond::MaxRcLt(RC_SEVERE_ERR)` (`08 < 12`), `tgc check --execute` and `tgc sweep --execute` proceeded with an **empty `external_ignores` set**, quarantining and deleting folders explicitly protected in `ignore.dat`!
  2. Similarly, during `submit_sweep_job`, if `STEP1000 (TGC-ROOTS)` encountered permission/read errors on `.app` root directories or `Info.plist` files (`RC_PARTIAL_ERR`), `STEP4000 (TGC-SWEEP --execute)` still executed deletions using an incomplete owner index.
  - **Minimal reproduction:** Place invalid UTF-8 bytes (or `chmod 000`) on `ignore.dat` in an isolated temp home, populate an expired quarantined entry in `ledger.dat`, and invoke `submit_sweep_job(..., execute = true, ...)`. Previously, `STEP0000` returned `08` and `STEP4000` swept and deleted the target.
  - **Fix applied:**
    1. Updated `step_0000_load_ledger` to fail closed with `Diagnostic::error` (`E0102`) and `RC_SEVERE_ERR (12)` whenever an existing `ignore.dat` cannot be read, halting all downstream JCL steps (`COND`).
    2. Added `OwnerIndex::app_root_errors` in `src/roots.rs` (incremented on unreadable `.app` roots or `Info.plist` errors) and gated `STEP1900 (TGC-GUARD)` during `submit_sweep_job` to abort with `RC_SEVERE_ERR (12)` (`E0109`) when `execute && !force && app_root_errors > 0`.
- **Where:**
  - [`src/main.rs`](../../src/main.rs#L334-L360) (`submit_sweep_job` / `STEP1900`), [`src/main.rs`](../../src/main.rs#L483-L510) (`step_0000_load_ledger` / `STEP0000`).
  - [`src/roots.rs`](../../src/roots.rs#L59-L63), [`src/roots.rs`](../../src/roots.rs#L155-L161), [`src/roots.rs`](../../src/roots.rs#L241-L246) (`OwnerIndex::app_root_errors`).
- **Who:**
  - **Affected users/threat model:** Any macOS user relying on `ignore.dat` for permanent exclusions or running `tgc sweep --execute` when TCC/permissions temporarily block reading an app bundle or `ignore.dat`.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0` per [`AGENTS.md`](../../AGENTS.md) and [`BRIEF.md`](../../BRIEF.md).
- **Why:**
  - `ignore.dat` is an explicit user safety boundary; silently continuing with zero ignore rules when the file cannot be read directly violates `tgc`'s fail-closed design and causes irreversible data loss if `--no-backup` is set or backup is later purged.

---

### BH4-02 — Transient `PermissionDenied` in `TGC-SCANNER` Wipes Out 30-Day Quarantine TTLs & Unreadable Vendor Folders Falsely Marked Dangling

- **Severity:** High (`CWE-755`: Improper Handling of Exceptional Conditions, `CWE-636`: Fail Open)
- **What:**
  1. When `scanner::scan_library` received `ErrorKind::PermissionDenied` on a `~/Library/<category>` directory (common on macOS under TCC for `~/Library/Containers` or `~/Library/Caches`), it skipped that category without notifying `Ledger::reconcile`. `reconcile` then saw every previously quarantined entry in that category as absent from `seen_now`, marked them "resurrected", and permanently deleted them from `ledger.dat`—resetting accumulated 30-day quarantine timers back to Day 0.
  2. In `roots::OwnerIndex::owns_path`, when `fs::read_dir(path)` returned `PermissionDenied` on a vendor folder (e.g. `~/Library/Application Support/Vendor`), it returned `false` (unowned/dangling) instead of erring toward keeping (`true`), falsely quarantining unreadable folders.
  - **Minimal reproduction:** `chmod 000` a temp `Library/Containers` category or `LockedVendor` folder; verify `scan_library` skips it and `reconcile` previously evicted entries under `Containers`, while `owns_path(&locked)` returned `false`.
  - **Fix applied:** Recorded unreadable category paths in `ScanSummary::skipped_categories`, added `Ledger::reconcile_preserving` (called by `reconcile_check`) to retain quarantined entries under skipped categories instead of marking them resurrected, and updated `OwnerIndex::owns_path` to return `true` on `ErrorKind::PermissionDenied`.
- **Where:**
  - [`src/scanner.rs`](../../src/scanner.rs#L53-L82) (`ScanSummary::skipped_categories`, `scan_library`).
  - [`src/ledger.rs`](../../src/ledger.rs#L508-L553) (`Ledger::reconcile_preserving`).
  - [`src/main.rs`](../../src/main.rs#L560-L579) (`reconcile_check`).
  - [`src/roots.rs`](../../src/roots.rs#L319-L343) (`OwnerIndex::owns_path`).
- **Who:**
  - **Affected users/threat model:** macOS users running `tgc check --execute` under `launchd` or without Full Disk Access, or with TCC-protected vendor directories.
  - **Provenance:** Original pure-Rust `std` fix; zero external crates added.
- **Why:**
  - An unreadable directory means unknown state—neither "resurrected" nor "unowned". Preserving existing quarantine timers on unreadable categories and failing safe on unreadable vendor folders prevents both false-positive quarantine and silent TTL resets.

---

### BH4-03 — Terminal Escape Sequence Injection / Diagnostic Spoofing in CLI `TGC-DIAG` & `TGC-MAC` Output

- **Severity:** High (`CWE-150`: Improper Neutralization of Escape, Meta, or Control Sequences, `CWE-117`: Improper Output Neutralization for Logs)
- **What:**
  - Unlike `TGC-TUI`, the CLI diagnostic renderer (`src/diag.rs`) and direct `println!` loops in `src/main.rs` emitted raw, unescaped filesystem paths, bundle identifiers, and `ignore.dat` lines directly to `stdout`/`stderr`.
  - A crafted directory in `~/Library/Caches/` containing ANSI CSI/OSC sequences (e.g. `\x1b[1A\x1b[2K`, `\x1b]52;c;...\x07`, `\r`, or 8-bit CSI `\u{009b}`) injected raw escape sequences into the user's terminal during `tgc check`, `tgc status`, `tgc sweep`, and `tgc protect --list`—even under `--no-color`—allowing visual erasure or spoofing of dry-run audit output!
  - **Fix applied:** Added `diag::sanitize_terminal_text` (escaping all C0 and C1 control characters via `char::escape_default()`) and applied it across `Printer::render`, `Printer::status`, `Printer::status_warn`, and the direct `println!` path/identifier outputs in `step_5000_report_status` and `step_6000_manage_protect`.
- **Where:**
  - [`src/diag.rs`](../../src/diag.rs#L134-L216) (`Printer::status`, `status_warn`, `render`), [`src/diag.rs`](../../src/diag.rs#L361-L375) (`sanitize_terminal_text`).
  - [`src/main.rs`](../../src/main.rs#L964-L1005) (`step_5000_report_status`), [`src/main.rs`](../../src/main.rs#L1035-L1045) (`step_6000_manage_protect`).
- **Who:**
  - **Affected users/threat model:** macOS CLI users reviewing `tgc check`, `tgc status`, `tgc sweep`, or `tgc protect --list` output in a terminal emulator when untrusted apps or archives write filenames with control characters.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Operators rely on dry-run output during the mandatory 30-day soak test to audit what will be deleted. Neutralizing all C0/C1 control sequences prevents terminal hijacking and diagnostic spoofing without altering safe printable UTF-8 output.

---

### BH4-04 — Silent Wrong-Target Compaction Fallback (`"orphan"`), Empty/Symlinked Source Archive Backup, & `tgc restore` Trailing-Slash / Canonical-Home Lookup Failure

- **Severity:** High (`CWE-703`: Improper Check or Handling of Exceptional Conditions, `CWE-59`: Symlink Following)
- **What:**
  1. `sweeper::step_4300_compact_and_drop` used `locked_target.file_name().and_then(|n| n.to_str()).unwrap_or("orphan")`. If `file_name()` was missing or non-UTF-8, `/usr/bin/tar -C parent_dir orphan` could archive an unrelated sibling directory literally named `orphan` (succeeding!) and then permanently delete `locked_target` without ever backing it up!
  2. `restore::step_5000_restore_archive` did not strip trailing `/` characters (from shell tab-completion like `tgc restore ~/Library/Caches/com.example.oldapp/`) and did not match against the canonicalized `home_dir` path stored in `manifest.dat` (breaking `tgc restore ~/...` whenever `$HOME` has a symlinked ancestor like `/var` or `/Users -> /Volumes/...`).
  3. `backup::step_4350_backup_to_gdrive` called `fs::metadata(archive_path)` (following symlinks and accepting 0-byte files) instead of `fs::symlink_metadata` requiring a non-empty regular file.
  - **Fix applied:** Replaced `.unwrap_or("orphan")` with `.ok_or(guard::RC_SEVERE)?` plus empty/`.`/`..` validation in `src/sweeper.rs`; trimmed trailing slashes and checked both logical and canonical `home_dir` expansions in `src/restore.rs`; switched `step_4350_backup_to_gdrive` to `symlink_metadata` requiring `!is_symlink() && is_file() && len() > 0`.
- **Where:**
  - [`src/sweeper.rs`](../../src/sweeper.rs#L99-L114) (`step_4300_compact_and_drop`).
  - [`src/restore.rs`](../../src/restore.rs#L64-L98) (`step_5000_restore_archive`).
  - [`src/backup.rs`](../../src/backup.rs#L46-L54) (`step_4350_backup_to_gdrive`).
- **Who:**
  - **Affected users/threat model:** Users executing sweeps against unusual filenames or restoring trashed directories via tab-completed `~/Library/.../` paths on symlinked home directories.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Falling back to a hardcoded filename `"orphan"` when archiving before deletion risks silent permanent data loss; normalizing restore queries ensures emergency recovery works reliably with standard shell completion.

---

### BH4-05 — `TGC-LEDGER` Trailing-Space Identifier Corruption, `TGC-CLI` Conflicting `protect --list` Silent No-Op, & `TGC-TUI` Parameterized CSI Digit Leak

- **Severity:** Medium (`CWE-20`: Improper Input Validation, `CWE-116`: Improper Encoding or Escaping of Output)
- **What:**
  1. `LedgerRecord::from_fixed_line` called `fixed_head[40..].trim_end()` to strip fixed-width `PIC X(64)` padding, permanently stripping legitimate trailing spaces from `identifier` (e.g. `"App "` became `"App"` on reload, breaking `tgc protect --remove "App "` and exact matching).
  2. `cli::parse_protect` accepted `--list` combined with `<target>` or `--remove` (e.g., `tgc protect --list com.important.app`), silently printing the list and returning `RC = 00` without protecting `com.important.app`.
  3. `tui::read_key` consumed only one byte after `\x1b[` for unrecognized CSI sequences, so pressing Alt+Up (`\x1b[1;3A`) or Shift+PageUp (`\x1b[5;2~`) leaked ASCII digits `3` or `2` into subsequent `read_key` calls—triggering `Key::Choose(2)` / `Key::Choose(1)` and unexpectedly launching menu actions.
  - **Fix applied:** Added `escape_identifier` in `src/ledger.rs` to escape trailing spaces as `\s` (decoded via `Some('s') => ' '` in `unescape_field`, 100% backward-compatible with existing `ledger.dat` files); rejected `--list` combined with `--remove` or `<target>` in `cli::parse_protect`; updated `tui::read_key` to drain full CSI sequences (`0x20..=0x3F` through final `0x40..=0x7E`, bounded to 16 bytes).
- **Where:**
  - [`src/ledger.rs`](../../src/ledger.rs#L155-L164), [`src/ledger.rs`](../../src/ledger.rs#L589-L626) (`escape_identifier`, `unescape_field`).
  - [`src/cli.rs`](../../src/cli.rs#L321-L333) (`parse_protect`).
  - [`src/tui.rs`](../../src/tui.rs#L351-L382) (`read_key`).
- **Who:**
  - **Affected users/threat model:** Users protecting targets with trailing spaces, passing conflicting CLI flags, or pressing modified function/arrow keys inside the interactive TUI.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Lossless round-tripping of identifiers, explicit rejection of contradictory flags, and proper CSI framing prevent silent misconfiguration and spurious TUI navigation.

---

### BH4-06 — Predictable World-Writable `/tmp` Logs in `launchd/com.local.tgc.plist` & Concurrent `ledger.dat` Lock Patch Recommendation

- **Severity:** Medium (`CWE-377`: Insecure Temporary File, `CWE-59`: Symlink Following, `CWE-362`: Concurrent Execution Using Shared Resource)
- **What:**
  1. **Fixed now:** [`launchd/com.local.tgc.plist`](../../launchd/com.local.tgc.plist) wrote stdout/stderr to `/tmp/com.local.tgc.stdout.log` and `/tmp/com.local.tgc.stderr.log` inside world-writable `/tmp`, exposing `~/Library` scan output to other local users and creating a symlink-clobber risk if pre-created in `/tmp`. Updated `ProgramArguments` to set `umask 077`, verify `$HOME/Library/Logs/tgc` and its log files are not symlinks, and redirect output privately into `$HOME/Library/Logs/tgc/tgc.{stdout,stderr}.log`, removing the `/tmp` keys. Validated with `/usr/bin/plutil -lint`.
  2. **Deferred Architectural Patch Recommendation (requires `unsafe` POSIX `flock(2)` FFI — left for maintainer review):**
     - **Problem:** Concurrent invocations (e.g., hourly `launchd` `tgc check --execute` overlapping an interactive `tgc protect` or `tgc sweep --execute`) perform unsynchronized read-modify-write cycles on `ledger.dat`. A slower `check --execute` can overwrite and silently erase a `[P]` protection rule added mid-scan by `tgc protect`.
     - **Recommended zero-crate design:**
       1. Add a small audited `#[cfg(unix)]` `LedgerLock` RAII guard in `src/ledger.rs` declaring `extern "C" { fn flock(fd: c_int, operation: c_int) -> c_int; }` (`LOCK_EX = 2`, `LOCK_NB = 4` on Darwin/Linux).
       2. Before any mutating job (`check --execute`, `sweep --execute`, `protect`, `restore`, `purge --execute`), open `~/Library/Application Support/tgc/.tgc.lock` (rejecting symlinks via `symlink_metadata`) and acquire `flock(file.as_raw_fd(), LOCK_EX | LOCK_NB)`.
       3. If `EWOULDBLOCK`, abort cleanly with `RC = 12` and a diagnostic (`another tgc mutating job is already running`); hold the open `File` in `JobState` until the job exits so the kernel automatically releases the lock even on `SIGKILL` or `panic = "abort"`.
- **Where:**
  - [`launchd/com.local.tgc.plist`](../../launchd/com.local.tgc.plist#L8-L30) (fixed).
  - [`src/ledger.rs`](../../src/ledger.rs) & [`src/main.rs`](../../src/main.rs) (recommended `LedgerLock` integration point).
- **Who:**
  - **Affected users/maintainers:** Multi-user macOS hosts and users running hourly `launchd` checks alongside manual `tgc protect` / `tgc sweep` commands.
  - **Provenance:** Original plist hardening and pure-Rust FFI design recommendation; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Moving scheduled logs into a `0700`/`umask 077` user log directory eliminates `/tmp` symlink and information-disclosure exposure immediately, while kernel-managed `flock(2)` prevents lost `[P]` updates under concurrent execution without leaving stale lockfiles after crashes.

---

## Verification Summary

- `cargo check --all-targets`: **0 errors, 0 warnings**.
- `cargo test`: **45 unit tests passed, 0 failed** + **1 integration test (`tests/cache_preview.rs`) passed, 0 failed**.
- `/usr/bin/plutil -lint launchd/com.local.tgc.plist`: **OK**.
- **Zero-crate invariant:** Verified [`Cargo.toml`](../../Cargo.toml) declares zero external crates (pure Rust `std` only).
- **Signed macOS install (`/Users/nostalgintosh/Developer/tgc/scripts/install.sh`):**
  - Built stripped release binary (`target/release/tgc`: ~510 KB; signed `~/.local/bin/tgc`: **536,976 bytes** / ~524 KB — strictly under the 2.88 MB ceiling).
  - Signed with identifier `com.local.tgc` (`certificate leaf = H"c822d9875f3e5cde006a810a9398be11977c40ad"`), verified with `codesign --verify --strict`.
  - Confirmed `~/.local/bin/tgc --version` outputs: `tgc y2026.6 SV v0.2.4 (PROGRAM-ID: TGC-MAC)`.
- **License & Provenance Review (`AGENTS.md` & `BRIEF.md`):** Verified [`BRIEF.md`](../../BRIEF.md) updated for `y2026.6 SV v0.2.4`, all changes are original pure-Rust `std` code and plist configuration, no third-party code or copyleft material was introduced, and `MIT OR Apache-2.0` licensing is preserved.
