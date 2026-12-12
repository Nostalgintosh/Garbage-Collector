# Garbage Collector (`tgc`) Security & Reliability Bounty Report — 2026-12-12

**Project:** The Garbage Collector (`tgc` — `y2026.8 SV v0.2.6`)  
**Repository:** `Nostalgintosh/Garbage-Collector`  
**Branch:** `bounty/daily-2026-12-12` (branched from `main` at `a59953a`)  
**License:** `MIT OR Apache-2.0` (see [`BRIEF.md`](../../BRIEF.md) and [`AGENTS.md`](../../AGENTS.md))  
**Test Environment:** Isolated temporary directories only (`std::env::temp_dir()`); zero live `~/Library` or `~/.tgc_trash` entries touched  
**Zero-Crate & Binary-Size Invariants:** Pure Rust `std` only (`Cargo.toml` unchanged zero dependencies); signed release binary verified at **537,024 bytes (~524 KB)**, strictly under 2.88 MB

> **Relation to Prior Bounty Branches & RC Branch:** `main` (`a59953a`) has not yet merged the 2026-12-09–2026-12-11 bounty branches (`y2026.3`–`y2026.7`) or the release-candidate branch `codex/tgc-release-candidate` (`y2026.9 SV v1.0.0-rc.2`). This pass branches cleanly from `main`, avoids duplicating all prior findings (`BH-01`–`BH5-04`), resolves four newly uncovered security and reliability defects (`BH6-01`–`BH6-04`), and bumps the project version to `y2026.8 SV v0.2.6`.

---

## Executive Summary

| ID | Severity | Subsystem / JCL Step | Status | Regression Test |
| :--- | :--- | :--- | :--- | :--- |
| **BH6-01** | **High** | `TGC-SWEEPER`, `TGC-LEDGER`, `TGC-RESTORE` (`src/sweeper.rs`, `src/ledger.rs`, `src/restore.rs`) | **Fixed & Verified** | `ledger::tests::save_supports_bare_relative_filename_and_enforces_private_permissions`, `sweeper::tests::compact_truncates_long_archive_names_under_255_bytes_and_enforces_private_modes` |
| **BH6-02** | **Medium** | `TGC-LEDGER`, `TGC-SWEEPER`, `TGC-RESTORE` (`ensure_private_parent`, `src/ledger.rs`, `src/sweeper.rs`, `src/restore.rs`) | **Fixed & Verified** | `ledger::tests::save_supports_bare_relative_filename_and_enforces_private_permissions` |
| **BH6-03** | **Medium** | `TGC-SWEEPER` (`step_4300_compact_and_drop`, `truncate_utf8_bytes`, `src/sweeper.rs`) | **Fixed & Verified** | `sweeper::tests::compact_truncates_long_archive_names_under_255_bytes_and_enforces_private_modes` |
| **BH6-04** | **Medium** | `TGC-ROOTS`, `TGC-MAC` (`step_1100_walk_app_dir`, `step_3000_update_ledger`, `src/roots.rs`, `src/main.rs`) | **Fixed & Verified** | `tests::check_execute_skips_ledger_write_when_app_dir_errors_nonzero` |

---

## Detailed Findings & Fixes (What, Where, Who, Why)

### BH6-01 — World-Readable `~/.tgc_trash/` (`0755`), `.tar.gz` Archives (`0644`), & State Files Expose Private `~/Library` Data

- **Severity:** High (`CWE-732`: Incorrect Permission Assignment for Critical Resource, `CWE-276`: Incorrect Default Permissions, OWASP A01: Broken Access Control)
- **What:**
  - On macOS, `$HOME` defaults to `0755` (world-traversable) while `$HOME/Library` is private (`0700`), shielding app caches, preferences, cookies, and session tokens from other local accounts.
  - `sweeper::step_4300_compact_and_drop`, `ledger::Ledger::save`, `sweeper::log_audit`, and `restore::append_restore_audit` created `~/.tgc_trash`, compacted `.tar.gz` archives, `manifest.dat`, `ledger.dat`, `audit.log`, and `~/Library/Application Support/tgc` with the process default umask (`0755` / `0644`), exposing archived `~/Library` payloads and paths to any local user on a shared Mac.
  - **Minimal reproduction:** Create `~/.tgc_trash` and `~/Library/Application Support/tgc/ledger.dat` in `std::env::temp_dir()` via `step_4300_compact_and_drop` and `Ledger::save`; observe directory modes `0755` and file modes `0644` under default umask `022`.
  - **Fix applied:** Added `ledger::ensure_private_parent`, `ledger::set_private_dir_mode` (`0o700`), and `ledger::set_private_file_mode` (`0o600`), plus `OpenOptionsExt::mode(0o600)` on Unix for `ledger.dat.tmp`, `manifest.dat`, `audit.log`, and `0o600` on freshly created `.tar.gz` archives and `0o700` on `trash_dir` and state directories.
- **Where:**
  - [`src/ledger.rs`](../../src/ledger.rs#L379-L407) (`Ledger::save`), [`src/ledger.rs`](../../src/ledger.rs#L549-L575) (`ensure_private_parent`, `set_private_dir_mode`, `set_private_file_mode`).
  - [`src/sweeper.rs`](../../src/sweeper.rs#L91-L189) (`step_4300_compact_and_drop`), [`src/sweeper.rs`](../../src/sweeper.rs#L635-L665) (`log_audit`).
  - [`src/restore.rs`](../../src/restore.rs#L195-L216) (`append_restore_audit`).
- **Who:**
  - **Affected users/threat model:** Multi-user macOS systems where local unprivileged accounts or background processes can read `$HOME/.tgc_trash` directly under `$HOME`.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0` per [`AGENTS.md`](../../AGENTS.md) and [`BRIEF.md`](../../BRIEF.md).
- **Why:**
  - Moving `0700` `~/Library` data into a `0755` `~/.tgc_trash` directory with `0644` archives downgrades OS privacy boundaries; enforcing `0700`/`0600` restores user-only access across trash archives, manifests, ledgers, and logs.

---

### BH6-02 — Bare Relative `--ledger` / `TGC_DD_*` Filenames Fail `fs::create_dir_all("")` with `RC = 12`

- **Severity:** Medium (`CWE-20`: Improper Input Validation, `CWE-703`: Improper Check or Handling of Exceptional Conditions)
- **What:**
  - In Rust's `std::path::Path`, calling `.parent()` on a bare relative filename such as `Path::new("ledger.dat")` returns `Some(Path::new(""))` (not `None`).
  - `Ledger::save`, `sweeper::log_audit`, and `restore::append_restore_audit` passed `parent` directly to `fs::create_dir_all(parent)`, which fails with `ENOENT` (`No such file or directory`) on `""`, causing `tgc --ledger myledger.dat check --execute` or `tgc --ledger myledger.dat protect com.example` to abort with `RC = 12` (`E0101`).
  - **Minimal reproduction:** Invoke `ensure_private_parent(Path::new("ledger.dat"))` (or `Ledger::save(Path::new("ledger.dat"))` in an isolated directory).
  - **Fix applied:** Filtered `.filter(|p| !p.as_os_str().is_empty())` inside the shared `ledger::ensure_private_parent` helper used by `Ledger::save`, `log_audit`, and `append_restore_audit`.
- **Where:**
  - [`src/ledger.rs`](../../src/ledger.rs#L379-L382) (`Ledger::save`), [`src/ledger.rs`](../../src/ledger.rs#L549-L555) (`ensure_private_parent`).
  - [`src/sweeper.rs`](../../src/sweeper.rs#L635-L645) (`log_audit`).
  - [`src/restore.rs`](../../src/restore.rs#L195-L200) (`append_restore_audit`).
- **Who:**
  - **Affected users/threat model:** CLI callers and scripts passing bare relative `--ledger <file>` or `TGC_DD_*` filenames in the working directory.
  - **Provenance:** Original pure-Rust `std` fix; zero external crates added.
- **Why:**
  - Filtering empty parent paths eliminates spurious `ENOENT` aborts on relative state filenames while sharing one helper across all persistence paths.

---

### BH6-03 — Long `~/Library` Entry Names (> 237 Bytes) Break `tgc sweep --execute` with `ENAMETOOLONG`

- **Severity:** Medium (`CWE-20`: Improper Input Validation, Availability / Sweep Wedge)
- **What:**
  - `sweeper::step_4300_compact_and_drop` formed `archive_name = format!("{timestamp}_{name}.tar.gz")` (adding 18+ bytes, or more with `-<idx>` collision suffixes).
  - Because macOS APFS permits directory/file names up to 255 bytes (`NAME_MAX`), any `~/Library/<category>/<name>` longer than 237 bytes generated an `archive_name` exceeding 255 bytes, causing `/usr/bin/tar -czf` to fail with `ENAMETOOLONG` (`RC = 12`) and block sweeps for that item and any remaining items in the batch.
  - **Minimal reproduction:** Create a 245-byte directory `com.example.<233 'a's>` under `Library/Caches` in `std::env::temp_dir()` and call `step_4300_compact_and_drop`. Previously, `archive_name` was 263 bytes and `tar` failed.
  - **Fix applied:** Added `truncate_utf8_bytes` to bound the stem inside `archive_name` so `archive_name.len() <= 255` (even with collision suffixes), while still passing the full original `name` to `/usr/bin/tar -C parent_dir <name>` and recording the full `locked_target` path in `manifest.dat` so `tgc restore` restores the exact original path.
- **Where:**
  - [`src/sweeper.rs`](../../src/sweeper.rs#L105-L128) (`step_4300_compact_and_drop`), [`src/sweeper.rs`](../../src/sweeper.rs#L623-L633) (`truncate_utf8_bytes`).
- **Who:**
  - **Affected users/threat model:** Users with long bundle/domain directory names (> 237 bytes) in `~/Library/Caches` or `~/Library/WebKit`.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Bounding the archive filename stem on UTF-8 char boundaries avoids `ENAMETOOLONG` while keeping the tar member and `manifest.dat` restore path 100% lossless.

---

### BH6-04 — `tgc check --execute` Poisons `ledger.dat` When `.app` Root Directories Fail with `PermissionDenied`

- **Severity:** Medium (`CWE-703`: Improper Check or Handling of Exceptional Conditions, False-Positive Quarantine Risk)
- **What:**
  - During `run_check_job`, if `read_dir` on `/Applications` or `~/Applications` (or a vendor subdirectory) failed with `ErrorKind::PermissionDenied` in `OwnerIndex::step_1100_walk_app_dir`, `step_1000_index_roots` returned `RC_PARTIAL_ERR (08)` (`< RC_SEVERE_ERR = 12`), `STEP1900` passed because `/System/Applications` alone has > 10 bundles, and `STEP3000 (step_3000_update_ledger)` still wrote `ledger.dat` (`--execute`)—falsely starting 30-day quarantine timers for active apps whose bundles could not be read.
  - **Minimal reproduction:** `chmod 000` an app root directory in `std::env::temp_dir()`, run `step_1100_walk_app_dir` (confirming `app_dir_errors == 1`), and run `step_3000_update_ledger(..., write_ledger = true, ...)`. Previously, `ledger.dat` was written with false-positive `Q` entries.
  - **Fix applied:** Added `OwnerIndex::app_dir_errors` in `src/roots.rs` (incremented when `read_dir` fails with `PermissionDenied`) and updated `step_3000_update_ledger` in `src/main.rs` to skip writing `ledger.dat` with diagnostic warning `W0110` when `app_dir_errors > 0`.
- **Where:**
  - [`src/roots.rs`](../../src/roots.rs#L60-L63), [`src/roots.rs`](../../src/roots.rs#L152-L162) (`OwnerIndex::app_dir_errors`, `step_1100_walk_app_dir`).
  - [`src/main.rs`](../../src/main.rs#L563-L590) (`step_3000_update_ledger`).
- **Who:**
  - **Affected users/threat model:** Users running `tgc check --execute` when macOS permissions or TCC transiently deny listing `/Applications` or `~/Applications`.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Preventing `ledger.dat` writes when app-directory enumeration fails stops false-positive 30-day quarantine countdowns from being persisted from incomplete owner data.

---

## Verification Summary

- `cargo check --all-targets`: **0 errors, 0 warnings**.
- `cargo test`: **41 unit tests passed, 0 failed** + **1 integration test (`tests/cache_preview.rs`) passed, 0 failed**.
- **Zero-crate invariant:** Verified [`Cargo.toml`](../../Cargo.toml) declares zero external crates (pure Rust `std` only).
- **Signed macOS install (`/Users/nostalgintosh/Developer/tgc/scripts/install.sh`):**
  - Built stripped release binary (`target/release/tgc`: ~510 KB; signed `~/.local/bin/tgc`: **537,024 bytes** / ~524 KB — strictly under the 2.88 MB ceiling).
  - Signed with identifier `com.local.tgc` (`certificate leaf = H"c822d9875f3e5cde006a810a9398be11977c40ad"`), verified with `codesign --verify --strict`.
  - Confirmed `~/.local/bin/tgc --version` outputs: `tgc y2026.8 SV v0.2.6 (PROGRAM-ID: TGC-MAC)`.
- **License & Provenance Review (`AGENTS.md` & `BRIEF.md`):** Verified [`BRIEF.md`](../../BRIEF.md) updated for `y2026.8 SV v0.2.6`, all changes are original pure-Rust `std` code, no third-party code or copyleft material was introduced, and `MIT OR Apache-2.0` licensing is preserved.
