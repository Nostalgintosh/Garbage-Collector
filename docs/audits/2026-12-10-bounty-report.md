# Garbage Collector (`tgc`) Security & Reliability Bounty Report — 2026-12-10

**Project:** The Garbage Collector (`tgc` — `y2026.5 SV v0.2.3`)  
**Repository:** `Nostalgintosh/Garbage-Collector`  
**Branch:** `bounty/daily-2026-12-10` (branched from `main` at `a59953a`)  
**License:** `MIT OR Apache-2.0` (see [`BRIEF.md`](../../BRIEF.md) and [`AGENTS.md`](../../AGENTS.md))  
**Test Environment:** Isolated temporary directories only (`std::env::temp_dir()`); zero live `~/Library` or `~/.tgc_trash` entries touched  
**Zero-Crate & Binary-Size Invariants:** Pure Rust `std` only (`Cargo.toml` unchanged zero dependencies); signed release binary verified at **537,056 bytes (~524 KB)**, strictly under 2.88 MB

> **Relation to 2026-12-09 Passes (`bounty/daily-2026-12-09` & `bounty/daily-2026-12-09-2`):** Because `main` (`a59953a`) has not yet merged the two 2026-12-09 bounty branches (`y2026.3 SV v0.2.1` addressing `BH-01`–`BH-05` and `y2026.4 SV v0.2.2` addressing `BH2-01`–`BH2-06`), this branch starts cleanly from `main`, avoids duplicating those prior findings, targets six new security and reliability defects (`BH3-01`–`BH3-06`), and bumps the project version to `y2026.5 SV v0.2.3`.

---

## Executive Summary

| ID | Severity | Subsystem / JCL Step | Status | Regression Test |
| :--- | :--- | :--- | :--- | :--- |
| **BH3-01** | **Critical** | `TGC-GUARD` (`STEP 4200`/`4210`), `TGC-SCANNER` (`1000-SCAN-LIBRARY`), `TGC-SWEEPER` (`5000-PURGE-EXPIRED-TRASH`) | **Fixed & Verified** | `guard::tests::canonical_locks_reject_symlinked_library_category_and_trash_roots`, `scanner::tests::scan_library_skips_symlinked_categories`, `sweeper::tests::purge_trash_blocks_symlinked_trash_and_manifest_tmp_clobber_and_newline_names` |
| **BH3-02** | **High** | `TGC-ROOTS` (`step_1100_walk_app_dir`, `OwnerIndex::build`) | **Fixed & Verified** | `roots::tests::multibyte_utf8_folders_do_not_panic_and_suffix_strip_is_case_insensitive` |
| **BH3-03** | **High** | `TGC-ROOTS` / `TGC-SCANNER` (`strip_known_suffixes`, `is_safelisted`) | **Fixed & Verified** | `scanner::tests::safelist_protects_apple_and_tgc`, `roots::tests::multibyte_utf8_folders_do_not_panic_and_suffix_strip_is_case_insensitive` |
| **BH3-04** | **High** | `TGC-MAC` (`step_4000_sweep_expired`, `resolve_home_dir`), `TGC-TUI`, `TGC-LEDGER` (`FileDescriptors::resolve`) | **Fixed & Verified** | `tests::partial_sweep_persists_ledger_when_subsequent_item_aborts_rc_12`, `tests::resolve_home_rejects_empty_and_relative_paths`, `ledger::tests::load_rejects_dangling_symlink_and_reorg_drops_symlink_entries` |
| **BH3-05** | **High** | `TGC-SWEEPER`, `TGC-RESTORE`, `TGC-LEDGER` (`manifest.dat`, `audit.log`, `Ledger::load`/`reorg`) | **Fixed & Verified** | `sweeper::tests::purge_trash_blocks_symlinked_trash_and_manifest_tmp_clobber_and_newline_names`, `ledger::tests::load_rejects_dangling_symlink_and_reorg_drops_symlink_entries` |
| **BH3-06** | **Medium** | `TGC-BACKUP` (`find_macos_gdrive_mount`), `TGC-CLI` (`parse_args`, `parse_sweep`) | **Fixed & Verified** | `backup::tests::skips_stale_or_symlinked_gdrive_mounts_for_live_mount`, `cli::tests::global_verbose_and_flag_value_validation_work` |

---

## Detailed Findings & Fixes (What, Where, Who, Why)

### BH3-01 — Symlinked `~/Library`, `~/Library/<Category>`, and `~/.tgc_trash` Jail Bypass in `TGC-GUARD`, `TGC-SCANNER`, & `TGC-SWEEPER`

- **Severity:** Critical (`CWE-59`: Improper Link Resolution Before File Access, `CWE-22`: Path Traversal, OWASP A01: Broken Access Control)
- **What:**
  1. `guard::step_4200_canonical_path_lock` only called `fs::symlink_metadata(target)` on the leaf entry, then ran `fs::canonicalize(home_dir.join("Library"))` and `fs::canonicalize(target)`.
     - If `~/Library` itself was a symlink (e.g. pointing to `~/Desktop` or an external volume), `canonicalize` resolved `canon_library` to the symlink destination and approved deleting files outside `~/Library`.
     - Even when `~/Library` was real, if a scanned category folder such as `~/Library/Caches` was a symlink pointing to an un-scanned `~/Library` directory (`~/Library/Keychains`, `~/Library/Mail`, `~/Library/Safari`), `sweeper::verify_safe_target` passed lexically (seeing `Caches`), leaf `symlink_metadata(target)` passed (seeing a regular file/dir inside `Keychains`), and `canon_target.starts_with(&canon_library)` passed—allowing `tgc sweep --execute` to archive and delete `~/Library/Keychains/...`!
  2. `guard::step_4210_canonical_trash_lock` similarly checked only the leaf `target` and called `fs::canonicalize(trash_dir)`. If `~/.tgc_trash` was a symlink to an external directory, `tgc purge --execute` permanently deleted matching files inside the symlink target.
  3. `scanner::scan_library` and `sweeper::purge_trash` did not inspect `~/Library`, `~/Library/<category>`, or `trash_dir` with `symlink_metadata` before traversing them.
  - **Minimal reproduction:** Symlink `~/Library/Caches -> ~/Library/Keychains` (containing `login.keychain-db`), symlink `~/Library -> <external_dir>`, and symlink `~/.tgc_trash -> <victim_dir>` (containing `1000_important.tar.gz`) in `std::env::temp_dir()`; previously `step_4200_canonical_path_lock`, `step_4210_canonical_trash_lock`, `scan_library`, and `purge_trash` all accepted these targets.
  - **Fix applied:**
    1. Hardened `guard::step_4200_canonical_path_lock` to verify via `fs::symlink_metadata` that `~/Library` and `target.parent()` (the category directory) are real non-symlink directories, verify the category name is in `crate::scanner::SCAN_CATEGORIES`, and assert `canon_cat.parent() == Some(&canon_library)` and `canon_target.parent() == Some(&canon_cat)`.
    2. Hardened `guard::step_4210_canonical_trash_lock` to verify `trash_dir` and every intermediate component from `trash_dir` to `target` via `fs::symlink_metadata` before canonicalization.
    3. Updated `scanner::scan_library` and `sweeper::purge_trash` to reject symlinked or non-directory `~/Library`, `~/Library/<category>`, and `trash_dir` roots.
- **Where:**
  - [`src/guard.rs`](../../src/guard.rs#L85-L246) — `step_4200_canonical_path_lock` (`STEP 4200`), `step_4210_canonical_trash_lock` (`STEP 4210`).
  - [`src/scanner.rs`](../../src/scanner.rs#L64-L106) — `scan_library` (`1000-SCAN-LIBRARY`).
  - [`src/sweeper.rs`](../../src/sweeper.rs#L465-L490) — `purge_trash` (`5000-PURGE-EXPIRED-TRASH`).
- **Who:**
  - **Affected users/threat model:** macOS users with symlinked `~/Library` subdirectories (common in dotfile/cloud-sync setups) or environments where a local process redirects `~/Library/Caches` or `~/.tgc_trash`.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0` per [`AGENTS.md`](../../AGENTS.md) and [`BRIEF.md`](../../BRIEF.md).
- **Why:**
  - Checking symlinks only at the leaf entry leaves parent directory symlinks (`~/Library`, `~/Library/Caches`, `~/.tgc_trash`) able to redirect the canonical jail root itself. Validating every controlled root and category segment with `symlink_metadata` before canonicalization preserves strict jail confinement (while still permitting macOS `/var -> /private/var` ancestors above `$HOME`).

---

### BH3-02 — UTF-8 Byte-Slice Panic (`panic = "abort"` Crash) in `TGC-ROOTS` App Scanner & Relative `$PATH` Owner Poisoning

- **Severity:** High (`CWE-125`/`CWE-248`: Out-of-Bounds / Uncaught Panic, `CWE-426`: Untrusted Search Path)
- **What:**
  1. `OwnerIndex::step_1100_walk_app_dir` checked for `.app` bundles with raw UTF-8 byte indexing: `if name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".app")`. Any directory in `/Applications`, `/System/Applications`, `/System/Library/CoreServices`, or `~/Applications` whose UTF-8 byte length exceeds 4 and whose `len - 4` offset lands inside a multi-byte UTF-8 character (e.g., `"🦀x"`, `"ééa"`, `"日本語"`) triggers an immediate runtime panic (`byte index N is not a char boundary`). Under `[profile.release]` `panic = "abort"`, this crashes `tgc check`, `tgc sweep`, and the TUI Library Check.
  2. `OwnerIndex::build` added every non-empty `$PATH` entry to `bin_dirs`, including relative entries such as `.` or `./bin`. Running `tgc` from a directory containing arbitrary filenames caused `step_1120_scan_path_bins` to treat CWD filenames as active CLI owners.
  - **Minimal reproduction:** Create `std::env::temp_dir()/.../{"🦀x", "ééa", "日本語"}` and call `OwnerIndex::step_1100_walk_app_dir(&base, 0)`.
  - **Fix applied:** Switched the `.app` suffix check to ASCII byte-slice comparison (`name.as_bytes()[name.len() - 4..].eq_ignore_ascii_case(b".app")`, mathematically guaranteeing a UTF-8 char boundary before slicing `&name[..name.len() - 4]`), and filtered `$PATH` directories with `dir.is_absolute()`.
- **Where:**
  - [`src/roots.rs`](../../src/roots.rs#L87-L95) — `OwnerIndex::build` (`$PATH` filtering).
  - [`src/roots.rs`](../../src/roots.rs#L180-L185) — `OwnerIndex::step_1100_walk_app_dir` (`TGC-ROOTS`).
- **Who:**
  - **Affected users/threat model:** Users with non-ASCII or emoji folder names in `/Applications` or `~/Applications`, or users running `tgc` with `.` in `$PATH`.
  - **Provenance:** Original pure-Rust `std` fix; zero external crates added.
- **Why:**
  - Byte-offset slicing on arbitrary filesystem `&str` values panics whenever multi-byte UTF-8 sequences precede the final 4 bytes; operating on `as_bytes()` eliminates the panic completely, and ignoring relative `$PATH` entries prevents CWD filenames from falsely shielding dangling metadata.

---

### BH3-03 — Case-Sensitive `.savedState` / `.binarycookies` Suffix Stripping Bypasses `TGC-SCANNER` Built-in Safelist

- **Severity:** High (`CWE-178`: Improper Handling of Case Sensitivity, OWASP A04: Insecure Design)
- **What:**
  - `scanner::is_safelisted` converted `entry_name` to lowercase (`let lower = entry_name.to_ascii_lowercase()`) and then passed `&lower` to `roots::strip_known_suffixes(&lower)`.
  - `strip_known_suffixes` matched `[".savedState", ".plist", ".app", ".binarycookies"]` using case-sensitive `str::strip_suffix`. Because `".savedState"` contains an uppercase `'S'`, `strip_known_suffixes(&lower)` **never** stripped `.savedState` inside `is_safelisted`!
  - As a result, safelisted names without a `com.apple.` prefix—such as `Safari.savedState`, `Finder.savedState`, `Mail.savedState`, `tgc.savedState`, and `Homebrew.savedState`—returned `false` from `is_safelisted`, and uppercase suffixes like `.SAVEDSTATE` or `.BINARYCOOKIES` bypassed `OwnerIndex` suffix stripping on case-insensitive macOS APFS.
  - **Minimal reproduction:** Call `scanner::is_safelisted("Safari.savedState")` or `scanner::is_safelisted("tgc.savedState")` (previously returned `false`).
  - **Fix applied:** Rewrote `roots::strip_known_suffixes` to compare the ASCII byte tail with `eq_ignore_ascii_case` against `[b".savedstate", b".plist", b".app", b".binarycookies"]`.
- **Where:**
  - [`src/roots.rs`](../../src/roots.rs#L606-L620) — `strip_known_suffixes` (`TGC-ROOTS`).
  - [`src/scanner.rs`](../../src/scanner.rs#L143-L150) — `is_safelisted` (`2000-CHECK-SAFELIST`).
- **Who:**
  - **Affected users/threat model:** All macOS users with `~/Library/Saved Application State/<App>.savedState` entries protected by the built-in safelist.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Lowercasing before calling a mixed-case `strip_suffix(".savedState")` silently turned `.savedState` safelist protection into dead code. Case-insensitive ASCII byte-tail matching restores safelist coverage for all suffix casings without risking UTF-8 char-boundary panics.

---

### BH3-04 — Partial-Sweep `ledger.dat` Desync on `RC=12` Abort & Non-Absolute `HOME` / Empty `TGC_DD_*` CWD Fallback

- **Severity:** High (`CWE-459`: Incomplete Cleanup / State Desynchronization, `CWE-20`: Improper Input Validation)
- **What:**
  1. In `src/main.rs::step_4000_sweep_expired`, when `tgc sweep --execute` compacted and removed one or more items (`staged.len() > 0`) and then hit `guard_abort_rc = Some(12)` on a later item (e.g., symlink target or backup failure on item #2), `step_4000_sweep_expired` returned `rc` early **before** calling `state.ledger.save(&state.fds.ledger_file)`, updating `state.sysprint.items_swept`, or printing `Compacted` diagnostics. Already-deleted items remained recorded as `Q` (Quarantined) in `ledger.dat` and `SYSPRINT` falsely reported `ITEMS SWEPT = 0`.
  2. `src/main.rs` and `src/tui.rs` accepted empty (`HOME=""`) or relative (`HOME="dir"`) `HOME` values, causing `home.join("Library")` and `home.join(".tgc_trash")` to resolve to `./Library` and `./.tgc_trash` in the current working directory.
  3. `ledger::FileDescriptors::resolve` accepted empty `TGC_DD_LEDGER=""`, `TGC_DD_AUDIT=""`, `TGC_DD_IGNORE=""`, and `TGC_DD_TRASH=""` environment variables as `PathBuf::from("")`, resolving `manifest.dat` to `./manifest.dat` in CWD.
  - **Fix applied:** Updated `step_4000_sweep_expired` to persist `ledger.dat`, update `sysprint.items_swept`, and emit `Compacted`/error diagnostics before returning `guard_abort_rc` whenever `execute` is true and items were staged; introduced `resolve_home_dir()` requiring non-empty absolute `HOME` in `src/main.rs` and `src/tui.rs`; filtered empty `TGC_DD_*` values in `FileDescriptors::resolve`.
- **Where:**
  - [`src/main.rs`](../../src/main.rs#L742-L855) — `step_4000_sweep_expired`, [`src/main.rs`](../../src/main.rs#L1146-L1154) — `resolve_home_dir`.
  - [`src/tui.rs`](../../src/tui.rs#L184-L195) — `load_job_state`.
  - [`src/ledger.rs`](../../src/ledger.rs#L75-L114) — `FileDescriptors::resolve`.
- **Who:**
  - **Affected users/threat model:** Users running `tgc sweep --execute` across mixed batches where one later entry triggers `RC=12`, or `launchd`/wrapper invocations with blank/relative `HOME` or `TGC_DD_*` variables.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Once an earlier item is compacted to `.tar.gz`, recorded in `manifest.dat`, and deleted from disk, failing to persist the updated `ledger.dat` leaves the ledger inconsistent with disk reality. Requiring absolute `HOME` and non-empty `TGC_DD_*` prevents accidental operations inside arbitrary working directories.

---

### BH3-05 — `manifest.dat`, `manifest.dat.tmp`, & `audit.log` Symlink Overwrite, Newline Manifest Injection, & `Ledger::load`/`reorg` Symlink Hijacking

- **Severity:** High (`CWE-59`: Symlink Following, `CWE-377`: Insecure Temporary File, `CWE-94`: Line/Record Injection)
- **What:**
  1. `sweeper::purge_trash` and `restore::step_5000_restore_archive` rewrote `manifest.dat` via `fs::write(&tmp, out)` (`manifest.dat.tmp` without `O_EXCL`) and `fs::rename` without checking `manifest.dat` or `manifest.dat.tmp` for symlinks; `step_4300_compact_and_drop`, `log_audit`, and `append_restore_audit` opened `manifest.dat` / `audit.log` without `symlink_metadata` checks. A pre-planted symlink at `manifest.dat.tmp` was clobbered on `purge` or `restore`.
  2. `step_4300_compact_and_drop` accepted directory names containing `\n` or `\r`, which split the `<archive>|<path>` record across multiple lines in `manifest.dat` (and in `audit.log`).
  3. `Ledger::load` and `Ledger::load_ignore_file` used `!path.exists()`, which returns `false` for a **dangling symlink** (silently treating a dangling symlinked `ledger.dat` as an empty ledger) and followed active symlinks.
  4. `Ledger::reorg` kept symlinked paths in `self.quarantined`; if a symlink sorted alphabetically before the real directory it targeted, `reorg` merged the real directory *into* the symlink key and dropped the real path.
  - **Fix applied:** Added `ledger::write_atomic_checked` (rejects symlinked/non-regular targets, creates PID+sequence `O_EXCL` temp file, calls `sync_all()`, and atomically renames) and applied it to `manifest.dat` updates in `purge_trash` and `restore`; added `symlink_metadata` checks on `manifest.dat` and `audit.log` appends; rejected `\n`/`\r`/`\0` in `step_4300_compact_and_drop` and sanitized audit fields; switched `Ledger::load` and `Ledger::load_ignore_file` to `symlink_metadata`; dropped symlink entries in `Ledger::reorg`.
- **Where:**
  - [`src/ledger.rs`](../../src/ledger.rs#L313-L328) (`Ledger::load`), [`src/ledger.rs`](../../src/ledger.rs#L385-L400) (`Ledger::load_ignore_file`), [`src/ledger.rs`](../../src/ledger.rs#L491-L508) (`Ledger::reorg`), [`src/ledger.rs`](../../src/ledger.rs#L590-L645) (`write_atomic_checked`).
  - [`src/sweeper.rs`](../../src/sweeper.rs#L99-L185) (`step_4300_compact_and_drop`), [`src/sweeper.rs`](../../src/sweeper.rs#L598-L633) (`purge_trash`), [`src/sweeper.rs`](../../src/sweeper.rs#L654-L686) (`log_audit`).
  - [`src/restore.rs`](../../src/restore.rs#L55-L170) (`step_5000_restore_archive`), [`src/restore.rs`](../../src/restore.rs#L203-L220) (`append_restore_audit`).
- **Who:**
  - **Affected users/threat model:** Users running `tgc sweep`, `tgc restore`, or `tgc purge` on systems where another local process can create symlinks inside `~/.tgc_trash` or `~/Library/Application Support/tgc/`, or where caches contain newline characters.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Consistent use of `symlink_metadata` and `O_EXCL` atomic writes closes symlink clobbering across all state files (`ledger.dat`, `ignore.dat`, `manifest.dat`, `audit.log`), while newline rejection/sanitization preserves single-record-per-line integrity.

---

### BH3-06 — Stale/Symlink `GoogleDrive-*` Mount Selection Bypass & `TGC-CLI` Global `--verbose` / Flag-Value Parsing Defects

- **Severity:** Medium (`CWE-20`: Improper Input Validation, `CWE-59`: Symlink Following)
- **What:**
  1. `backup::find_macos_gdrive_mount` picked the first lexicographical `GoogleDrive-*` entry in `~/Library/CloudStorage/` without verifying that `CloudStorage` or the entry was a non-symlink directory or that `My Drive` existed as a real directory inside it. A stale empty `GoogleDrive-aaa_old` folder or a symlinked `GoogleDrive-*` entry hijacked selection away from the active `GoogleDrive-*` mount, causing `step_4350_backup_to_gdrive` to write to a local un-synced directory.
  2. `cli::parse_args` documented `--verbose, -v` as a global option (`tgc [GLOBAL OPTIONS] <SUBCOMMAND> [OPTIONS]`), yet failed with `unknown subcommand '--verbose'` when placed before the subcommand.
  3. Space-separated `--ledger <PATH>` and `--rclone-remote <REMOTE>` accepted empty strings (`""`) and flag tokens (`--verbose`, `--execute`), whereas `--ledger=` and `--rclone-remote=` rejected empty strings.
  - **Fix applied:** Updated `find_macos_gdrive_mount` to require non-symlink directory metadata on `CloudStorage`, the `GoogleDrive-*` entry, and its `My Drive` subdirectory; added pre-subcommand `--verbose`/`-v` propagation in `cli::parse_args`; rejected blank or `-`-prefixed values for `--ledger` and `--rclone-remote`.
- **Where:**
  - [`src/backup.rs`](../../src/backup.rs#L141-L170) — `find_macos_gdrive_mount` (`TGC-BACKUP`).
  - [`src/cli.rs`](../../src/cli.rs#L87-L185) — `parse_args`, [`src/cli.rs`](../../src/cli.rs#L230-L300) — `parse_sweep` (`TGC-CLI`).
- **Who:**
  - **Affected users/threat model:** Users with multiple or leftover `GoogleDrive-*` directories in `~/Library/CloudStorage/`, or CLI scripts passing global `-v`/`--verbose` or unquoted empty shell variables to `--ledger` / `--rclone-remote`.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Verifying a live `My Drive` directory prevents silent fallback to local stale directories, and consistent CLI option validation prevents accidental creation of `./--verbose` ledger files or blank remote flags.

---

## Verification Summary

- `cargo check --all-targets`: **0 errors, 0 warnings**.
- `cargo test`: **47 unit tests passed, 0 failed** + **1 integration test (`tests/cache_preview.rs`) passed, 0 failed**.
- **Zero-crate invariant:** Verified `Cargo.toml` declares zero external crates (pure Rust `std` only).
- **Signed macOS install (`/Users/nostalgintosh/Developer/tgc/scripts/install.sh`):**
  - Built stripped release binary (`target/release/tgc`: ~510 KB; signed `~/.local/bin/tgc`: **537,056 bytes** / ~524 KB — strictly under the 2.88 MB ceiling).
  - Signed with identifier `com.local.tgc` (`certificate leaf = H"c822d9875f3e5cde006a810a9398be11977c40ad"`), verified with `codesign --verify --strict`.
  - Confirmed `~/.local/bin/tgc --version` outputs: `tgc y2026.5 SV v0.2.3 (PROGRAM-ID: TGC-MAC)`.
- **License & Provenance Review (`AGENTS.md` & `BRIEF.md`):** Verified [`BRIEF.md`](../../BRIEF.md) updated for `y2026.5 SV v0.2.3`, all changes are original pure-Rust `std` code, no third-party code or copyleft material was introduced, and `MIT OR Apache-2.0` licensing is preserved.
