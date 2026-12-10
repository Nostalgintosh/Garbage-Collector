# Garbage Collector (`tgc`) Security & Reliability Bounty Report — 2026-12-09 (Pass 2)

**Project:** The Garbage Collector (`tgc` — `y2026.4 SV v0.2.2`)  
**Repository:** `Nostalgintosh/Garbage-Collector`  
**Branch:** `bounty/daily-2026-12-09-2` (branched from `origin/main` at `a59953a`)  
**License:** `MIT OR Apache-2.0` (see [`BRIEF.md`](../../BRIEF.md) and [`AGENTS.md`](../../AGENTS.md))  
**Test Environment:** Isolated temporary directories only (`std::env::temp_dir()`); zero live `~/Library` or `~/.tgc_trash` entries touched  
**Zero-Crate & Binary-Size Invariants:** Pure Rust `std` only (`Cargo.toml` unchanged dependencies); release binary verified strictly under 2.88 MB

> **Relation to Pass 1 (`bounty/daily-2026-12-09`):** Pass 1 (`y2026.3 SV v0.2.1`) addressed `BH-01`–`BH-05` (restore confinement, `tar`/`rclone` `--`, `manifest.dat` `|` sanitization, trailing-slash `protect`, and pre-delete symlink checks). This Pass 2 targets six distinct, previously uncovered security and reliability defects across `TGC-SWEEPER`, `TGC-GUARD`, `TGC-LEDGER`, `TGC-CLI`, `TGC-RESTORE`, `TGC-ROOTS`, `TGC-TUI`, `TGC-CACHE-PREVIEW`, and `scripts/install.sh`.

---

## Executive Summary

| ID | Severity | Subsystem / JCL Step | Status | Regression Test |
| :--- | :--- | :--- | :--- | :--- |
| **BH2-01** | **Critical** | `TGC-SWEEPER` (`3000-CHECK-OPEN-HANDLES`, `src/sweeper.rs`) | **Fixed & Verified** | `sweeper::tests::open_handle_guard_detects_open_file_inside_directory_and_skips_dangling_symlink_archive` |
| **BH2-02** | **High** | `TGC-GUARD` (`STEP 4100`, `src/guard.rs`) | **Fixed & Verified** | `guard::tests::dir_size_bytes_handles_deep_nesting_without_stack_overflow` |
| **BH2-03** | **High** | `TGC-LEDGER` / `TGC-CLI` / `TGC-RESTORE` (`src/ledger.rs`, `src/cli.rs`, `src/restore.rs`) | **Fixed & Verified** | `ledger::tests::ledger_rejects_empty_protect_clamps_overflowing_fields_and_blocks_symlink_save`, `cli::tests::protect_and_restore_reject_empty_whitespace_and_control_char_inputs`, `restore::tests::restores_latest_matching_archive_and_pins_protected_in_ledger` |
| **BH2-04** | **High** | `TGC-ROOTS` (`step_1110_index_bundle_plist`, `src/roots.rs`) | **Fixed & Verified** | `roots::tests::plist_parser_ignores_nested_dicts_comments_and_avoids_double_unescape` |
| **BH2-05** | **High** | `TGC-TUI` (`src/tui.rs`, `src/tui/library_report.rs`, `src/tui/ledger_reports.rs`) | **Fixed & Verified** | `tui::tests::frame_handles_tiny_dimensions_and_strips_escape_sequences` |
| **BH2-06** | **Medium** | `TGC-SWEEPER` / `TGC-CACHE-PREVIEW` / `install.sh` (`src/sweeper.rs`, `src/main.rs`, `src/cache_preview.rs`, `scripts/install.sh`) | **Fixed & Verified** | `sweeper::tests::open_handle_guard_detects_open_file_inside_directory_and_skips_dangling_symlink_archive` + live `scripts/install.sh` run |

---

## Detailed Findings & Fixes (What, Where, Who, Why)

### BH2-01 — macOS `lsof +D` Open-Handle Guard Silently Bypassed for Active Directories & Fail-Open Spawn Error

- **Severity:** Critical (`CWE-636`: Not Failing Securely / Fail Open, `CWE-362`: Concurrent File Modification, OWASP A04: Insecure Design)
- **What:**
  1. On macOS, `/usr/sbin/lsof +D <dir>` exits with status **`1`** whenever unrelated system or SIP-protected processes cannot be inspected—**even when it finds open file handles inside `<dir>` and prints them to `stdout`**. Because `has_open_handles` required `out.status.success() && !out.stdout.is_empty()`, `status.success()` was `false` and `has_open_handles` returned `false` for actively open directories.
  2. If `/usr/sbin/lsof` failed to spawn (`Err(_)`), `has_open_handles` returned `false` (fail-open), silently allowing deletion without verifying open handles.
  - **Minimal reproduction:** Open a file inside a temporary directory (`fs::File::create(dir.join("lock.db"))`), then call `sweeper::has_open_handles(&dir)` on macOS. Previously, `/usr/sbin/lsof +D <dir>` exited `1` with matching rows on `stdout`, causing `has_open_handles(&dir)` to return `false`.
  - **Fix applied:** Passed `-t` (terse PID-only output) to `/usr/sbin/lsof` (`-t +D <dir>` for directories, `-t -- <file>` for files), returned `true` whenever `stdout` contains any non-whitespace PID bytes (regardless of exit code `1`), and failed closed (`true`) on spawn errors or unexpected exit codes (`code != 0 && code != 1`).
- **Where:**
  - [`src/sweeper.rs`](../../src/sweeper.rs) — `has_open_handles` (`TGC-SWEEPER` / `3000-CHECK-OPEN-HANDLES`, lines 430–462).
- **Who:**
  - **Affected users/threat model:** Every macOS user running `tgc sweep --execute` while a background helper, daemon, or unlisted app holds an open SQLite DB or cache file inside a quarantined `~/Library` folder.
  - **Provenance:** Original pure-Rust `std` fix; no external crates added; preserves `MIT OR Apache-2.0` per [`AGENTS.md`](../../AGENTS.md) and [`BRIEF.md`](../../BRIEF.md).
- **Why:**
  - `has_open_handles` is a primary data-safety gate meant to prevent deleting files actively in use by running processes. Treating `lsof`'s partial-warning exit status `1` as "no handles open" completely disabled directory open-handle detection on macOS. Using `-t` makes `stdout` unambiguous (non-empty strictly when at least one PID holds a handle), and failing closed preserves user data if `lsof` cannot execute.

---

### BH2-02 — Unbounded Recursion Stack Overflow & Cross-Mount Traversal in `guard::dir_size_bytes`

- **Severity:** High (`CWE-674`: Uncontrolled Recursion, `CWE-400`: Uncontrolled Resource Consumption, OWASP A04: Insecure Design)
- **What:**
  1. `guard::dir_size_bytes` used direct recursion with no depth bound. A deeply nested directory tree inside `~/Library` (or a legacy trash batch) can exhaust the process call stack and crash `tgc sweep` or `tgc purge` (`SIGABRT`) during `TGC-GUARD` `step_4100_check_sweep_cap`.
  2. Unlike `cache_preview::measure`, `dir_size_bytes` did not verify Unix device IDs (`meta.dev() == root_dev`), so a mounted volume nested under a scanned directory would be traversed.
  - **Minimal reproduction:** Create a 200+ level nested directory tree in `std::env::temp_dir()` and invoke `guard::dir_size_bytes(&base)`.
  - **Fix applied:** Rewrote `dir_size_bytes` as an iterative heap-allocated `Vec<PathBuf>` worklist that skips symlinks and stays strictly on the root entry's Unix filesystem device (`dev()`).
- **Where:**
  - [`src/guard.rs`](../../src/guard.rs) — `dir_size_bytes` (invoked by `TGC-GUARD` `step_4100_check_sweep_cap` and `TGC-SWEEPER` `purge_trash`, lines 153–204).
- **Who:**
  - **Affected users/threat model:** Users with runaway build/node/browser caches or adversarial deeply nested directories inside `~/Library`.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0` and zero-crate constraint.
- **Why:**
  - Because `dir_size_bytes` enforces the 2 GiB `MAX_SWEEP_BYTES` circuit breaker, truncating traversal at an arbitrary shallow depth would under-count bytes and bypass the 2 GiB cap. An iterative heap worklist eliminates call-stack exhaustion completely while maintaining exact byte accounting.

---

### BH2-03 — `ledger.dat` Self-Bricking on `tgc protect ""`, Wildcard `tgc restore ""`, Fixed-Width Column Overflow, Symlink Save Overwrite & Unbounded Flat-File Reads

- **Severity:** High (`CWE-20`: Improper Input Validation, `CWE-59`: Symlink Following, `CWE-770`: Unbounded Resource Allocation, OWASP A01/A04)
- **What:**
  1. `cli::parse_protect` and `Ledger::protect` accepted empty (`""`), whitespace-only (`"   "`), or control-character targets. Saving a `P` record with an empty target wrote an empty path field after ` | `, which `LedgerRecord::from_fixed_line` then rejected on the very next invocation (`empty target path`), **permanently bricking `ledger.dat` with `RC = 12`**.
  2. `cli::parse_restore` and `restore::step_5000_restore_archive` accepted empty (`""`) or whitespace-only queries. Because `str::contains("")` is always `true` in Rust, `tgc restore ""` silently matched every entry in `manifest.dat` and restored the last archive.
  3. `LedgerRecord::to_fixed_line` formatted `orphaned_epoch`/`last_seen_epoch` with `{:010}` and `size_bytes` with `{:015}` without clamping. Values exceeding `9_999_999_999` or `999_999_999_999_999` expanded past the fixed column width, misaligning byte offsets `12`, `23`, and `39` and permanently failing `Ledger::load` (`RC = 12`).
  4. `Ledger::save` wrote to a predictable sibling `.dat.tmp` via `File::create` (following pre-existing symlinks) and did not reject symlinked `ledger.dat` targets; `Ledger::load` and `load_ignore_file` read files with no byte ceiling.
  - **Fix applied:** Rejected empty, whitespace-only, and control-character arguments in `cli::parse_protect`, `cli::parse_restore`, `Ledger::protect`, and `restore::step_5000_restore_archive`; clamped serialized `PIC 9(10)` and `PIC 9(15)` fields to `MAX_PIC10_EPOCH` / `MAX_PIC15_BYTES`; hardened `Ledger::save` to reject symlinked target paths and write to PID+sequence-unique `O_EXCL` (`create_new(true)`) temp files before `sync_all()` + atomic `rename()`; capped `Ledger::load` at 64 MiB and `load_ignore_file` at 4 MiB via `File::take`.
- **Where:**
  - [`src/ledger.rs`](../../src/ledger.rs) — `LedgerRecord::to_fixed_line`, `Ledger::load`, `Ledger::load_ignore_file`, `Ledger::save`, `Ledger::protect` (`TGC-LEDGER`).
  - [`src/cli.rs`](../../src/cli.rs) — `parse_protect`, `parse_restore` (`TGC-CLI`).
  - [`src/restore.rs`](../../src/restore.rs) — `step_5000_restore_archive` (`TGC-RESTORE`).
- **Who:**
  - **Affected users/threat model:** CLI/script callers passing empty shell variables (`tgc protect "$VAR"` or `tgc restore "$VAR"`), users with symlinked/tampered state directories, or extreme epoch/size records.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Unvalidated empty inputs violate both fixed-width ledger invariants (bricking subsequent runs) and restore query safety (wildcard restore). Exclusive `O_EXCL` temp files and symlink rejection close arbitrary file overwrite vectors during atomic persistence.

---

### BH2-04 — Nested `<dict>` & XML Comment Shadowing, Double-Unescape Bug, Symlink/Unbounded Read & Missing `--` in `Info.plist` Parser

- **Severity:** High (`CWE-20`: Improper Input Validation, `CWE-59`: Symlink Following, `CWE-88`: Argument Injection, `CWE-770`: Unbounded Read)
- **What:**
  1. `extract_plist_keys` scanned linearly for `<key>` tags without tracking `<dict>` nesting depth or skipping XML comments (`<!-- ... -->`), and unconditionally overwrote `bundle_id`, `bundle_name`, `display_name`, and `executable` with the last occurrence in the file. Any nested `<dict>` (e.g., `CFBundleDocumentTypes`, `NSExtension`) containing `<key>CFBundleName</key>` or `<key>CFBundleIdentifier</key>` silently overwrote the app's real top-level identity, corrupting ownership indexing.
  2. `decode_xml_entities` replaced `&amp;` **first** instead of last, double-unescaping `&amp;lt;` into `<`.
  3. `parse_info_plist` followed symlinked `Info.plist` files, called unbounded `fs::read(path)` (OOM/hang on huge/special targets), and invoked `/usr/bin/plutil -convert xml1 -o - <path>` without `--`.
  - **Fix applied:** Rewrote `extract_plist_keys` to skip `<!-- ... -->` comments, track `<dict>` nesting depth, and extract only the first top-level (`depth == 1`) value per key; fixed `decode_xml_entities` to decode `&amp;` last; rejected symlinked/non-regular `Info.plist` files via `symlink_metadata`, capped reads at 4 MiB via `File::take`, and inserted `--` before `path` in `/usr/bin/plutil`.
- **Where:**
  - [`src/roots.rs`](../../src/roots.rs) — `parse_info_plist`, `extract_plist_keys`, `parse_next_xml_string`, `decode_xml_entities` (`TGC-ROOTS` / `step_1110_index_bundle_plist`).
- **Who:**
  - **Affected users/threat model:** Users with third-party `.app` bundles containing nested document-type/extension dictionaries or untrusted bundles placed under `~/Applications`.
  - **Provenance:** Original pure-Rust `std` fix; zero external crates added.
- **Why:**
  - Accurate owner extraction is the foundation of `tgc`'s Rust-ownership safety model: overwriting an app's true bundle ID or name with a nested dictionary entry causes both false-positive quarantining of real app data and false-negative shielding of unrelated names.

---

### BH2-05 — TUI `panic = "abort"` Crash Vectors (Unchecked Indexing & Integer Underflow) & Terminal Escape Injection

- **Severity:** High (`CWE-125`/`CWE-191`: Out-of-Bounds / Underflow Panic, `CWE-150`: Terminal Escape Sequence Injection)
- **What:**
  1. Because `Cargo.toml` sets `panic = "abort"` in `[profile.release]`, **any panic inside the TUI skips `Drop for Terminal`** and leaves the user's terminal permanently stuck in raw mode (`-icanon -echo -isig`), hidden cursor, and alternate screen buffer.
  2. `src/tui/library_report.rs` directly indexed `state.ledger.quarantined[&finding.path]` and `totals[&finding.identifier.as_str()]` (and `ledger_reports.rs` indexed `totals[&entry.identifier.as_str()]`), which panics if any scan finding is absent from the reconciled map.
  3. `Frame::new`, `Frame::rule`, `Frame::draw_row`, and `Frame::footer` used unchecked subtraction (`columns - 2`, `self.width - 4`, `self.bottom - shortcuts.len() - 1`), panicking on tiny/resized terminals.
  4. `Frame::draw_row` emitted raw characters without filtering control/escape bytes (`\x1b`, `\x07`), permitting ANSI/OSC terminal escape injection from any unescaped label; `ledger_reports.rs` cast `u64` epochs via `as i64`, wrapping extreme timestamps to negative dates.
  - **Fix applied:** Replaced all unchecked `[]` map lookups with `.get()` fallbacks, converted `Frame` dimension math to saturating arithmetic, filtered `ch.is_control()` in `Frame::draw_row`, and replaced `as i64` with `i64::try_from`.
- **Where:**
  - [`src/tui.rs`](../../src/tui.rs) — `Frame::new`, `Frame::rule`, `Frame::draw_row`, `Frame::footer` (`TGC-TUI`).
  - [`src/tui/library_report.rs`](../../src/tui/library_report.rs) — `format_listing`.
  - [`src/tui/ledger_reports.rs`](../../src/tui/ledger_reports.rs) — `format_epoch`, `format_status`, `format_protected`.
- **Who:**
  - **Affected users/threat model:** Interactive macOS terminal users running `tgc` in narrow panes, during partial-error library checks, or against directories containing control characters.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Under `panic = "abort"`, panic-freedom in the TUI is essential to avoid stranding users in a broken TTY; sanitizing control characters at the `Frame::draw_row` boundary provides defense-in-depth against ANSI/OSC injection.

---

### BH2-06 — Dangling-Symlink Trash Archive Clobbering, Unbounded Collision Counter, Empty `TGC_RCLONE_REMOTE`, `~/Library` Symlink Check & Predictable Installer Temp Staging

- **Severity:** Medium (`CWE-59`: Symlink Following, `CWE-377`: Insecure Temporary File, `CWE-190`: Integer Overflow)
- **What:**
  1. `sweeper::step_4300_compact_and_drop` checked `archive_path.exists()` when selecting collision-free `.tar.gz` names. Because `.exists()` returns `false` for a **dangling symlink**, a pre-planted dangling symlink at `~/.tgc_trash/<ts>_<name>.tar.gz` was passed directly to `/usr/bin/tar -czf`, creating/overwriting an arbitrary target outside `~/.tgc_trash`. The collision loop also used unchecked `idx += 1`.
  2. `sweeper::sweep` checked `!entry.path.exists()` instead of `fs::symlink_metadata(&entry.path).is_err()`, silently dropping a quarantined entry replaced by a dangling symlink instead of letting `step_4200_canonical_path_lock` abort with `RC = 12`.
  3. `src/main.rs` treated an empty `TGC_RCLONE_REMOTE=""` environment variable as `Some("")` instead of `None`.
  4. `cache_preview::cache_target` on macOS checked `~/Library/Caches` with `checked_dir` but did not check `~/Library` itself for symlink redirection.
  5. `scripts/install.sh` staged the release binary to predictable `$DEST/tgc.new` (vulnerable to symlink clobbering) and did not automatically enforce the `< 2.88 MB` release binary size discipline.
  - **Fix applied:** Switched existence checks in `src/sweeper.rs` to `fs::symlink_metadata` and bounded collision attempts (`1..=10_000`); filtered blank `TGC_RCLONE_REMOTE` in `src/main.rs`; validated `~/Library` via `checked_dir` on macOS in `src/cache_preview.rs`; updated `scripts/install.sh` to stage via `mktemp "$DEST/.tgc.XXXXXX"` with `trap` cleanup and an explicit `< 2.88 MB` (`3_019_898` bytes) check.
- **Where:**
  - [`src/sweeper.rs`](../../src/sweeper.rs) — `step_4300_compact_and_drop`, `sweep` (`TGC-SWEEPER`).
  - [`src/main.rs`](../../src/main.rs) — `main` (`TGC-MAC`).
  - [`src/cache_preview.rs`](../../src/cache_preview.rs) — `cache_target` (`TGC-CACHE-PREVIEW`).
  - [`scripts/install.sh`](../../scripts/install.sh) — signed macOS installer.
- **Who:**
  - **Affected users/threat model:** Users running `tgc sweep --execute`, `tgc cache-preview`, or `scripts/install.sh` on shared/untrusted filesystems or with blank environment variables.
  - **Provenance:** Original Rust `std` and POSIX `/bin/sh` fixes; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Using `symlink_metadata` consistently across all pre-write checks closes dangling-symlink blind spots, and `mktemp` staging + size enforcement uphold both installer security and `tgc`'s strict `< 2.88 MB` binary ceiling.

---

## Verification Summary

- `cargo check --all-targets`: **0 errors, 0 warnings**.
- `cargo test`: **44 unit tests passed, 0 failed** + **1 integration test (`tests/cache_preview.rs`) passed, 0 failed**.
- Zero-crate invariant: Verified `Cargo.toml` declares zero external crates.
- Signed macOS install (`scripts/install.sh`): Rebuilt release binary (< 2.88 MB), signed with `com.local.tgc`, verified strict `codesign`, and confirmed `~/.local/bin/tgc --version` prints `tgc y2026.4 SV v0.2.2 (PROGRAM-ID: TGC-MAC)`.
