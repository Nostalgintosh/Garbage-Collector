# Garbage Collector (`tgc`) Security & Reliability Bounty Report — 2026-12-21

**Project:** The Garbage Collector (`tgc` — `y2026.10 SV v0.2.7`)  
**Repository:** `Nostalgintosh/Garbage-Collector`  
**Branch:** `bounty/daily-2026-12-21` (branched from `feat/daily-use-guard-mdsegafire-sync` `b58f0af` on `origin/main` `9df91de`)  
**License:** `MIT OR Apache-2.0` (see `BRIEF.md` and `AGENTS.md`)  
**Test Environment:** Isolated temporary directories only (`std::env::temp_dir()`); zero live `~/Library` or `~/.tgc_trash` entries touched  
**Zero-Crate & Binary-Size Invariants:** Pure Rust `std` only (`Cargo.toml` unchanged zero dependencies); stripped release binary size strictly under `2.88 MB`

> **Scope Relative to Prior Bounty Branches:** Previous bounty branches (`bounty/daily-2026-12-09` through `bounty/daily-2026-12-12`, covering `BH-01`–`BH6-04`) and `codex/tgc-release-candidate` (`y2026.9 SV v1.0.0-rc.2`) remain open ahead of `origin/main` (`9df91de`). This pass avoids repeating `BH-01`–`BH6-04` and documents and fixes four distinct new security and reliability defects (`BH7-01`–`BH7-04`), bumping the version cleanly to `y2026.10 SV v0.2.7`.

---

## Executive Summary

| ID | Severity | Subsystem / JCL Step | Status | Regression Test |
| :--- | :--- | :--- | :--- | :--- |
| **BH7-01** | **High** | `TGC-SWEEPER` (`daily_use_skip_reason`, `inspect_activity_bfs`, `src/sweeper.rs`) | **Fixed & Verified** | `sweeper::tests::bh7_daily_use_guard_bfs_and_unreadable_subdir_fail_closed` |
| **BH7-02** | **Medium** | `TGC-CLI` (`parse_args`, `parse_sweep`, `parse_protect`, `parse_restore`, `src/cli.rs`) | **Fixed & Verified** | `cli::tests::bh7_cli_rejects_empty_and_flag_values_and_honors_double_dash` |
| **BH7-03** | **High** | `TGC-ROOTS` (`OwnerIndex::build`, `step_1110_index_bundle_plist`, `step_1150_index_launchd_labels`, `src/roots.rs`) | **Fixed & Verified** | `roots::tests::bh7_indexes_user_launch_agents_and_flags_dangling_info_plist_symlink` |
| **BH7-04** | **Medium** | `TGC-RESTORE`, `TGC-SWEEPER` (`step_5000_restore_archive`, `purge_trash`, `src/restore.rs`, `src/sweeper.rs`) | **Fixed & Verified** | `restore::tests::bh7_restore_preserves_trailing_space_in_manifest_paths`, `sweeper::tests::bh7_daily_use_guard_bfs_and_unreadable_subdir_fail_closed` |

---

## Detailed Findings & Fixes (What, Where, Who, Why)

### BH7-01 — Daily-Use Guard Bypass via DFS Budget Exhaustion, `PermissionDenied` Fail-Open, and Preserved `mtime`s

- **Severity:** High (`CWE-636`: Not Failing Securely / Fail Open, Data Loss Prevention Bypass)
- **What:**
  1. `latest_activity_epoch` traversed subdirectories in LIFO depth-first order (`Vec::pop()`) with a 20,000-entry cutoff. When a target directory held >20,000 old files in one subtree (e.g., an aged blob subdirectory) alongside an actively used sibling file/database modified today, DFS exhausted its budget before visiting the active sibling and returned a stale timestamp, allowing `sweeper::sweep` to delete an actively used folder.
  2. Unreadable subdirectories returning `ErrorKind::PermissionDenied` were silently skipped (`continue`), allowing inaccessible active files to be ignored instead of failing closed.
  3. Only `Metadata::modified()` was checked (ignoring `Metadata::created()` / APFS birthtime), and a single far-future timestamp on one entry masked legitimate recent timestamps under the synthetic clock check (`latest <= now + 300`).
  - **Minimal reproduction:** Create `Library/Caches/com.locked.daily/locked_subdir/active.db`, backdate the parent mtimes, and `chmod 000 locked_subdir`; run `sweeper::sweep` with `force: true`. Previously `com.locked.daily` was staged for sweep (`rep.staged.len() == 1`). Likewise create 15 deep stale files in `a_stale/nested/deeper/` and `b_active/today.db` with `max_entries = 12`.
  - **Fix applied:** Replaced `recently_used_age_secs` / DFS `latest_activity_epoch` with `daily_use_skip_reason` backed by breadth-first traversal `inspect_activity_bfs` (`VecDeque`, `MAX_ENTRIES = 50_000`) checking both `modified()` and `created()` per entry (filtering far-future synthetic timestamps per file), failing closed on `PermissionDenied` subdirectories and entry-budget truncation.
- **Where:**
  - `src/sweeper.rs` (`TGC-SWEEPER` — `sweep`, `daily_use_skip_reason`, `inspect_activity_bfs`, `bh7_daily_use_guard_bfs_and_unreadable_subdir_fail_closed`).
- **Who:**
  - **Affected users/threat model:** Users running `tgc sweep` (including `--force`) against large developer/browser caches or directories containing protected subdirectories whose parent mtimes are older than 30 days.
  - **Provenance:** Original pure-Rust `std` code; preserves `MIT OR Apache-2.0` per `AGENTS.md` and `BRIEF.md`.
- **Why:**
  - A daily-use guard must never fail open when filesystem permissions or traversal limits prevent verifying inactivity, and BFS guarantees shallow siblings across the container are inspected before any deep stale subtree can exhaust the scan budget.

---

### BH7-02 — `TGC-CLI` Global Flag Extraction Past `--`, Empty `--ledger ""`, and Option-Value Stealing

- **Severity:** Medium (`CWE-88`: Improper Neutralization of Argument Delimiters in a Command)
- **What:**
  1. `cli::parse_args` extracted `--no-color` and `--ledger` across all elements of `args`, even after `--` (so `tgc protect -- --no-color` stripped `--no-color` and aborted with a missing-target error, and `tgc restore -- --weird-app` was unparsed cleanly without `--` support in `parse_protect`/`parse_restore`).
  2. Space-separated `--ledger <path>` accepted empty strings (`""`) and flag tokens (`--no-color`), unlike `--ledger=` which rejected empty strings.
  3. `parse_sweep`'s `--rclone-remote <remote>` silently consumed subsequent flags (e.g., `--no-backup`) as the remote string.
  - **Minimal reproduction:** Call `cli::parse_args(&["--ledger", "", "status"])`, `parse_args(&["--ledger", "--no-color", "status"])`, `parse_args(&["sweep", "--rclone-remote", "--no-backup"])`, and `parse_args(&["protect", "--", "--no-color"])`.
  - **Fix applied:** Stopped global flag extraction upon encountering `--` while forwarding `--` to subcommands, added `--` end-of-options handling in `parse_protect` and `parse_restore`, and rejected empty or leading-`-` values after `--ledger` and `--rclone-remote`.
- **Where:**
  - `src/cli.rs` (`TGC-CLI` — `parse_args`, `parse_sweep`, `parse_protect`, `parse_restore`, `bh7_cli_rejects_empty_and_flag_values_and_honors_double_dash`).
- **Who:**
  - **Affected users/threat model:** Shell scripts, wrappers (e.g., Mdsegafire Shell), and CLI users invoking `tgc` with variable paths, empty ledger strings, or leading-dash identifiers.
  - **Provenance:** Original pure-Rust `std` code; no external crates added.
- **Why:**
  - Rejecting flag-stealing and honoring `--` consistently across both global and subcommand parsers eliminates silent misrouting of ledger paths, backup flags, and app targets.

---

### BH7-03 — Unindexed Per-User `~/Library/LaunchAgents` & Dangling `Info.plist` Symlink Bypass in `TGC-ROOTS`

- **Severity:** High (False-Positive Quarantine & Incomplete Owner Auditability)
- **What:**
  1. `OwnerIndex::build` indexed system-wide `/System/Library/Launch{Agents,Daemons}` and `/Library/Launch{Agents,Daemons}`, omitting the user's own `~/Library/LaunchAgents` directory. Active per-user LaunchAgents (`com.user.helper.agent.plist`, `homebrew.mxcl.*`, background helpers without `.app` bundles) were missing from `OwnerIndex`, risking false-positive 30-day quarantine and sweep of their `~/Library` caches and support folders.
  2. `step_1110_index_bundle_plist` checked `if !plist_path.exists() { return; }` before inspecting `Info.plist`. Because `Path::exists()` follows symlinks, a dangling symlink at `<App>.app/Contents/Info.plist` returned `false`, causing `step_1110_index_bundle_plist` to count the bundle without parsing its bundle ID or emitting a `partial_errors` diagnostic.
  3. `step_1150_index_launchd_labels` silently ignored `PermissionDenied` errors instead of recording them in `partial_errors`.
  - **Minimal reproduction:** Populate `$TMP/Library/LaunchAgents/com.user.helper.agent.plist` and run `OwnerIndex::build(&tmp)`; create a dangling symlink at `BrokenLink.app/Contents/Info.plist` and run `step_1100_walk_app_dir`. Previously `has_owner("com.user.helper.agent")` returned `false` and `partial_errors` remained empty.
  - **Fix applied:** Added `home.join("Library").join("LaunchAgents")` to `OwnerIndex::build`, recorded `PermissionDenied` errors in `step_1150_index_launchd_labels`, and switched `step_1110_index_bundle_plist` to inspect `fs::symlink_metadata(&plist_path)` so symlinks (including dangling symlinks) and non-regular files emit explicit `partial_errors`.
- **Where:**
  - `src/roots.rs` (`TGC-ROOTS` — `OwnerIndex::build`, `step_1110_index_bundle_plist`, `step_1150_index_launchd_labels`, `bh7_indexes_user_launch_agents_and_flags_dangling_info_plist_symlink`).
- **Who:**
  - **Affected users/threat model:** macOS users running Homebrew services, per-user daemons, or standalone background agents registered in `~/Library/LaunchAgents`, and operators auditing unreadable bundle metadata.
  - **Provenance:** Original pure-Rust `std` code; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Indexing per-user LaunchAgents matches macOS service reality and prevents active helper data from being orphaned, while checking `symlink_metadata` ensures broken or redirected `Info.plist` files never pass ownership checks silently.

---

### BH7-04 — `manifest.dat` `.trim()` Corrupts Trailing-Space Paths in `TGC-RESTORE` and `TGC-SWEEPER`

- **Severity:** Medium (`CWE-20`: Improper Input Validation / Restore Failure & Manifest Corruption)
- **What:**
  - Both `restore::step_5000_restore_archive` and `sweeper::purge_trash` iterated `manifest.dat` using `let trimmed = line.trim();`. For any swept `~/Library/<category>/<entry>` folder whose name ended with a trailing space (e.g., `com.example.trailing `), `.trim()` stripped the trailing space from `orig_path` when parsing or rewriting `remaining_lines`/`kept`. During `tgc restore`, `/usr/bin/tar` extracted the original directory name with the trailing space while `orig_path.exists()` checked the trimmed name, failing restoration with `error[GC024] (RC = 12)` and corrupting unrelated kept trailing-space lines in `manifest.dat`.
  - **Minimal reproduction:** Archive `Library/Caches/com.example.trailing ` via `step_4300_compact_and_drop`, then invoke `step_5000_restore_archive("com.example.trailing", ...)` (and separately prune another entry via `purge_trash`). Previously `step_5000_restore_archive` returned `Err(12)`.
  - **Fix applied:** Stripped only `\r` (`line.trim_end_matches('\r')`) while checking `record.trim().is_empty()` only for blank-line detection, preserving trailing spaces in both `orig_path` and kept manifest records.
- **Where:**
  - `src/restore.rs` (`TGC-RESTORE` — `step_5000_restore_archive`, `bh7_restore_preserves_trailing_space_in_manifest_paths`).
  - `src/sweeper.rs` (`TGC-SWEEPER` — `purge_trash`, `bh7_daily_use_guard_bfs_and_unreadable_subdir_fail_closed`).
- **Who:**
  - **Affected users/threat model:** Users with third-party app caches or bundle folders whose filenames contain trailing whitespace, causing irreversible restore failures or silent manifest corruption during purge pruning.
  - **Provenance:** Original pure-Rust `std` code; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Path records in line-delimited manifests are exact byte strings (minus the line terminator); trimming arbitrary whitespace corrupts valid APFS directory names.

---

## Verification Summary

- `cargo check --all-targets`: **0 errors, 0 warnings**.
- `cargo test`: **44 unit tests passed, 0 failed** + **1 integration test (`tests/cache_preview.rs`) passed, 0 failed**.
- **Zero-crate invariant:** `Cargo.toml` declares zero external crates (pure Rust `std` only).
- **Signed macOS install (`/Users/nostalgintosh/Developer/tgc/scripts/install.sh`):**
  - Built stripped release binary (`~/.local/bin/tgc`: **537,072 bytes** / ~524 KB), signed with `com.local.tgc` (`certificate leaf = H"c822d9875f3e5cde006a810a9398be11977c40ad"`), strictly under `2.88 MB`.
  - Verified `~/.local/bin/tgc --version` prints `tgc y2026.10 SV v0.2.7 (PROGRAM-ID: TGC-MAC)`.
- **License & Provenance Review (`AGENTS.md` & `BRIEF.md`):** Verified `BRIEF.md` updated for `y2026.10 SV v0.2.7`; no third-party code or copyleft material added; `MIT OR Apache-2.0` preserved.
