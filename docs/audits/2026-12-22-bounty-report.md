# Garbage Collector (`tgc`) Security & Reliability Bounty Report — 2026-12-22

**Project:** The Garbage Collector (`tgc` — `y2026.11 SV v0.2.8`)  
**Repository:** `Nostalgintosh/Garbage-Collector`  
**Branch:** `bounty/daily-2026-12-22` (branched from `bounty/daily-2026-12-21` `1e86449` on `origin/main` `9df91de`)  
**License:** `MIT OR Apache-2.0` (see `BRIEF.md` and `AGENTS.md`)  
**Test Environment:** Isolated temporary directories only (`std::env::temp_dir()`); zero live `~/Library` or `~/.tgc_trash` entries touched  
**Zero-Crate & Binary-Size Invariants:** Pure Rust `std` only (`Cargo.toml` unchanged zero dependencies); stripped release binary size strictly under `2.88 MB`

> **Scope Relative to Prior Bounty Branches:** Previous passes covered `BH-01`–`BH6-04` (`bounty/daily-2026-12-09`–`2026-12-12`) and `BH7-01`–`BH7-04` (`bounty/daily-2026-12-21`). This pass addresses two newly discovered defects (`BH8-01`–`BH8-02`) without repeating prior findings, bumping the project version to `y2026.11 SV v0.2.8`.

---

## Executive Summary

| ID | Severity | Subsystem / JCL Step | Status | Regression Test |
| :--- | :--- | :--- | :--- | :--- |
| **BH8-01** | **High** | `TGC-SWEEPER` (`inspect_activity_bfs`, `src/sweeper.rs`) | **Fixed & Verified** | `sweeper::tests::bh8_daily_use_guard_fails_closed_on_0444_dir_lstat_permission_denied` |
| **BH8-02** | **Medium** | `TGC-MAC`, `TGC-LEDGER` (`render_inventory_lines`, `expand_tilde`, `src/main.rs`, `src/ledger.rs`) | **Fixed & Verified** | `tests::bh8_inventory_expands_tilde_protected_paths` |

---

## Detailed Findings & Fixes (What, Where, Who, Why)

### BH8-01 — Daily-Use Guard Fail-Open on `0o444` Non-Executable Subdirectories (`lstat` `PermissionDenied`)

- **Severity:** High (`CWE-636`: Not Failing Securely / Fail Open, Data Loss Prevention Bypass)
- **What:**
  - `sweeper::inspect_activity_bfs` handled `PermissionDenied` when opening a directory (`fs::read_dir(&dir)`), but when a subdirectory had read permission without execute/search permission (e.g., `chmod 0444`), `fs::read_dir` succeeded while `fs::symlink_metadata(&p)` (`lstat`) and directory-entry iteration failed with `ErrorKind::PermissionDenied`. `inspect_activity_bfs` silently skipped those failures (`let Ok(meta) = fs::symlink_metadata(&p) else { continue; }` and `entries.flatten()`), failing open and allowing `sweeper::sweep` (including `--force`) to delete directories containing unreadable active files when parent timestamps were older than 30 days.
  - **Minimal reproduction:** Create `Library/Caches/com.ro.nonexec/sub444/active.db`, backdate `sub444` and `com.ro.nonexec` mtimes to `2020`, `chmod 0444 sub444`, and call `sweeper::sweep` with `force: true`. Previously `com.ro.nonexec` was staged (`rep.staged.len() == 1`).
  - **Fix applied:** Replaced `entries.flatten()` and `let Ok(meta) = fs::symlink_metadata(&p) else { continue; }` inside `inspect_activity_bfs` with explicit `match` checks returning `ActivityCheck::ProtectedReason(...)` whenever directory iteration or `symlink_metadata` fails with `ErrorKind::PermissionDenied`.
- **Where:**
  - `src/sweeper.rs` (`TGC-SWEEPER` — `inspect_activity_bfs`, `bh8_daily_use_guard_fails_closed_on_0444_dir_lstat_permission_denied`).
- **Who:**
  - **Affected users/threat model:** Users running `tgc sweep` against downloaded/hardened app caches or directories whose subdirectories carry `0o444`/`0o400` permissions preventing `lstat`.
  - **Provenance:** Original pure-Rust `std` code; preserves `MIT OR Apache-2.0` per `AGENTS.md` and `BRIEF.md`.
- **Why:**
  - Any inability to inspect timestamps inside a candidate subtree means inactivity cannot be proven; failing closed guarantees daily/active data in non-executable subdirectories is never silently staged for removal.

---

### BH8-02 — `tgc inventory --format jsonl` Silently Drops `~/...` Pinned Protected Rules (`P`)

- **Severity:** Medium (`CWE-20`: Improper Input Normalization, Shell Integration Desynchronization)
- **What:**
  - `tgc protect "~/Library/Caches/com.example.tilde"` (the recommended CLI syntax) persists `path = PathBuf::from("~/Library/Caches/com.example.tilde")` in `ledger.dat`. `render_inventory_lines` (and `submit_inventory_job`) filtered `ledger.protected` strictly with `if rec.path.is_absolute()`, silently dropping every `~/...` and `~` pinned rule from `tgc inventory --format jsonl` and plain inventory output. Downstream integrations (`Mdsegafire Shell`) therefore omitted `[TGC PROTECTED · pinned]` status when syncing via `tgc inventory --format jsonl`.
  - **Minimal reproduction:** Pin `~/Library/Caches/com.example.tilde` via `ledger.protect(...)` and call `render_inventory_lines(&ledger, &home, now, true)`. Previously `lines.len() == 0`.
  - **Fix applied:** Reused `ledger::expand_tilde` (`pub(crate)` in `src/ledger.rs`) inside `render_inventory_lines` (`src/main.rs`) to resolve `~/...` and `~` paths against `home` before checking `is_absolute()`, emitting resolved protected paths cleanly while keeping bare bundle-ID/name rules out of path inventory.
- **Where:**
  - `src/main.rs` (`TGC-MAC` — `submit_inventory_job`, `render_inventory_lines`, `bh8_inventory_expands_tilde_protected_paths`).
  - `src/ledger.rs` (`TGC-LEDGER` — `expand_tilde`).
- **Who:**
  - **Affected users/threat model:** Users pinning directories with `~/` in `tgc protect` and inspecting them in `Mdsegafire Shell` (`mdgs`).
  - **Provenance:** Original pure-Rust `std` code; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Consistent tilde expansion across `Ledger::is_protected` and `tgc inventory` ensures `Mdsegafire Shell` and `tgc` agree on every path-scoped protection pin.

---

## Verification Summary

- `cargo check --all-targets`: **0 errors, 0 warnings**.
- `cargo test`: **46 unit tests passed, 0 failed** + **1 integration test (`tests/cache_preview.rs`) passed, 0 failed**.
- **Zero-crate invariant:** `Cargo.toml` declares zero external crates (pure Rust `std` only).
- **Signed macOS install (`/Users/nostalgintosh/Developer/tgc/scripts/install.sh`):**
  - Built stripped release binary (`~/.local/bin/tgc`: **553,456 bytes** / ~540 KB), signed with `com.local.tgc` (`certificate leaf = H"c822d9875f3e5cde006a810a9398be11977c40ad"`), strictly under `2.88 MB`.
  - Verified `~/.local/bin/tgc --version` outputs `tgc y2026.11 SV v0.2.8 (PROGRAM-ID: TGC-MAC)`.
- **License & Provenance Review (`AGENTS.md` & `BRIEF.md`):** Verified `BRIEF.md` updated for `y2026.11 SV v0.2.8`; no third-party code or copyleft material added; `MIT OR Apache-2.0` preserved.
