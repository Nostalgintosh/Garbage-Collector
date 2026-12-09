# Garbage Collector (`tgc`) Security & Reliability Bounty Report — 2026-12-09

**Project:** The Garbage Collector (`tgc` — `y2026.2 SV v0.2.0`)  
**Repository:** `Nostalgintosh/Garbage-Collector`  
**Branch:** `bounty/daily-2026-12-09`  
**License:** `MIT OR Apache-2.0` (see [`BRIEF.md`](../../BRIEF.md))  
**Test Environment:** Isolated temporary directories only (no live `~/Library` or `~/.tgc_trash` entries touched)

---

## Executive Summary

| ID | Severity | Subsystem | Status | Regression Test |
| :--- | :--- | :--- | :--- | :--- |
| **BH-01** | **Critical** | `TGC-RESTORE` (`src/restore.rs`) | **Fixed & Verified** | `restore::tests::restore_blocks_jail_escapes_dangling_symlinks_and_tar_slip` |
| **BH-02** | **High** | `TGC-SWEEPER` (`src/sweeper.rs`), `TGC-BACKUP` (`src/backup.rs`) | **Fixed & Verified** | `sweeper::tests::compacts_and_restores_leading_dash_and_pipe_names_safely`, `backup::tests::rejects_flag_like_rclone_remote_argument_injection` |
| **BH-03** | **High** | `TGC-SWEEPER` (`src/sweeper.rs`), `TGC-RESTORE` (`src/restore.rs`) | **Fixed & Verified** | `sweeper::tests::compacts_and_restores_leading_dash_and_pipe_names_safely` |
| **BH-04** | **High** | `TGC-LEDGER` (`src/ledger.rs`) | **Fixed & Verified** | `ledger::tests::protect_with_trailing_slash_matches_directory_and_children` |
| **BH-05** | **Medium** | `TGC-SWEEPER` (`src/sweeper.rs`), `TGC-BACKUP` (`src/backup.rs`), `TGC-RESTORE` (`src/restore.rs`) | **Hardened + Patch Recommendation** | Partial TOCTOU/sync hardening applied; descriptor-pinned `openat`/`O_NOFOLLOW` documented below |

All **42 unit tests** and **1 integration test** pass (`cargo test`), `cargo build` succeeds with zero warnings, and `Cargo.toml` remains strictly zero-crate (pure Rust `std`).

---

## Detailed Findings & Fixes (What, Where, Who, Why)

### BH-01 — Archive Slip, Trash/Library Jail Escape, and Dangling Symlink Overwrite in `tgc restore`

- **Severity:** Critical (`CWE-22`: Path Traversal, `CWE-59`: Improper Link Resolution, OWASP A01: Broken Access Control)
- **What:**
  1. `step_5000_restore_archive` constructed `archive_path = trash_dir.join(&archive_name)` directly from `manifest.dat` without validating `archive_name` or locking it via `guard::step_4210_canonical_trash_lock`. A relative path (`../outside.tar.gz`) or absolute path (`/tmp/evil.tar.gz`) escaped `~/.tgc_trash` and allowed reading and unlinking arbitrary files.
  2. `orig_path` from `manifest.dat` was never verified against `sweeper::verify_safe_target` or the canonical `~/Library/` jail. An entry pointing to `~/.ssh/...` or outside `~/Library` caused `restore` to create parent directories and extract there.
  3. `orig_path.exists()` follows symlinks and returns `false` for a dangling symlink, allowing `tar -xzf` to overwrite/extract over a pre-planted dangling symlink.
  4. `/usr/bin/tar -xzf <archive_path> -C <parent_dir>` ran without inspecting archive members first. A tampered archive mapped to `~/Library/Caches/com.example.oldapp` could contain sibling entries (e.g., `com.apple.Safari/pwn.txt`) or escaping symlinks (`com.example.oldapp/escape -> /tmp`), overwriting arbitrary sibling folders inside `~/Library/<category>` or escaping via symlink chains.
  - **Fix applied:** Validated `archive_name` as a single normal filename and locked `archive_path` with `guard::step_4210_canonical_trash_lock`; validated `orig_path` with `sweeper::verify_safe_target`; switched existence check to `fs::symlink_metadata(&orig_path).is_ok()`; rejected symlinked `~/Library` or category parent directories and confirmed canonical containment; added `validate_archive_members` using `/usr/bin/tar -tzf` and `/usr/bin/tar -tvzf` before extraction to require every entry to remain under `<expected_root>` and reject device nodes, hardlinks, and absolute or `..` symlinks; added `sync_all()` before atomically renaming `manifest.dat.tmp`.
- **Where:**
  - [`src/restore.rs`](../../src/restore.rs) — `step_5000_restore_archive` and new `validate_archive_members` (`TGC-RESTORE`).
- **Who:**
  - **Affected users/operators:** Any macOS user running `tgc restore` when `~/.tgc_trash/manifest.dat` or a `.tar.gz` archive has been tampered with by a local process, synced from a compromised backup, or corrupted by manifest injection (see BH-03).
  - **Provenance:** Original pure-Rust `std` implementation; preserves `MIT OR Apache-2.0` licensing per [`AGENTS.md`](../../AGENTS.md).
- **Why:**
  - `tgc` enforces strict `TGC-GUARD` jails during sweep and purge, but `TGC-RESTORE` omitted symmetric confinement checks on its inputs and archive payloads. Without pre-extraction archive allow-listing and canonical boundary checks, a single untrusted manifest line or crafted archive breaks `~/Library` containment and enables arbitrary file creation or sibling data destruction.

---

### BH-02 — CLI Argument Injection into `/usr/bin/tar` and `rclone`

- **Severity:** High (`CWE-88`: Improper Neutralization of Argument Delimiters in a Command, OWASP A03: Injection)
- **What:**
  1. `step_4300_compact_and_drop` executed `/usr/bin/tar -czf <archive> -C <parent_dir> <name>` without the `--` end-of-options separator before `<name>`. On macOS APFS, valid directory/file names starting with `-` (e.g., `--exclude=secret`, `-T`, `-s`) were parsed by `bsdtar` as command-line flags instead of member names, causing sweep failures or option injection.
  2. `step_4350_backup_to_gdrive` executed `rclone copy --checksum <archive_path> <remote>` without `--` or validating that `remote` does not start with `-` (e.g., `--config=/tmp/evil.conf`).
  - **Fix applied:** Added `.arg("--")` before `.arg(name)` in `src/sweeper.rs` and `.args(["copy", "--checksum", "--"])` plus explicit rejection of empty, leading-`-`, or control-character `rclone_remote` values in `src/backup.rs`.
- **Where:**
  - [`src/sweeper.rs`](../../src/sweeper.rs) — `step_4300_compact_and_drop` (`TGC-SWEEPER`).
  - [`src/backup.rs`](../../src/backup.rs) — `step_4350_backup_to_gdrive` (`TGC-BACKUP`).
- **Who:**
  - **Affected users/threat model:** Users running scheduled `tgc sweep --execute` jobs against `~/Library` directories containing app-created files starting with `-`, or operators passing untrusted/misconfigured `--rclone-remote` arguments.
  - **Provenance:** Original pure-Rust `std` fix; no external crates added.
- **Why:**
  - POSIX CLI tools interpret positional tokens beginning with `-` as options unless preceded by `--`. Because `~/Library` entry names originate from third-party applications, omitting `--` lets an application name inject flags into `/usr/bin/tar` during unattended sweeps.

---

### BH-03 — Manifest Delimiter (`|`) Breakage and Newline Injection in `manifest.dat`

- **Severity:** High (`CWE-93`: Improper Neutralization of CRLF Sequences / `CWE-74`: Injection)
- **What:**
  1. `step_4300_compact_and_drop` built `archive_name = format!("{timestamp}_{name}.tar.gz")` and wrote raw `"{archive_name}|{locked_target}"` to `manifest.dat`, even though `TGC-LEDGER` explicitly supports `|` inside macOS filenames (e.g., `App | Special`). Because `restore.rs` parses lines via `splitn(2, '|')` and `purge_trash` uses `split('|').next()`, any `|` in `name` split inside `archive_name`, permanently breaking `tgc restore` (`GC022: archive file missing on disk`) and leaving stale entries in `manifest.dat` after purge.
  2. Filenames containing control characters (`\n`, `\r`, `\0`) could break line framing and inject forged `<archive>|<path>` lines into `manifest.dat` or forged tab-separated rows into `audit.log`.
  - **Fix applied:** Added `sanitize_archive_component` in `src/sweeper.rs` so generated archive filenames replace `|`, `/`, `\`, and control characters with `_` (preserving backward compatibility with `<ARCHIVE_FILENAME>|<ORIGINAL_ABS_PATH>` while allowing `|` inside `orig_path` to round-trip cleanly via `splitn(2, '|')`); rejected control characters in `verify_safe_target` and `step_4300_compact_and_drop`.
- **Where:**
  - [`src/sweeper.rs`](../../src/sweeper.rs) — `sanitize_archive_component`, `step_4300_compact_and_drop`, and `verify_safe_target` (`TGC-SWEEPER`).
- **Who:**
  - **Affected users:** macOS users whose apps store `~/Library` folders containing `|` (inability to restore swept data) and users exposed to maliciously named entries injecting forged manifest/audit lines.
  - **Provenance:** Original pure-Rust `std` fix; preserves `MIT OR Apache-2.0`.
- **Why:**
  - Flat delimited records fail whenever the unescaped key contains the field delimiter (`|`) or record delimiter (`\n`). Sanitizing the archive key and rejecting control-character targets eliminates both restore data-loss and line-injection attacks without breaking existing `manifest.dat` files.

---

### BH-04 — Trailing Slash in `tgc protect` Silently Bypasses Protection

- **Severity:** High (Data-Loss Logic Defect)
- **What:**
  - When a user pins a folder using standard shell tab-completion (e.g., `tgc protect "~/Library/Application Support/SomeTool/"`), `Ledger::is_protected` compared `target_lower == path_lower` and `path_lower.starts_with(&format!("{target_lower}/"))` without stripping trailing `/` characters. Because directory scanner paths carry no trailing slash, `is_protected` returned `false`, failing to evict the directory from quarantine and allowing it to be swept after 30 days.
  - **Fix applied:** Added `trim_trailing_slashes` normalization in `src/ledger.rs` for `path_lower`, `canon_path_lower`, `target_lower`, and `canon_target_lower` (also canonicalizing `expanded` when present on disk so symlinked roots like `/var` vs `/private/var` match reliably).
- **Where:**
  - [`src/ledger.rs`](../../src/ledger.rs) — `Ledger::is_protected` and `trim_trailing_slashes` (`TGC-LEDGER`).
- **Who:**
  - **Affected users:** macOS CLI users who tab-complete paths into `tgc protect` or write trailing-slash directory entries in `ignore.dat`.
  - **Provenance:** Original pure-Rust `std` fix; no external crates added.
- **Why:**
  - `zsh` and `bash` append `/` on directory completion by default. Silently failing to match a user-pinned `[P]` Protected directory directly undermines `tgc`'s data-preservation contract.

---

### BH-05 — Pre-Delete Symlink Re-Check, Backup Cleanup, and Deferred TOCTOU Patch Recommendation

- **Severity:** Medium (`CWE-367`: Time-of-Check Time-of-Use Race Condition)
- **What:**
  - **Hardening applied now:**
    1. In `src/sweeper.rs` (`step_4300_compact_and_drop`), replaced `locked_target.is_dir()` (which follows symlinks) with `fs::symlink_metadata(locked_target)` right before deletion, aborting with `RC = 12` if the target was swapped for a symlink during the `tar` + Google Drive upload window.
    2. In `src/backup.rs` (`step_4350_backup_to_gdrive`), rejected overwriting a symlink destination inside `tgc_backups` and removed partial/mismatched backup copies on verification failure.
    3. In `src/sweeper.rs` (`purge_trash`) and `src/restore.rs` (`step_5000_restore_archive`), added `sync_all()` to `manifest.dat.tmp` prior to atomic rename.
  - **Deferred Patch Recommendation (requires `unsafe` macOS `libc` FFI — left for maintainer review):**
    - A residual OS-level TOCTOU window remains whenever path strings are passed to `/usr/bin/tar` and `fs::remove_dir_all` after `step_4200_canonical_path_lock` if an attacker has write access to parent directories inside `~/Library`.
    - **Recommended design/patch:**
      1. Introduce a small, audited `#[cfg(target_os = "macos")]` POSIX module binding `openat`, `O_DIRECTORY | O_NOFOLLOW`, `unlinkat`, and `fstatat` (via direct `extern "C"` declarations to preserve zero external crates).
      2. Open `~/Library` and the category directory with `O_NOFOLLOW | O_DIRECTORY`, pin the target directory fd, verify `fstat` matches `(st_dev, st_ino)` before compaction and again before `unlinkat`-based recursive removal.
      3. For `tar`, pass `-C /dev/fd/<dir_fd>` (or stage via atomic `renameat` into a private `0700` staging subdirectory inside `~/.tgc_trash` before archiving and deleting, eliminating concurrent mutation during `tar` and Google Drive upload).
- **Where:**
  - [`src/sweeper.rs`](../../src/sweeper.rs) (`step_4300_compact_and_drop`, `purge_trash`), [`src/backup.rs`](../../src/backup.rs) (`step_4350_backup_to_gdrive`), [`src/restore.rs`](../../src/restore.rs) (`step_5000_restore_archive`).
- **Who:**
  - **Affected users/maintainers:** High-threat macOS environments where untrusted background processes run under the same UID concurrently with `launchd`-scheduled sweeps.
- **Why:**
  - Compaction and Google Drive backup can take seconds for multi-hundred-MB directories. Re-stating without following symlinks narrows the window immediately using safe `std`, while an atomic `renameat`-into-`0700`-staging design eliminates the race entirely once reviewed for `unsafe` FFI and APFS cross-volume semantics.

---

## Verification & Git Status

- `cargo test`: **42 passed, 0 failed** (unit) + **1 passed, 0 failed** (`tests/cache_preview.rs`).
- `cargo build`: **Succeeded** with zero compiler warnings.
- **Zero-crate invariant:** Verified unchanged in [`Cargo.toml`](../../Cargo.toml).
- **Remote PR Note:** `gh auth status` reported an expired/invalid keyring token for `Nostalgintosh`; changes are committed locally on branch `bounty/daily-2026-12-09`. Run `gh auth refresh -h github.com` to enable automated branch pushing and PR creation on subsequent scheduled runs.
