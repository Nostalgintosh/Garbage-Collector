# Technical Specification: The Garbage Collector (`tgc`) — macOS Edition

**Version:** `y2026.9 SV v1.0.0-rc.2`

The macOS backend implements the cleanup workflow described below. Linux and Windows builds expose `cache-preview` for explicit user-cache measurements. The preview does not infer ownership, write a ledger, or delete files.

## 1. Philosophy & Design ("Acts Like Rust")
**The Garbage Collector (`tgc`)** treats the macOS filesystem like Rust's memory model:
* **Ownership:** Every installed `.app` bundle or CLI binary is an **Owner**. Its files in `~/Library/` are **Owned Metadata**.
* **Dangling References:** When an `.app` is dragged to the Trash, its `~/Library/` folders become **dangling references** (zero active owners).
* **Drop Delay (30-Day TTL):** Instead of immediate deletion, dangling references enter a **30-day quarantine** (`2_592_000` seconds, measured continuously from first detection; `--force` never shortens it) before `tgc` moves them to reversible trash (`~/.tgc_trash/`).
* **Rust-Style Ergonomics:** Subcommands mirror `cargo` (`tgc check`, `tgc status`, `tgc sweep`, `tgc protect`, `tgc restore`, `tgc purge`), and terminal output mimics `rustc` diagnostics (`warning`, `note`, `help`).

### Hard Constraints
* **Size Ceiling:** Strictly under **2.88 MB** (2 × 1.44 MB 3.5" HD floppy disks). Target stripped release binary: **200 KB – 450 KB**.
* **Zero External Crates:** Pure Rust standard library (`std`) only. No `clap`, no `serde`, no `rusqlite`, no `plist` crates.
* **Target Triple:** `aarch64-apple-darwin` (Apple Silicon) and `x86_64-apple-darwin` (Intel).
* **Safe by Default:** All mutating commands (`check`, `sweep`, `purge`) run in `--dry-run` mode unless `--execute` is explicitly passed. A dry-run `check` never writes `ledger.dat`.

---

## 2. Repository & Module Layout
```text
tgc/
├── Cargo.toml
├── SPEC.md
├── launchd/
│   └── com.local.tgc.plist
└── src/
    ├── main.rs        # Entry point, JCL-style Rust job decks & numbered steps
    ├── backup.rs      # Direct Google Drive upload and readback
    ├── cache_cleanup.rs # Per-file macOS age selector and saved plan
    ├── recovery.rs    # Versioned, independent archive recovery record
    ├── cli.rs         # Zero-dependency std::env::args parser
    ├── diag.rs        # rustc-style diagnostics & SYSPRINT summary table
    ├── guard.rs       # TGC-GUARD circuit breakers (step_1900, step_4100, step_4200)
    ├── jcl.rs         # JCL-style Rust batch engine (Job, Dd, Disp, Step, Cond)
    ├── ledger.rs      # Fixed-width ledger.dat, ignore.dat & 30-day TTL math
    ├── restore.rs     # TGC-RESTORE (step_5000 / step_5100) unpack & protect P
    ├── roots.rs       # Depth-3 macOS .app bundle, vendor & $PATH owner indexer
    ├── scanner.rs     # ~/Library walker & immutable system safelist filter
    └── sweeper.rs     # .tar.gz compaction (step_4300), flat manifest.dat & 7-day purge
```

---

## 3. Subcommands & CLI Interface

| Command | Behavior |
| :--- | :--- |
| `tgc check [--execute \| --dry-run] [--verbose]` | Submits `TGCCHECK`: indexes active owners (depth 3), scans `~/Library/`, reconciles `ledger.dat` (written only with `--execute`; never deletes targets), and emits `rustc`-style diagnostics + `SYSPRINT`. |
| `tgc status [--verbose]` | Submits `TGCSTAT`: displays `[P]` protected entries, `[Q]` quarantined entries with remaining 30-day TTL (e.g. `29d 14h`), and reclaimable space. |
| `tgc sweep [--execute] [--force]` | Previews or archives ownerless cache entries after their 30-day quarantine. Other Library categories remain in reports. The default cap is 15 items or 2 GiB. |
| `tgc sweep --aged-caches [--plan FILE] [--execute]` | Previews individual files in recognized macOS cache folders last modified at least 365 days ago. The interactive Aged Caches report uses the same selector. With `--plan`, preview writes the exact paths and file identities to a new file. Apply requires that plan and rechecks cache scope, age, protection, paths and open files. |
| `tgc restore --list` or `tgc restore <archive-id-or-unique-query>` | Lists local archives or restores one explicitly identified archive. Legacy manifest queries work when unique. Existing destinations are protected. |
| `tgc restore --backup-dir DIR <archive-id>` | Verifies and restores a downloaded archive and its recovery record without access to the local manifest, trash or ledger. |
| `tgc purge [--execute] [--force] [--verbose]` | Submits `TGCPURGE`: permanently deletes `~/.tgc_trash/` batches older than 7 days (`604_800` s). Defaults to `--dry-run`. |
| `tgc protect <target> [--remove] [--list]` | Submits `TGCPROT`: pins a path, bundle ID, or app name with `'static` (`P`) lifetime. |

---

## 4. Safety Guardrails & Circuit Breakers
1. **Depth-3 Nested App & Vendor Indexing:** Recursively scans `/Applications` up to depth 3 (catching suites like `/Applications/Autodesk/maya2027/Maya.app`) and indexes vendor names from both `CFBundleIdentifier` and vendor parent directories.
2. **Open File Handle Check (`lsof`):** Before staging a target, `sweeper.rs` checks `/usr/sbin/lsof` for active file handles. In-use folders are skipped (`IN_USE`) with `RC = 04`.
3. **Immutable Safelist:** `com.apple.*`, `group.com.apple.*`, `CloudDocs`, `MobileSync`, `LaunchServices`, and `Application Support/tgc` are unconditionally protected.
4. **Zero-Root Abort (`RC = 12`):** `step_1000_index_roots()` aborts the batch job if fewer than **10** active `.app` bundles are indexed.
5. **Max Sweep Cap (`RC = 12`):** `step_4000_sweep_expired()` refuses to execute if a run exceeds **15 items** or **2 GiB** without explicit `--force`.
6. **Canonical Path Lock:** Resolves `std::fs::canonicalize()` and rejects symlinks before any move or `remove_dir_all`, asserting strict containment inside `$HOME/Library/` (for sweeps) or `~/.tgc_trash/` (for purges).
7. **Archive and verify before deletion.** TGC uses native macOS tar to write a local archive and a versioned recovery record containing the home-relative path, archive size and SHA-256. It syncs the local metadata, preserving the legacy flat manifest. Cloud-backed apply verifies both objects by reading them through a named direct Google Drive rclone backend. A desktop-mounted copy is insufficient. Explicit `--no-backup` uses the same local archive format. Restore extracts into a private staging directory, saves protection and publishes with an exclusive rename. A failed restore keeps the archive and its record. Local purge removes the archive and its accompanying record and prunes the legacy manifest.
8. **Recovery record.** The six UTF-8 lines are the version header `TGC-RECOVERY V1`, exact archive filename, nonzero logical archive length in bytes, SHA-256, transport (`local` or `drive-api`), and original path relative to home. Restore verifies the digest, member root, entry types, path confinement and destination availability before publishing. Keep the archive and its `.tgc-recovery` sibling together.
8. **30-Day Soak Test:** Run `tgc check --execute` and audit `tgc status` for **30 days** before automating `tgc sweep --execute`.

---

## 10. COBOL/JCL Coding Style & Batch Conventions (in Rust)

### Program Structure (COBOL Divisions)
`src/main.rs` and core modules follow explicit COBOL division headers and numbered procedural paragraphs:
* **IDENTIFICATION DIVISION:** Module-level doc header (`//! PROGRAM-ID: TGC-MAC`, `//! VERSION: y2026.9 SV v1.0.0-rc.2`).
* **ENVIRONMENT DIVISION:** `FileDescriptors` mapping `LEDGER-FILE` (`ledger.dat`), `AUDIT-FILE` (`audit.log`), `IGNORE-FILE` (`ignore.dat`), and `TRASH-DIR` (`~/.tgc_trash`).
* **DATA DIVISION (`WORKING-STORAGE`):** Fixed-width `LedgerRecord` with `PIC` clauses (`status: u8 // PIC X(01)`, `orphaned_epoch: u64 // PIC 9(10)`, `last_seen_epoch: u64 // PIC 9(10)`, `size_bytes: u64 // PIC 9(15)`, `identifier: String // PIC X(64)`, `path: PathBuf // PIC X(256)`).
* **PROCEDURE DIVISION:** Sequential numbered paragraphs orchestrated via `src/jcl.rs` (`Job`, `Dd`, `Disp`, `Step`, `Cond`):
  * `step_1000_index_roots()`
  * `step_2000_scan_library()`
  * `step_3000_update_ledger()`
  * `step_4000_sweep_expired()`
  * `step_9000_emit_sysprint()`

### JCL Return Codes (`std::process::ExitCode`)
* **`RC = 00`** — Clean run; zero dangling references found.
* **`RC = 04`** — Warning; dangling references tracked/quarantined or skipped due to open file handles.
* **`RC = 08`** — Partial error; permission denied on a target path or unreadable `Info.plist`.
* **`RC = 12`** — Severe error; circuit breaker tripped (`< 10` apps or sweep cap exceeded), `ledger.dat` corruption, or failed atomic write.

### `SYSPRINT` Job Summary
Every invocation prints a tabular `SYSPRINT` summary to `stdout`: `ROOTS INDEXED`, `TARGETS SCANNED`, `ORPHANS TRACKED`, `ITEMS SWEPT`, `RECLAIMABLE SPACE`, and `FINAL CONDITION CODE (RC)`.
