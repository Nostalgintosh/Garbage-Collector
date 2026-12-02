# Technical Specification: The Garbage Collector (`tgc`) — macOS Edition

**Version:** `y2026.1 SV v0.00.1` (`0.1.0`)

## 1. Philosophy & Design ("Acts Like Rust")
**The Garbage Collector (`tgc`)** treats the macOS filesystem like Rust's memory model:
* **Ownership:** Every installed `.app` bundle or CLI binary is an **Owner**. Its files in `~/Library/` are **Owned Metadata**.
* **Dangling References:** When an `.app` is dragged to the Trash, its `~/Library/` folders become **dangling references** (zero active owners).
* **Drop Delay (30-Hour TTL):** Instead of immediate deletion, dangling references enter a **30-hour quarantine** (`108_000` seconds) before `tgc` drops them from disk.
* **Rust-Style Ergonomics:** Subcommands mirror `cargo` (`tgc check`, `tgc status`, `tgc sweep`, `tgc protect`), and terminal output mimics `rustc` diagnostics (`warning`, `note`, `help`).

### Hard Constraints
* **Size Ceiling:** Strictly under **2.88 MB** (2 × 1.44 MB 3.5" HD floppy disks). Target stripped release binary: **200 KB – 400 KB**.
* **Zero External Crates:** Pure Rust standard library (`std`) only. No `clap`, no `serde`, no `rusqlite`, no `plist` crates.
* **Target Triple:** `aarch64-apple-darwin` (Apple Silicon) and `x86_64-apple-darwin` (Intel).
* **Safe by Default:** All mutating commands run in `--dry-run` mode unless `--execute` is explicitly passed.

---

## 2. Repository & Module Layout
```text
tgc/
├── Cargo.toml
├── SPEC.md
├── jcl/
│   ├── TGCCHECK.jcl
│   ├── TGCPROT.jcl
│   └── TGCSWEEP.jcl
├── launchd/
│   └── com.local.tgc.plist
└── src/
    ├── main.rs        # Entry point & numbered COBOL/JCL step dispatcher
    ├── cli.rs         # Zero-dependency std::env::args parser
    ├── diag.rs        # rustc-style diagnostics & SYSPRINT summary table
    ├── ledger.rs      # Fixed-width ledger.dat, ignore.dat & 30-hour TTL math
    ├── roots.rs       # macOS .app bundle & $PATH owner indexer
    ├── scanner.rs     # ~/Library walker & safelist filter
    └── sweeper.rs     # Atomic staging/deletion & audit logging
```

---

## 3. Subcommands & CLI Interface

| Command | Behavior |
| :--- | :--- |
| `tgc check [--verbose]` | Indexes active owners (`.app` bundles + `$PATH` binaries), scans `~/Library/`, reconciles `ledger.dat` (adding new dangling references with a 30-hour TTL and resurrecting any that regained an owner), and prints `rustc`-style diagnostics + `SYSPRINT`. Read-only with respect to target files. |
| `tgc status [--verbose]` | Displays the current quarantine ledger: active quarantined entries, remaining TTL, expired items ready to drop, protected (`'static`) rules, `ignore.dat` rules, and total reclaimable bytes. |
| `tgc sweep [--execute] [--force] [--verbose]` | Drops quarantined entries whose 30-hour TTL (`108_000` s) has elapsed. Defaults to `--dry-run` unless `--execute` is explicitly passed. `--force` bypasses the 30-hour wait while still enforcing the safelist and protected list. |
| `tgc protect <target> [--remove] [--list]` | Pins a path, bundle ID, or app name with `'static` lifetime so `tgc` never quarantines or drops it. |

Global flags: `-h`/`--help`, `-V`/`--version`, `--no-color`, `--ledger <path>`.

---

## 4. Safety Guarantees
1. **Built-in Safelist:** All `com.apple.*`, Apple system directories, `tgc` state, keychains, fonts, and core macOS subsystems are unconditionally excluded.
2. **Boundary Enforcement:** `sweeper.rs` verifies every target is strictly a direct child of a scanned `~/Library/<category>/` directory (never `~/Library` itself, never a category root, never following symlinks outside).
3. **Atomic Staging & Ledger Writes:** Ledger updates write to `ledger.dat.tmp`, call `sync_all()`, and atomically `rename()` over `ledger.dat`. On `--execute`, sweep targets are atomically staged via `rename()` into `~/Library/Application Support/tgc/staging/<epoch>/` before recursive removal.

---

## 10. COBOL/JCL Coding Style & Batch Conventions (in Rust)

### Program Structure (COBOL Divisions)
`src/main.rs` and core modules are organized using explicit COBOL division headers and numbered procedural paragraphs:
* **IDENTIFICATION DIVISION:** Module-level doc header (`//! PROGRAM-ID: TGC-MAC`, `//! VERSION: y2026.1 SV v0.00.1 (0.1.0)`).
* **ENVIRONMENT DIVISION:** File descriptors (`FD`) in `FileDescriptors` mapping logical names (`LEDGER-FILE`, `AUDIT-FILE`, `IGNORE-FILE`) to macOS paths (with `TGC_DD_LEDGER`, `TGC_DD_AUDIT`, `TGC_DD_IGNORE` overrides).
* **DATA DIVISION (`WORKING-STORAGE`):** Fixed-width record struct (`LedgerRecord`) with explicit `PIC` clauses (`status: u8 // PIC X(01)`, `orphaned_epoch: u64 // PIC 9(10)`, `last_seen_epoch: u64 // PIC 9(10)`, `size_bytes: u64 // PIC 9(15)`, `identifier: String // PIC X(64)`, `path: PathBuf // PIC X(256)`).
* **PROCEDURE DIVISION:** Sequential, numbered step functions:
  * `step_1000_index_roots()`
  * `step_2000_scan_library()`
  * `step_3000_update_ledger()`
  * `step_4000_sweep_expired()`
  * `step_9000_emit_sysprint()`

### Batch Execution & Mainframe Return Codes (JCL Style)
Each `tgc` invocation exits with standardized JCL return codes (`std::process::ExitCode`):
* **`RC = 00`** — Clean run; zero dangling references found.
* **`RC = 04`** — Warning; dangling references detected or quarantined (30-hour timer active).
* **`RC = 08`** — Partial error; permission denied on a target path or unreadable `Info.plist`.
* **`RC = 12`** — Severe error; `ledger.dat` corruption or failed atomic write.

### `SYSPRINT` Job Summary
At the end of every run, `tgc` prints a tabular batch summary to `stdout`:
* `ROOTS INDEXED`
* `TARGETS SCANNED`
* `ORPHANS TRACKED`
* `ITEMS SWEPT`
* `FINAL CONDITION CODE (RC)`
