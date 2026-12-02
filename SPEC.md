# Technical Specification: The Garbage Collector (`tgc`) — macOS Edition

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
├── launchd/
│   └── com.local.tgc.plist
└── src/
    ├── main.rs        # Entry point & command dispatcher
    ├── cli.rs         # Zero-dependency std::env::args parser
    ├── diag.rs        # rustc-style formatted terminal diagnostics
    ├── ledger.rs      # Flat-file state database & 30-hour TTL math
    ├── roots.rs       # macOS .app bundle & $PATH owner indexer
    ├── scanner.rs     # ~/Library walker & safelist filter
    └── sweeper.rs     # Atomic staging/deletion & audit logging
```

---

## 3. Subcommands & CLI Interface

| Command | Behavior |
| :--- | :--- |
| `tgc check [--verbose]` | Indexes active owners (`.app` bundles + `$PATH` binaries), scans `~/Library/`, reconciles the quarantine ledger (adding new dangling references with a 30-hour TTL and resurrecting any that regained an owner), and prints `rustc`-style diagnostics. Read-only with respect to target files. |
| `tgc status [--verbose]` | Displays the current quarantine ledger: active quarantined entries, remaining TTL, expired items ready to drop, protected (`'static`) rules, and total reclaimable bytes. |
| `tgc sweep [--execute] [--force] [--verbose]` | Drops quarantined entries whose 30-hour TTL (`108_000` s) has elapsed. Defaults to `--dry-run` unless `--execute` is explicitly passed. `--force` bypasses the 30-hour wait while still enforcing the safelist and protected list. |
| `tgc protect <target> [--remove] [--list]` | Pins a path, bundle ID, or app name with `'static` lifetime so `tgc` never quarantines or drops it. |

Global flags: `-h`/`--help`, `-V`/`--version`, `--no-color`, `--ledger <path>`.

---

## 4. State Ledger & Audit Log
* **Ledger Path:** `~/Library/Application Support/tgc/ledger.tsv`
* **Format:** Line-oriented TSV with `# tgc-ledger v1` header.
  * `Q\t<first_seen>\t<last_seen>\t<size_bytes>\t<identifier>\t<escaped_path>`
  * `P\t<added_at>\t<escaped_target>`
* **Atomicity:** Ledger updates write to a sibling `.tmp` file, flush via `sync_all()`, and atomically replace via `rename()`.
* **Audit Log:** `~/Library/Application Support/tgc/audit.log` records every dry-run and executed sweep action.

---

## 5. Safety Guarantees
1. **Built-in Safelist:** All `com.apple.*`, Apple system directories, `tgc` state, keychains, fonts, and core macOS subsystems are unconditionally excluded.
2. **Boundary Enforcement:** `sweeper.rs` verifies every target is strictly a child of a scanned `~/Library/<category>/` directory (never `~/Library` itself, never a category root, never following symlinks outside).
3. **Atomic Staging:** On `--execute`, targets are moved into `~/Library/Application Support/tgc/staging/<epoch>/` before recursive removal.
