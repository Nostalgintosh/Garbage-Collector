# The Garbage Collector (`tgc`) — macOS Edition

**Version:** `y2026.1 SV v0.00.1` (`0.1.0`) · **PROGRAM-ID:** `TGC-MAC`

`tgc` treats the macOS filesystem like Rust's memory model, structured with **COBOL division discipline** and **JCL batch job control**:
- **Ownership:** Every installed `.app` bundle or `$PATH` CLI binary is an **Owner**. Its files in `~/Library/` are **Owned Metadata**.
- **Dangling References:** When an app is removed, its leftover `~/Library/` folders become **dangling references**.
- **30-Hour Drop Delay:** Dangling references enter a **30-hour quarantine** (`108_000` seconds) before `tgc sweep --execute` stages and drops them from disk.
- **Zero External Crates:** Pure Rust `std` only. Stripped release binary is ~430 KB (well under the 2.88 MB dual-floppy ceiling).
- **Safe by Default:** `tgc sweep` runs in `--dry-run` mode unless `--execute` is explicitly passed.
- **COBOL & JCL Conventions:**
  - Explicit `IDENTIFICATION`, `ENVIRONMENT` (`FD LEDGER-FILE`, `FD AUDIT-FILE`, `FD IGNORE-FILE`), `DATA` (`LedgerRecord` with `PIC` clauses), and `PROCEDURE` divisions (`step_1000_index_roots`, `step_2000_scan_library`, `step_3000_update_ledger`, `step_4000_sweep_expired`, `step_9000_emit_sysprint`).
  - Standardized JCL exit codes: `RC = 00` (clean), `RC = 04` (dangling/quarantined warning), `RC = 08` (partial error: permission denied or unreadable `Info.plist`), `RC = 12` (severe error: `ledger.dat` corruption or atomic write failure).
  - Tabular `SYSPRINT` batch summary printed to `stdout` at the end of every run.

## Build

```bash
cargo build --release
```

## Usage

```bash
# Scan installed owners and ~/Library, updating fixed-width ledger.dat
tgc check

# Inspect quarantined references, 30-hour TTL countdowns, and protected rules
tgc status

# Preview expired references ready to drop (dry-run by default)
tgc sweep

# Stage and delete expired dangling references
tgc sweep --execute

# Pin a bundle ID, app name, or path with `'static` lifetime
tgc protect com.example.keepme
tgc protect --list
```

## JCL Job Decks & DD Overrides

```bash
TGC_DD_LEDGER="$HOME/Library/Application Support/tgc/ledger.dat" \
TGC_DD_IGNORE="$HOME/Library/Application Support/tgc/ignore.dat" \
TGC_DD_AUDIT="$HOME/Library/Application Support/tgc/audit.log" \
  tgc sweep --no-color
```

See `jcl/TGCCHECK.jcl`, `jcl/TGCSWEEP.jcl`, `jcl/TGCPROT.jcl`, and `SPEC.md` for full details.
