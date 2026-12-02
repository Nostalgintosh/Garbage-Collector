# The Garbage Collector (`tgc`) — macOS Edition

**Version:** `y2026.1 SV v0.00.1`

`tgc` treats the macOS filesystem like Rust's memory model, structured with **COBOL division discipline** and **JCL batch job control**:
- **Ownership:** Every installed `.app` bundle or `$PATH` CLI binary is an **Owner**. Its files in `~/Library/` are **Owned Metadata**.
- **Dangling References:** When an app is removed, its leftover `~/Library/` folders become **dangling references**.
- **30-Hour Drop Delay:** Dangling references enter a **30-hour quarantine** (`108_000` seconds) before `tgc sweep --execute` stages and drops them from disk.
- **Zero External Crates:** Pure Rust `std` only. Stripped release binary is ~430 KB (well under the 2.88 MB dual-floppy ceiling).
- **Safe by Default:** `tgc sweep` runs in `--dry-run` mode unless `--execute` is explicitly passed.
- **COBOL & JCL Architecture:** Every Rust module follows `IDENTIFICATION`, `ENVIRONMENT`, `DATA`, and `PROCEDURE` divisions with numbered batch steps (`0000-MAIN-CONTROL` through `9000-TERMINATE-JOB`), JCL DD-style environment overrides (`TGC_DD_LEDGER`, `TGC_DD_AUDIT`), `IEF142I` step condition codes (`COND CODE 0000 / 0004 / 0008 / 0012`), and z/OS-style job decks in `jcl/`.

## Build

```bash
cargo build --release
```

## Usage

```bash
# Scan installed owners and ~/Library, updating the quarantine ledger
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
TGC_DD_LEDGER="$HOME/Library/Application Support/tgc/ledger.tsv" \
TGC_DD_AUDIT="$HOME/Library/Application Support/tgc/audit.log" \
  tgc sweep --no-color
```

See `jcl/TGCCHECK.jcl`, `jcl/TGCSWEEP.jcl`, `jcl/TGCPROT.jcl`, and `SPEC.md` for full details.
