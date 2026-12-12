# TGC design discussion

## Name and purpose

The Garbage Collector takes its name from the programming concept of identifying objects that no longer have an owner. TGC applies that idea to app data left behind on a filesystem. The executable is written in Rust. Its division headers and numbered procedures follow COBOL conventions, and its batch jobs use JCL-style steps, condition checks, and return codes.

## Quarantine and cleanup

- A scheduled check can update the ledger. Only an explicitly executed sweep removes originals.
- The 30-day window starts when each potential orphan is first recorded. The legacy cache sweep rechecks ownership, respects protected entries, checks for open file handles, and enforces path boundaries. The opt-in 365-day cache selector uses individual file modification times and applies only an explicit saved preview. A normal batch is capped at 15 items or 2 GiB.
- Before removing an original, TGC creates a reversible archive, checks the backup through the configured backup path when required, and syncs the restore manifest. A mounted backup readback verifies the local copy. Cloud upload needs separate confirmation.
- The validation dry run found zero eligible candidates and removed zero bytes. Candidate totals describe logical file sizes. Sparse files, compression, and retained archives can make actual recovery differ from that total.
- For future cleanup backends, the discussion identified incomplete ownership or file-use checks as reasons to preserve a candidate. Each backend should also validate filesystem boundaries and demonstrate restore before cleanup is enabled.

## Validation and platform scope

The macOS build passed a disposable archive-and-restore test and preserved the original in a backup failure test. The signed installer uses a stable code-signing identity across rebuilds. Native Linux and Windows checks passed for the read-only cache preview and release builds. Cleanup and restore currently use the macOS backend.

## Release and licensing

The release label pairs a year and sequence with a software version, as in `y2026.9 SV v1.0.0-rc.2`. The [changelog](../CHANGELOG.md) records release changes. The [BRIEF](../BRIEF.md) records provenance and explains the choice of MIT or Apache 2.0. Similar cleanup tools informed the comparison. The implementation uses original Rust code.
