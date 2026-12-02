//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-MAC
//!   VERSION:      y2026.1 SV v0.00.1 (0.1.0)
//!   DATE-WRITTEN: 2026-12-02
//!   REMARKS:      THE GARBAGE COLLECTOR (TGC) — MACOS EDITION.
//!                 TREATS ~/Library METADATA LIKE RUST OWNERSHIP WITH A
//!                 30-HOUR DROP DELAY AND JCL BATCH RETURN CODES.
//!
//! ENVIRONMENT DIVISION.
//!   CONFIGURATION SECTION.
//!     SOURCE-COMPUTER: APPLE-MACOS
//!     OBJECT-COMPUTER: AARCH64-OR-X86-64-APPLE-DARWIN
//!   INPUT-OUTPUT SECTION.
//!     FILE-CONTROL.
//!       FD LEDGER-FILE -> "~/Library/Application Support/tgc/ledger.dat"
//!       FD AUDIT-FILE  -> "~/Library/Application Support/tgc/audit.log"
//!       FD IGNORE-FILE -> "~/Library/Application Support/tgc/ignore.dat"
//!
//! DATA DIVISION (WORKING-STORAGE).
//!   01 WS-RETURN-CODES.
//!      05 RC-OK           PIC 9(02) VALUE 00.  (* CLEAN RUN                 *)
//!      05 RC-WARNING      PIC 9(02) VALUE 04.  (* ORPHANS DETECTED/TRACKED  *)
//!      05 RC-PARTIAL-ERR  PIC 9(02) VALUE 08.  (* PERMISSION/PLIST ERROR    *)
//!      05 RC-SEVERE-ERR   PIC 9(02) VALUE 12.  (* LEDGER CORRUPT/WRITE FAIL *)
//!
//! PROCEDURE DIVISION.
//!   step_1000_index_roots()
//!   step_2000_scan_library()
//!   step_3000_update_ledger()
//!   step_4000_sweep_expired()
//!   step_9000_emit_sysprint()
//! ======================================================================

mod cli;
mod diag;
mod ledger;
mod roots;
mod scanner;
mod sweeper;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use cli::{Command, VERSION};
use diag::{format_bytes, format_duration, shorten_home, Diagnostic, Printer, SysprintSummary};
use ledger::{now_epoch_secs, FileDescriptors, Ledger, ReconcileReport, DROP_TTL_SECS};
use roots::OwnerIndex;
use scanner::ScanSummary;
use sweeper::{SweepOptions, SweepReport};

// ======================================================================
// DATA DIVISION — WORKING-STORAGE SECTION
// ======================================================================

/// `RC = 00` — Clean run; zero dangling references found.
pub const RC_OK: u8 = 0;
/// `RC = 04` — Warning; dangling references detected or quarantined (30-hour timer active).
pub const RC_WARNING: u8 = 4;
/// `RC = 08` — Partial error; permission denied on a target path or unreadable `Info.plist`.
pub const RC_PARTIAL_ERR: u8 = 8;
/// `RC = 12` — Severe error; `ledger.dat` corruption or failed atomic write.
pub const RC_SEVERE_ERR: u8 = 12;

struct JobContext {
    home: PathBuf,
    fds: FileDescriptors,
    sysprint: SysprintSummary,
}

impl JobContext {
    fn escalate_rc(&mut self, rc: u8) {
        if rc > self.sysprint.final_rc {
            self.sysprint.final_rc = rc;
        }
    }
}

// ======================================================================
// PROCEDURE DIVISION
// ======================================================================

fn main() -> ExitCode {
    let parsed = match cli::parse_env() {
        Ok(c) => c,
        Err(err) => {
            let printer = Printer::new(false);
            let mut d = Diagnostic::error(err.message).code("E0001");
            if let Some(h) = err.help {
                d = d.help(h);
            }
            printer.emit(&d);
            let summary = SysprintSummary {
                final_rc: RC_SEVERE_ERR,
                ..SysprintSummary::default()
            };
            return step_9000_emit_sysprint(&printer, &summary);
        }
    };

    let printer = Printer::new(parsed.no_color);

    match parsed.command {
        Command::Help => {
            println!("{}", cli::usage_text());
            ExitCode::from(RC_OK)
        }
        Command::Version => {
            println!("tgc {VERSION} (PROGRAM-ID: TGC-MAC)");
            ExitCode::from(RC_OK)
        }
        cmd => {
            let Some(mut ctx) = step_0000_init_environment(parsed.ledger_path) else {
                printer.emit(
                    &Diagnostic::error("could not determine `$HOME` directory")
                        .code("E0002")
                        .help("ensure the `HOME` environment variable is set"),
                );
                let summary = SysprintSummary {
                    final_rc: RC_SEVERE_ERR,
                    ..SysprintSummary::default()
                };
                return step_9000_emit_sysprint(&printer, &summary);
            };

            match cmd {
                Command::Check { verbose } => run_check_job(&mut ctx, verbose, &printer),
                Command::Status { verbose } => run_status_job(&mut ctx, verbose, &printer),
                Command::Sweep {
                    execute,
                    force,
                    verbose,
                } => run_sweep_job(&mut ctx, execute, force, verbose, &printer),
                Command::Protect {
                    target,
                    remove,
                    list,
                } => run_protect_job(&mut ctx, target, remove, list, &printer),
                Command::Help | Command::Version => unreachable!(),
            }
        }
    }
}

/// ENVIRONMENT DIVISION initialization — resolves `FD LEDGER-FILE`, `FD AUDIT-FILE`, `FD IGNORE-FILE`.
fn step_0000_init_environment(cli_ledger: Option<PathBuf>) -> Option<JobContext> {
    let home = env::var_os("HOME").map(PathBuf::from)?;
    let fds = FileDescriptors::resolve(&home, cli_ledger);
    Some(JobContext {
        home,
        fds,
        sysprint: SysprintSummary::default(),
    })
}

/// Loads `FD LEDGER-FILE` and optional `FD IGNORE-FILE`.
/// Corrupt `ledger.dat` escalates immediately to `RC = 12`.
fn load_ledger_and_ignores(ctx: &mut JobContext, printer: &Printer) -> Option<Ledger> {
    let mut ledger = match Ledger::load(&ctx.fds.ledger_file) {
        Ok(l) => l,
        Err(err) => {
            printer.emit(
                &Diagnostic::error(format!("failed to load FD LEDGER-FILE: {err}"))
                    .code("E0100")
                    .location(shorten_home(&ctx.fds.ledger_file, &ctx.home))
                    .help("verify or back up ledger.dat before re-running `tgc check`"),
            );
            ctx.escalate_rc(RC_SEVERE_ERR);
            return None;
        }
    };

    if let Err(err) = ledger.load_ignore_file(&ctx.fds.ignore_file) {
        printer.emit(
            &Diagnostic::warning(format!("could not read FD IGNORE-FILE: {err}"))
                .code("W0100")
                .location(shorten_home(&ctx.fds.ignore_file, &ctx.home)),
        );
        ctx.escalate_rc(RC_PARTIAL_ERR);
    }

    Some(ledger)
}

/// PROCEDURE DIVISION — `step_1000_index_roots()`
/// Indexes all active macOS `.app` bundles and `$PATH` CLI binary owners.
fn step_1000_index_roots(ctx: &mut JobContext, verbose: bool, printer: &Printer) -> OwnerIndex {
    printer.status("Indexing", "macOS .app bundles and $PATH owners");
    let owners = OwnerIndex::build(&ctx.home);
    ctx.sysprint.roots_indexed = owners.total_roots();

    if !owners.partial_errors.is_empty() {
        ctx.escalate_rc(RC_PARTIAL_ERR);
        if verbose {
            for (path, reason) in &owners.partial_errors {
                printer.emit(
                    &Diagnostic::warning(format!("owner index partial error: {reason}"))
                        .code("W0108")
                        .location(shorten_home(path, &ctx.home)),
                );
            }
        }
    }

    owners
}

/// PROCEDURE DIVISION — `step_2000_scan_library()`
/// Walks `~/Library/` metadata categories and applies safelist/protection filters.
fn step_2000_scan_library(
    ctx: &mut JobContext,
    owners: &OwnerIndex,
    ledger: &Ledger,
    verbose: bool,
    printer: &Printer,
) -> ScanSummary {
    printer.status(
        "Checking",
        &format!(
            "~/Library ({} apps, {} CLI binaries indexed)",
            owners.app_bundle_count, owners.cli_binary_count
        ),
    );
    let scan = scanner::scan_library(&ctx.home, owners, ledger);
    ctx.sysprint.targets_scanned = scan.total_inspected;

    if !scan.partial_errors.is_empty() {
        ctx.escalate_rc(RC_PARTIAL_ERR);
        if verbose {
            for (path, reason) in &scan.partial_errors {
                printer.emit(
                    &Diagnostic::warning(format!("library scan partial error: {reason}"))
                        .code("W0109")
                        .location(shorten_home(path, &ctx.home)),
                );
            }
        }
    }

    scan
}

/// PROCEDURE DIVISION — `step_3000_update_ledger()`
/// Reconciles detected dangling references into fixed-width `ledger.dat` via atomic write.
fn step_3000_update_ledger(
    ctx: &mut JobContext,
    ledger: &mut Ledger,
    scan: &ScanSummary,
    now: u64,
    printer: &Printer,
) -> Option<ReconcileReport> {
    let dangling_tuples: Vec<(PathBuf, String, u64)> = scan
        .dangling
        .iter()
        .map(|d| (d.path.clone(), d.identifier.clone(), d.size_bytes))
        .collect();

    let report = ledger.reconcile(now, &dangling_tuples);
    ctx.sysprint.orphans_tracked = ledger.quarantined.len();

    if let Err(err) = ledger.save(&ctx.fds.ledger_file) {
        printer.emit(
            &Diagnostic::error(format!("atomic write to FD LEDGER-FILE failed: {err}"))
                .code("E0101")
                .location(shorten_home(&ctx.fds.ledger_file, &ctx.home)),
        );
        ctx.escalate_rc(RC_SEVERE_ERR);
        return None;
    }

    Some(report)
}

/// PROCEDURE DIVISION — `step_4000_sweep_expired()`
/// Evaluates 30-hour TTL, stages & deletes expired items (or dry-runs), and writes `FD AUDIT-FILE`.
fn step_4000_sweep_expired(
    ctx: &mut JobContext,
    ledger: &mut Ledger,
    owners: &OwnerIndex,
    now: u64,
    opts: SweepOptions,
    printer: &Printer,
) -> SweepReport {
    let mode_label = if opts.execute { "EXECUTE" } else { "DRY-RUN" };
    printer.status(
        "Sweeping",
        &format!(
            "mode={mode_label}{} (re-verifying active owners)",
            if opts.force { ", force=true" } else { "" }
        ),
    );

    ctx.sysprint.targets_scanned = ledger.quarantined.len();
    let report = sweeper::sweep(ledger, owners, &ctx.home, &ctx.fds.audit_file, now, opts);

    if opts.execute {
        ctx.sysprint.items_swept = report.dropped.len();
        if let Err(err) = ledger.save(&ctx.fds.ledger_file) {
            printer.emit(
                &Diagnostic::error(format!("atomic write to FD LEDGER-FILE failed: {err}"))
                    .code("E0101")
                    .location(shorten_home(&ctx.fds.ledger_file, &ctx.home)),
            );
            ctx.escalate_rc(RC_SEVERE_ERR);
        }
    }

    ctx.sysprint.orphans_tracked = ledger.quarantined.len();

    if !report.errors.is_empty() {
        ctx.escalate_rc(RC_PARTIAL_ERR);
    } else if !ledger.quarantined.is_empty() || (report.dry_run && !report.dropped.is_empty()) {
        ctx.escalate_rc(RC_WARNING);
    }

    report
}

/// PROCEDURE DIVISION — `step_9000_emit_sysprint()`
/// Prints the tabular `SYSPRINT` batch summary and exits with the JCL condition code.
fn step_9000_emit_sysprint(printer: &Printer, summary: &SysprintSummary) -> ExitCode {
    printer.emit_sysprint(summary);
    ExitCode::from(summary.final_rc)
}

fn run_check_job(ctx: &mut JobContext, verbose: bool, printer: &Printer) -> ExitCode {
    let Some(mut ledger) = load_ledger_and_ignores(ctx, printer) else {
        return step_9000_emit_sysprint(printer, &ctx.sysprint);
    };

    let owners = step_1000_index_roots(ctx, verbose, printer);
    let scan = step_2000_scan_library(ctx, &owners, &ledger, verbose, printer);
    let now = now_epoch_secs();

    let Some(report) = step_3000_update_ledger(ctx, &mut ledger, &scan, now, printer) else {
        return step_9000_emit_sysprint(printer, &ctx.sysprint);
    };

    for entry in &report.resurrected {
        printer.emit(
            &Diagnostic::info(format!(
                "reference `{}` is no longer dangling (removed from quarantine)",
                entry.identifier
            ))
            .location(shorten_home(&entry.path, &ctx.home)),
        );
    }

    let max_display = if verbose { usize::MAX } else { 25 };
    let mut displayed = 0usize;
    let mut expired_count = 0usize;
    let mut total_bytes = 0u64;

    for d in &scan.dangling {
        total_bytes = total_bytes.saturating_add(d.size_bytes);
        let q = ledger.quarantined.get(&d.path);
        let is_expired = q.map(|e| e.is_expired(now)).unwrap_or(false);
        if is_expired {
            expired_count += 1;
        }

        if displayed < max_display {
            let (code, msg, ttl_note) = if is_expired {
                (
                    "W0102",
                    format!(
                        "dangling reference in ~/Library/{} is eligible for drop",
                        d.category
                    ),
                    format!(
                        "size: {} | quarantine TTL: {} elapsed (ready to drop)",
                        format_bytes(d.size_bytes),
                        format_duration(DROP_TTL_SECS)
                    ),
                )
            } else {
                let rem = q.map(|e| e.remaining_secs(now)).unwrap_or(DROP_TTL_SECS);
                (
                    "W0101",
                    format!("dangling reference found in ~/Library/{}", d.category),
                    format!(
                        "size: {} | quarantine TTL: {} remaining ({} total)",
                        format_bytes(d.size_bytes),
                        format_duration(rem),
                        format_duration(DROP_TTL_SECS)
                    ),
                )
            };

            let diag = Diagnostic::warning(msg)
                .code(code)
                .location(shorten_home(&d.path, &ctx.home))
                .note(format!(
                    "zero active owners found for `{}` in /Applications or $PATH",
                    d.identifier
                ))
                .note(ttl_note)
                .help(format!(
                    "run `tgc protect \"{}\"` to pin with `'static` lifetime",
                    d.identifier
                ));
            printer.emit(&diag);
            displayed += 1;
        }
    }

    if scan.dangling.len() > max_display {
        let omitted = scan.dangling.len() - max_display;
        printer.emit(
            &Diagnostic::info(format!(
                "... and {omitted} more dangling reference(s) omitted"
            ))
            .help("pass `--verbose` to print all diagnostics"),
        );
    }

    if scan.dangling.is_empty() {
        printer.status(
            "Finished",
            &format!(
                "0 dangling references ({} owned, {} safelisted, {} protected)",
                scan.owned_count, scan.safelisted_count, scan.protected_count
            ),
        );
    } else {
        ctx.escalate_rc(RC_WARNING);
        printer.status_warn(
            "Finished",
            &format!(
                "{} dangling reference(s) ({} total; {} newly quarantined, {} ready to drop)",
                scan.dangling.len(),
                format_bytes(total_bytes),
                report.newly_quarantined.len(),
                expired_count,
            ),
        );
        if expired_count > 0 {
            printer.emit(
                &Diagnostic::info(format!(
                    "{expired_count} item(s) have passed the 30-hour drop delay"
                ))
                .help("preview with `tgc sweep` or drop with `tgc sweep --execute`"),
            );
        }
    }

    step_9000_emit_sysprint(printer, &ctx.sysprint)
}

fn run_status_job(ctx: &mut JobContext, verbose: bool, printer: &Printer) -> ExitCode {
    let Some(ledger) = load_ledger_and_ignores(ctx, printer) else {
        return step_9000_emit_sysprint(printer, &ctx.sysprint);
    };

    let now = now_epoch_secs();
    let mut ready = 0usize;
    let mut waiting = 0usize;
    let mut total_bytes = 0u64;
    let mut ready_bytes = 0u64;

    for entry in ledger.quarantined.values() {
        total_bytes = total_bytes.saturating_add(entry.size_bytes);
        if entry.is_expired(now) {
            ready += 1;
            ready_bytes = ready_bytes.saturating_add(entry.size_bytes);
        } else {
            waiting += 1;
        }
    }

    ctx.sysprint.orphans_tracked = ledger.quarantined.len();
    if !ledger.quarantined.is_empty() {
        ctx.escalate_rc(RC_WARNING);
    }

    printer.status("FD LEDGER", &shorten_home(&ctx.fds.ledger_file, &ctx.home));
    printer.status("FD IGNORE", &shorten_home(&ctx.fds.ignore_file, &ctx.home));
    printer.status(
        "Quarantine",
        &format!(
            "{} total ({} waiting, {} ready to drop) — {} reclaimable ({} ready now)",
            ledger.quarantined.len(),
            waiting,
            ready,
            format_bytes(total_bytes),
            format_bytes(ready_bytes),
        ),
    );
    printer.status(
        "Protected",
        &format!(
            "{} `'static` rule(s) (+{} from ignore.dat)",
            ledger.protected.len(),
            ledger.external_ignores.len()
        ),
    );

    if ledger.quarantined.is_empty() {
        printer.emit(
            &Diagnostic::info("quarantine ledger is empty")
                .help("run `tgc check` to scan ~/Library for dangling references"),
        );
        return step_9000_emit_sysprint(printer, &ctx.sysprint);
    }

    let mut entries: Vec<_> = ledger.quarantined.values().collect();
    entries.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));

    let limit = if verbose { usize::MAX } else { 20 };
    for entry in entries.iter().take(limit) {
        let status_label = if entry.is_expired(now) {
            printer.yellow_bold("READY")
        } else {
            printer.dim(&format!("TTL {}", format_duration(entry.remaining_secs(now))))
        };
        println!(
            "  [{status_label}] {:>9}  {}",
            format_bytes(entry.size_bytes),
            shorten_home(&entry.path, &ctx.home)
        );
    }

    if entries.len() > limit {
        println!(
            "  {} ... and {} more (use `tgc status --verbose`)",
            printer.dim("note:"),
            entries.len() - limit
        );
    }

    step_9000_emit_sysprint(printer, &ctx.sysprint)
}

fn run_sweep_job(
    ctx: &mut JobContext,
    execute: bool,
    force: bool,
    verbose: bool,
    printer: &Printer,
) -> ExitCode {
    let Some(mut ledger) = load_ledger_and_ignores(ctx, printer) else {
        return step_9000_emit_sysprint(printer, &ctx.sysprint);
    };

    if ledger.quarantined.is_empty() {
        printer.emit(
            &Diagnostic::info("nothing in quarantine to sweep")
                .help("run `tgc check` first to index dangling references"),
        );
        return step_9000_emit_sysprint(printer, &ctx.sysprint);
    }

    let owners = step_1000_index_roots(ctx, verbose, printer);
    let now = now_epoch_secs();
    let report = step_4000_sweep_expired(
        ctx,
        &mut ledger,
        &owners,
        now,
        SweepOptions { execute, force },
        printer,
    );

    for entry in &report.dropped {
        if report.dry_run {
            printer.emit(
                &Diagnostic::warning("would drop dangling reference (dry-run)")
                    .code("W0201")
                    .location(shorten_home(&entry.path, &ctx.home))
                    .note(format!("size: {}", format_bytes(entry.size_bytes))),
            );
        } else {
            printer.status(
                "Dropped",
                &format!(
                    "{} ({})",
                    shorten_home(&entry.path, &ctx.home),
                    format_bytes(entry.size_bytes)
                ),
            );
        }
    }

    if verbose {
        for (entry, reason) in &report.skipped_safety {
            printer.emit(
                &Diagnostic::info(format!("skipped `{}`: {reason}", entry.identifier))
                    .location(shorten_home(&entry.path, &ctx.home)),
            );
        }
    }

    for (path, err) in &report.errors {
        printer.emit(
            &Diagnostic::error(err.clone())
                .code("E0201")
                .location(shorten_home(path, &ctx.home)),
        );
    }

    if report.dry_run {
        printer.status_warn(
            "Dry-Run",
            &format!(
                "{} item(s) eligible ({}) | {} still within 30-hour quarantine",
                report.dropped.len(),
                format_bytes(report.bytes_reclaimed),
                report.skipped_ttl.len(),
            ),
        );
        if !report.dropped.is_empty() {
            printer.emit(
                &Diagnostic::info("no files were modified (safe dry-run default)")
                    .help("pass `tgc sweep --execute` to stage and drop these references"),
            );
        }
    } else {
        printer.status(
            "Finished",
            &format!(
                "dropped {} item(s), reclaimed {} ({} waiting on TTL, {} error(s))",
                report.dropped.len(),
                format_bytes(report.bytes_reclaimed),
                report.skipped_ttl.len(),
                report.errors.len(),
            ),
        );
    }

    step_9000_emit_sysprint(printer, &ctx.sysprint)
}

fn run_protect_job(
    ctx: &mut JobContext,
    target: Option<String>,
    remove: bool,
    list: bool,
    printer: &Printer,
) -> ExitCode {
    let Some(mut ledger) = load_ledger_and_ignores(ctx, printer) else {
        return step_9000_emit_sysprint(printer, &ctx.sysprint);
    };

    ctx.sysprint.orphans_tracked = ledger.quarantined.len();

    if list {
        printer.status(
            "Protected",
            &format!(
                "{} `'static` rule(s) (+{} from ignore.dat)",
                ledger.protected.len(),
                ledger.external_ignores.len()
            ),
        );
        if ledger.protected.is_empty() && ledger.external_ignores.is_empty() {
            printer.emit(
                &Diagnostic::info("no user-defined protection rules")
                    .help("add one with `tgc protect <bundle-id-or-path>`"),
            );
        } else {
            for entry in ledger.protected.values() {
                println!("  'static  {}", entry.identifier);
            }
            for rule in &ledger.external_ignores {
                println!("  ignore   {rule}");
            }
        }
        return step_9000_emit_sysprint(printer, &ctx.sysprint);
    }

    let target = target.unwrap();
    let now = now_epoch_secs();

    if remove {
        if ledger.unprotect(&target) {
            if let Err(err) = ledger.save(&ctx.fds.ledger_file) {
                printer.emit(&Diagnostic::error(format!(
                    "atomic write to FD LEDGER-FILE failed: {err}"
                )));
                ctx.escalate_rc(RC_SEVERE_ERR);
                return step_9000_emit_sysprint(printer, &ctx.sysprint);
            }
            printer.status(
                "Unpinned",
                &format!("removed `'static` protection for `{target}`"),
            );
        } else {
            printer.emit(
                &Diagnostic::warning(format!("`{target}` was not in the protected list"))
                    .help("run `tgc protect --list` to view active rules"),
            );
            ctx.escalate_rc(RC_WARNING);
        }
        return step_9000_emit_sysprint(printer, &ctx.sysprint);
    }

    let (inserted, released) = ledger.protect(target.clone(), now, &ctx.home);
    ctx.sysprint.orphans_tracked = ledger.quarantined.len();

    if let Err(err) = ledger.save(&ctx.fds.ledger_file) {
        printer.emit(&Diagnostic::error(format!(
            "atomic write to FD LEDGER-FILE failed: {err}"
        )));
        ctx.escalate_rc(RC_SEVERE_ERR);
        return step_9000_emit_sysprint(printer, &ctx.sysprint);
    }

    if inserted {
        printer.status(
            "Protected",
            &format!(
                "`{target}` pinned with `'static` lifetime (released {released} quarantined entry/entries)"
            ),
        );
    } else {
        printer.emit(&Diagnostic::info(format!(
            "`{target}` is already protected (`'static`)"
        )));
    }

    step_9000_emit_sysprint(printer, &ctx.sysprint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn condition_code_escalation_is_monotonic() {
        let mut ctx = JobContext {
            home: PathBuf::from("/Users/test"),
            fds: FileDescriptors::resolve(Path::new("/Users/test"), None),
            sysprint: SysprintSummary::default(),
        };
        assert_eq!(ctx.sysprint.final_rc, RC_OK);
        ctx.escalate_rc(RC_WARNING);
        assert_eq!(ctx.sysprint.final_rc, RC_WARNING);
        ctx.escalate_rc(RC_OK);
        assert_eq!(ctx.sysprint.final_rc, RC_WARNING);
        ctx.escalate_rc(RC_PARTIAL_ERR);
        assert_eq!(ctx.sysprint.final_rc, RC_PARTIAL_ERR);
        ctx.escalate_rc(RC_SEVERE_ERR);
        assert_eq!(ctx.sysprint.final_rc, RC_SEVERE_ERR);
    }
}
