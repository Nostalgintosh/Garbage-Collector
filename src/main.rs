//**********************************************************************
//* IDENTIFICATION DIVISION.
//*   PROGRAM-ID.     TGCMAIN.
//*   VERSION.        y2026.1 SV v0.00.1.
//*   DATE-WRITTEN.   2026-12-02.
//*   REMARKS.        THE GARBAGE COLLECTOR (TGC) — MACOS EDITION.
//*                   ENTRY POINT, JCL DD RESOLUTION & JOB DISPATCHER.
//**********************************************************************

//**********************************************************************
//* ENVIRONMENT DIVISION.
//*   CONFIGURATION SECTION.
//*     SOURCE-COMPUTER.  APPLE-SILICON-OR-INTEL-MACOS.
//*     OBJECT-COMPUTER.  AARCH64-OR-X86-64-APPLE-DARWIN.
//*   INPUT-OUTPUT SECTION.
//*     FILE-CONTROL.
//*       SELECT LEDGER-FILE   ASSIGN TO TGC_DD_LEDGER (OR DEFAULT TSV).
//*       SELECT AUDIT-FILE    ASSIGN TO TGC_DD_AUDIT  (OR DEFAULT LOG).
//*       SELECT SYSOUT-STREAM ASSIGN TO STDOUT/STDERR.
//**********************************************************************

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
use diag::{format_bytes, format_duration, shorten_home, Diagnostic, Printer};
use ledger::{now_epoch_secs, Ledger, DROP_TTL_SECS};
use roots::OwnerIndex;
use sweeper::SweepOptions;

//**********************************************************************
//* DATA DIVISION.
//*   WORKING-STORAGE SECTION.
//*     01 WS-RETURN-CODES.
//*        05 RC-OK           PIC 9(4) VALUE 0000.
//*        05 RC-WARNING      PIC 9(4) VALUE 0004.
//*        05 RC-ERROR        PIC 9(4) VALUE 0008.
//*        05 RC-SYNTAX       PIC 9(4) VALUE 0012.
//**********************************************************************

const RC_OK: u16 = 0;
const RC_WARNING: u16 = 4;
const RC_ERROR: u16 = 8;
const RC_SYNTAX: u16 = 12;

struct JobContext {
    home: PathBuf,
    ledger_path: PathBuf,
    audit_path: PathBuf,
}

//**********************************************************************
//* PROCEDURE DIVISION.
//*   0000-MAIN-CONTROL.
//*   1000-RESOLVE-DD-FILES.
//*   2000-STEP-CHECK.
//*   3000-STEP-STATUS.
//*   4000-STEP-SWEEP.
//*   5000-STEP-PROTECT.
//*   9000-TERMINATE-JOB.
//**********************************************************************

/// 0000-MAIN-CONTROL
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
            return terminate_job(&printer, "PARSE", RC_SYNTAX, ExitCode::from(2));
        }
    };

    let printer = Printer::new(parsed.no_color);

    match parsed.command {
        Command::Help => {
            println!("{}", cli::usage_text());
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("tgc {VERSION}");
            ExitCode::SUCCESS
        }
        cmd => {
            let Some(ctx) = resolve_dd_files(parsed.ledger_path) else {
                printer.emit(
                    &Diagnostic::error("could not determine `$HOME` directory")
                        .code("E0002")
                        .help("ensure the `HOME` environment variable is set"),
                );
                return terminate_job(&printer, "INIT", RC_ERROR, ExitCode::FAILURE);
            };

            match cmd {
                Command::Check { verbose } => step_check(&ctx, verbose, &printer),
                Command::Status { verbose } => step_status(&ctx, verbose, &printer),
                Command::Sweep {
                    execute,
                    force,
                    verbose,
                } => step_sweep(&ctx, execute, force, verbose, &printer),
                Command::Protect {
                    target,
                    remove,
                    list,
                } => step_protect(&ctx, target, remove, list, &printer),
                Command::Help | Command::Version => unreachable!(),
            }
        }
    }
}

/// 1000-RESOLVE-DD-FILES (Honors JCL-style `TGC_DD_LEDGER` and `TGC_DD_AUDIT` overrides)
fn resolve_dd_files(cli_ledger: Option<PathBuf>) -> Option<JobContext> {
    let home = env::var_os("HOME").map(PathBuf::from)?;
    let ledger_path = cli_ledger
        .or_else(|| env::var_os("TGC_DD_LEDGER").map(PathBuf::from))
        .unwrap_or_else(|| Ledger::default_path(&home));
    let audit_path = env::var_os("TGC_DD_AUDIT")
        .map(PathBuf::from)
        .unwrap_or_else(|| sweeper::default_audit_path(&home));

    Some(JobContext {
        home,
        ledger_path,
        audit_path,
    })
}

/// 2000-STEP-CHECK
fn step_check(ctx: &JobContext, verbose: bool, printer: &Printer) -> ExitCode {
    let mut ledger = match Ledger::load(&ctx.ledger_path) {
        Ok(l) => l,
        Err(err) => {
            printer.emit(
                &Diagnostic::error(format!("failed to load ledger: {err}"))
                    .code("E0100")
                    .location(shorten_home(&ctx.ledger_path, &ctx.home)),
            );
            return terminate_job(printer, "STEP01/CHECK", RC_ERROR, ExitCode::FAILURE);
        }
    };

    printer.status("Indexing", "macOS .app bundles and $PATH owners");
    let owners = OwnerIndex::build(&ctx.home);

    printer.status(
        "Checking",
        &format!(
            "~/Library ({} apps, {} CLI binaries indexed)",
            owners.app_bundle_count, owners.cli_binary_count
        ),
    );
    let scan = scanner::scan_library(&ctx.home, &owners, &ledger);
    let now = now_epoch_secs();

    let dangling_tuples: Vec<(PathBuf, String, u64)> = scan
        .dangling
        .iter()
        .map(|d| (d.path.clone(), d.identifier.clone(), d.size_bytes))
        .collect();

    let report = ledger.reconcile(now, &dangling_tuples);

    if let Err(err) = ledger.save(&ctx.ledger_path) {
        printer.emit(
            &Diagnostic::error(format!("failed to save ledger: {err}"))
                .code("E0101")
                .location(shorten_home(&ctx.ledger_path, &ctx.home)),
        );
        return terminate_job(printer, "STEP01/CHECK", RC_ERROR, ExitCode::FAILURE);
    }

    if !report.resurrected.is_empty() {
        for entry in &report.resurrected {
            printer.emit(
                &Diagnostic::info(format!(
                    "reference `{}` is no longer dangling (removed from quarantine)",
                    entry.identifier
                ))
                .location(shorten_home(&entry.path, &ctx.home)),
            );
        }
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
        terminate_job(printer, "STEP01/CHECK", RC_OK, ExitCode::SUCCESS)
    } else {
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
        terminate_job(printer, "STEP01/CHECK", RC_WARNING, ExitCode::SUCCESS)
    }
}

/// 3000-STEP-STATUS
fn step_status(ctx: &JobContext, verbose: bool, printer: &Printer) -> ExitCode {
    let ledger = match Ledger::load(&ctx.ledger_path) {
        Ok(l) => l,
        Err(err) => {
            printer.emit(
                &Diagnostic::error(format!("failed to load ledger: {err}"))
                    .code("E0100")
                    .location(shorten_home(&ctx.ledger_path, &ctx.home)),
            );
            return terminate_job(printer, "STEP01/STATUS", RC_ERROR, ExitCode::FAILURE);
        }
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

    printer.status("Ledger", &shorten_home(&ctx.ledger_path, &ctx.home));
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
        &format!("{} `'static` rule(s)", ledger.protected.len()),
    );

    if ledger.quarantined.is_empty() {
        printer.emit(
            &Diagnostic::info("quarantine ledger is empty")
                .help("run `tgc check` to scan ~/Library for dangling references"),
        );
        return terminate_job(printer, "STEP01/STATUS", RC_OK, ExitCode::SUCCESS);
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

    let rc = if ready > 0 { RC_WARNING } else { RC_OK };
    terminate_job(printer, "STEP01/STATUS", rc, ExitCode::SUCCESS)
}

/// 4000-STEP-SWEEP
fn step_sweep(
    ctx: &JobContext,
    execute: bool,
    force: bool,
    verbose: bool,
    printer: &Printer,
) -> ExitCode {
    let mut ledger = match Ledger::load(&ctx.ledger_path) {
        Ok(l) => l,
        Err(err) => {
            printer.emit(
                &Diagnostic::error(format!("failed to load ledger: {err}"))
                    .code("E0100")
                    .location(shorten_home(&ctx.ledger_path, &ctx.home)),
            );
            return terminate_job(printer, "STEP01/SWEEP", RC_ERROR, ExitCode::FAILURE);
        }
    };

    if ledger.quarantined.is_empty() {
        printer.emit(
            &Diagnostic::info("nothing in quarantine to sweep")
                .help("run `tgc check` first to index dangling references"),
        );
        return terminate_job(printer, "STEP01/SWEEP", RC_OK, ExitCode::SUCCESS);
    }

    let mode_label = if execute { "EXECUTE" } else { "DRY-RUN" };
    printer.status(
        "Sweeping",
        &format!(
            "mode={mode_label}{} (re-verifying active owners)",
            if force { ", force=true" } else { "" }
        ),
    );

    let owners = OwnerIndex::build(&ctx.home);
    let now = now_epoch_secs();
    let report = sweeper::sweep(
        &mut ledger,
        &owners,
        &ctx.home,
        &ctx.audit_path,
        now,
        SweepOptions { execute, force },
    );

    if execute {
        if let Err(err) = ledger.save(&ctx.ledger_path) {
            printer.emit(
                &Diagnostic::error(format!("failed to update ledger after sweep: {err}"))
                    .code("E0101")
                    .location(shorten_home(&ctx.ledger_path, &ctx.home)),
            );
            return terminate_job(printer, "STEP01/SWEEP", RC_ERROR, ExitCode::FAILURE);
        }
    }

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

    if report.errors.is_empty() {
        let rc = if report.dry_run && !report.dropped.is_empty() {
            RC_WARNING
        } else {
            RC_OK
        };
        terminate_job(printer, "STEP01/SWEEP", rc, ExitCode::SUCCESS)
    } else {
        terminate_job(printer, "STEP01/SWEEP", RC_ERROR, ExitCode::FAILURE)
    }
}

/// 5000-STEP-PROTECT
fn step_protect(
    ctx: &JobContext,
    target: Option<String>,
    remove: bool,
    list: bool,
    printer: &Printer,
) -> ExitCode {
    let mut ledger = match Ledger::load(&ctx.ledger_path) {
        Ok(l) => l,
        Err(err) => {
            printer.emit(
                &Diagnostic::error(format!("failed to load ledger: {err}"))
                    .code("E0100")
                    .location(shorten_home(&ctx.ledger_path, &ctx.home)),
            );
            return terminate_job(printer, "STEP01/PROTECT", RC_ERROR, ExitCode::FAILURE);
        }
    };

    if list {
        printer.status(
            "Protected",
            &format!("{} `'static` rule(s)", ledger.protected.len()),
        );
        if ledger.protected.is_empty() {
            printer.emit(
                &Diagnostic::info("no user-defined protection rules")
                    .help("add one with `tgc protect <bundle-id-or-path>`"),
            );
        } else {
            for entry in ledger.protected.values() {
                println!("  'static  {}", entry.target);
            }
        }
        return terminate_job(printer, "STEP01/PROTECT", RC_OK, ExitCode::SUCCESS);
    }

    let target = target.unwrap();
    let now = now_epoch_secs();

    if remove {
        if ledger.unprotect(&target) {
            if let Err(err) = ledger.save(&ctx.ledger_path) {
                printer.emit(&Diagnostic::error(format!("failed to save ledger: {err}")));
                return terminate_job(printer, "STEP01/PROTECT", RC_ERROR, ExitCode::FAILURE);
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
            return terminate_job(printer, "STEP01/PROTECT", RC_WARNING, ExitCode::SUCCESS);
        }
        return terminate_job(printer, "STEP01/PROTECT", RC_OK, ExitCode::SUCCESS);
    }

    let (inserted, released) = ledger.protect(target.clone(), now, &ctx.home);
    if let Err(err) = ledger.save(&ctx.ledger_path) {
        printer.emit(&Diagnostic::error(format!("failed to save ledger: {err}")));
        return terminate_job(printer, "STEP01/PROTECT", RC_ERROR, ExitCode::FAILURE);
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

    terminate_job(printer, "STEP01/PROTECT", RC_OK, ExitCode::SUCCESS)
}

/// 9000-TERMINATE-JOB — Emits JCL-style job step completion code (MAXCC)
fn terminate_job(printer: &Printer, step: &str, max_cc: u16, exit: ExitCode) -> ExitCode {
    let summary = format!("IEF142I TGC {step} - STEP WAS EXECUTED - COND CODE {max_cc:04}");
    println!("{}", printer.dim(&summary));
    exit
}
