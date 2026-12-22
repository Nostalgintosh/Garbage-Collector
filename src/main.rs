//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-MAC
//!   VERSION:      y2026.11 SV v0.2.8
//!   DATE-WRITTEN: 2026-12-02
//!   REMARKS:      THE GARBAGE COLLECTOR (TGC) — MACOS EDITION.
//!                 TREATS ~/Library METADATA LIKE RUST OWNERSHIP WITH A
//!                 30-DAY DROP DELAY, REVERSIBLE `~/.tgc_trash` STAGING,
//!                 `TGC-GUARD` CIRCUIT BREAKERS, AND JCL-STYLE RUST JOBS.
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
//!       FD TRASH-DIR   -> "~/.tgc_trash"
//!
//! DATA DIVISION (WORKING-STORAGE).
//!   01 WS-RETURN-CODES (FROM `crate::jcl`).
//!      05 RC-OK           PIC 9(02) VALUE 00.  (* CLEAN RUN                 *)
//!      05 RC-WARNING      PIC 9(02) VALUE 04.  (* ORPHANS / IN-USE SKIPPED  *)
//!      05 RC-PARTIAL-ERR  PIC 9(02) VALUE 08.  (* PERMISSION/PLIST ERROR    *)
//!      05 RC-SEVERE-ERR   PIC 9(02) VALUE 12.  (* TGC-GUARD / LEDGER ABEND  *)
//!
//! PROCEDURE DIVISION.
//!   step_1000_index_roots()
//!   guard::step_1900_verify_root_floor()
//!   step_2000_scan_library()
//!   step_3000_update_ledger()
//!   step_3900_reorg_ledger()
//!   step_4000_sweep_expired() -> guard::step_4100 / step_4200 / sweeper::step_4300
//!   step_9000_emit_sysprint()
//! ======================================================================

mod backup;
mod cache_preview;
mod cli;
mod diag;
mod guard;
mod jcl;
mod ledger;
mod restore;
mod roots;
mod scanner;
mod sweeper;
#[cfg(target_os = "macos")]
mod tui;

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cli::{Command, VERSION};
use diag::{format_bytes, format_duration, shorten_home, Diagnostic, Printer, SysprintSummary};
use jcl::{Cond, Dd, Disp, Job, Step, RC_OK, RC_PARTIAL_ERR, RC_SEVERE_ERR, RC_WARNING};
use ledger::{now_epoch_secs, FileDescriptors, Ledger, ReconcileReport, DROP_TTL_SECS};
use roots::OwnerIndex;
use scanner::ScanSummary;
use sweeper::{PurgeOptions, SweepOptions, SweepReport, TRASH_PURGE_TTL_SECS};

// ======================================================================
// DATA DIVISION — WORKING-STORAGE SECTION
// ======================================================================

struct JobState {
    home: PathBuf,
    fds: FileDescriptors,
    now: u64,
    ledger: Ledger,
    owners: OwnerIndex,
    scan: ScanSummary,
    reconcile: ReconcileReport,
    sweep: SweepReport,
    sysprint: SysprintSummary,
}

impl JobState {
    fn init(home: PathBuf, cli_ledger: Option<PathBuf>) -> Self {
        let fds = FileDescriptors::resolve(&home, cli_ledger);
        Self {
            home,
            fds,
            now: now_epoch_secs(),
            ledger: Ledger::default(),
            owners: OwnerIndex::default(),
            scan: ScanSummary::default(),
            reconcile: ReconcileReport::default(),
            sweep: SweepReport::default(),
            sysprint: SysprintSummary::default(),
        }
    }
}

// ======================================================================
// PROCEDURE DIVISION — JCL-STYLE RUST JOB SUBMISSION
// ======================================================================

fn main() -> ExitCode {
    #[cfg(target_os = "macos")]
    if tui::should_launch() {
        return match tui::run() {
            Ok(()) => ExitCode::from(RC_OK),
            Err(err) => {
                eprintln!("tgc: terminal interface: {err}");
                ExitCode::from(RC_SEVERE_ERR)
            }
        };
    }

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
            let program_id = match env::consts::OS {
                "macos" => "TGC-MAC",
                "linux" => "TGC-LINUX",
                "windows" => "TGC-WIN",
                _ => "TGC",
            };
            println!("tgc {VERSION} (PROGRAM-ID: {program_id})");
            ExitCode::from(RC_OK)
        }
        Command::CachePreview { application } => cache_preview::report(&application, &printer),
        _ if !cfg!(target_os = "macos") => {
            printer.emit(
                &Diagnostic::error("this command requires the macOS cleanup backend")
                    .help("use `tgc cache-preview <application-directory>` for a read-only report"),
            );
            step_9000_emit_sysprint(
                &printer,
                &SysprintSummary {
                    final_rc: RC_SEVERE_ERR,
                    ..SysprintSummary::default()
                },
            )
        }
        cmd => {
            let Some(home) = env::var_os("HOME").map(PathBuf::from) else {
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

            let mut state = JobState::init(home, parsed.ledger_path);

            match cmd {
                Command::Check {
                    write_ledger,
                    verbose,
                } => submit_check_job(&mut state, write_ledger, verbose, &printer),
                Command::Status { verbose } => submit_status_job(&mut state, verbose, &printer),
                Command::Sweep {
                    execute,
                    force,
                    verbose,
                    rclone_remote,
                    no_backup,
                } => {
                    let remote = rclone_remote.or_else(|| env::var("TGC_RCLONE_REMOTE").ok());
                    submit_sweep_job(&mut state, execute, force, verbose, remote, !no_backup, &printer)
                }
                Command::Protect {
                    target,
                    remove,
                    list,
                } => submit_protect_job(&mut state, target, remove, list, &printer),
                Command::Restore { target } => submit_restore_job(&mut state, target, &printer),
                Command::Purge {
                    execute,
                    force,
                    verbose,
                } => submit_purge_job(&mut state, execute, force, verbose, &printer),
                Command::Inventory { jsonl } => submit_inventory_job(&mut state, jsonl, &printer),
                Command::CachePreview { .. } | Command::Help | Command::Version => unreachable!(),
            }
        }
    }
}

/// JCL-style Rust job deck: `//TGCCHECK JOB CLASS=A,MSGCLASS=X`
fn submit_check_job(
    state: &mut JobState,
    write_ledger: bool,
    verbose: bool,
    printer: &Printer,
) -> ExitCode {
    state.sysprint.final_rc = run_check_job(state, write_ledger, verbose, printer, |state| {
        step_3000_update_ledger(state, write_ledger, verbose, printer)
    });
    step_9000_emit_sysprint(printer, &state.sysprint)
}

fn run_check_job<'a>(
    state: &mut JobState,
    write_ledger: bool,
    verbose: bool,
    printer: &'a Printer,
    reconcile: impl FnOnce(&mut JobState) -> u8 + 'a,
) -> u8 {
    let ledger_disp = if write_ledger { Disp::Old } else { Disp::Shr };
    Job::new("TGCCHECK", "TGC-MAC LIBRARY OWNERSHIP CHECK")
        .class('A')
        .msgclass('X')
        .dd(Dd::path("LEDGER", &state.fds.ledger_file, ledger_disp))
        .dd(Dd::path("IGNORE", &state.fds.ignore_file, Disp::Shr))
        .dd(Dd::sysout("SYSPRINT"))
        .step(
            Step::exec("STEP0000", "TGC-LOAD", |s: &mut JobState| {
                step_0000_load_ledger(s, printer)
            })
            .cond(Cond::Always),
        )
        .step(
            Step::exec("STEP1000", "TGC-ROOTS", |s: &mut JobState| {
                step_1000_index_roots(s, verbose || printer.is_capturing(), printer)
            })
            .cond(Cond::MaxRcLt(RC_SEVERE_ERR)),
        )
        .step(
            Step::exec("STEP1900", "TGC-GUARD", |s: &mut JobState| {
                match guard::step_1900_verify_root_floor(s.owners.app_bundle_count, printer) {
                    Ok(()) => RC_OK,
                    Err(rc) => rc,
                }
            })
            .cond(Cond::MaxRcLt(RC_SEVERE_ERR)),
        )
        .step(
            Step::exec("STEP2000", "TGC-SCAN", |s: &mut JobState| {
                step_2000_scan_library(s, verbose || printer.is_capturing(), printer)
            })
            .cond(Cond::MaxRcLt(RC_SEVERE_ERR)),
        )
        .step(
            Step::exec("STEP3000", "TGC-LEDGR", reconcile)
            .cond(Cond::MaxRcLt(RC_SEVERE_ERR)),
        )
        .submit(state, verbose, printer)
        .max_cc
}

/// JCL-style Rust job deck: `//TGCSTAT  JOB CLASS=A,MSGCLASS=X`
fn submit_status_job(state: &mut JobState, verbose: bool, printer: &Printer) -> ExitCode {
    let report = Job::new("TGCSTAT", "TGC-MAC QUARANTINE LEDGER STATUS")
        .class('A')
        .msgclass('X')
        .dd(Dd::path("LEDGER", &state.fds.ledger_file, Disp::Shr))
        .dd(Dd::path("IGNORE", &state.fds.ignore_file, Disp::Shr))
        .dd(Dd::sysout("SYSPRINT"))
        .step(
            Step::exec("STEP0000", "TGC-LOAD", |s: &mut JobState| {
                step_0000_load_ledger(s, printer)
            })
            .cond(Cond::Always),
        )
        .step(
            Step::exec("STEP5000", "TGC-STAT", |s: &mut JobState| {
                step_5000_report_status(s, verbose, printer)
            })
            .cond(Cond::MaxRcLt(RC_SEVERE_ERR)),
        )
        .submit(state, verbose, printer);

    state.sysprint.final_rc = report.max_cc;
    step_9000_emit_sysprint(printer, &state.sysprint)
}

/// JCL-style Rust job deck: `//TGCSWEEP JOB CLASS=A,MSGCLASS=X`
fn submit_sweep_job(
    state: &mut JobState,
    execute: bool,
    force: bool,
    verbose: bool,
    rclone_remote: Option<String>,
    require_backup: bool,
    printer: &Printer,
) -> ExitCode {
    let ledger_disp = if execute { Disp::Old } else { Disp::Shr };
    let report = Job::new("TGCSWEEP", "TGC-MAC REVERSIBLE TRASH SWEEP")
        .class('A')
        .msgclass('X')
        .dd(Dd::path("LEDGER", &state.fds.ledger_file, ledger_disp))
        .dd(Dd::path("IGNORE", &state.fds.ignore_file, Disp::Shr))
        .dd(Dd::path("TRASHDIR", &state.fds.trash_dir, Disp::Old))
        .dd(Dd::path("AUDITLOG", &state.fds.audit_file, Disp::Mod))
        .dd(Dd::sysout("SYSPRINT"))
        .step(
            Step::exec("STEP0000", "TGC-LOAD", |s: &mut JobState| {
                step_0000_load_ledger(s, printer)
            })
            .cond(Cond::Always),
        )
        .step(
            Step::exec("STEP1000", "TGC-ROOTS", |s: &mut JobState| {
                if s.ledger.quarantined.is_empty() {
                    return RC_OK;
                }
                step_1000_index_roots(s, verbose, printer)
            })
            .cond(Cond::MaxRcLt(RC_SEVERE_ERR)),
        )
        .step(
            Step::exec("STEP1900", "TGC-GUARD", |s: &mut JobState| {
                if s.ledger.quarantined.is_empty() {
                    return RC_OK;
                }
                match guard::step_1900_verify_root_floor(s.owners.app_bundle_count, printer) {
                    Ok(()) => RC_OK,
                    Err(rc) => rc,
                }
            })
            .cond(Cond::MaxRcLt(RC_SEVERE_ERR)),
        )
        .step(
            Step::exec("STEP3900", "TGC-REORG", |s: &mut JobState| {
                step_3900_reorg_ledger(s, execute, verbose, printer)
            })
            .cond(Cond::MaxRcLt(RC_SEVERE_ERR)),
        )
        .step(
            Step::exec("STEP4000", "TGC-SWEEP", move |s: &mut JobState| {
                step_4000_sweep_expired(
                    s,
                    SweepOptions {
                        execute,
                        force,
                        check_lsof: true,
                        require_backup,
                        rclone_remote,
                    },
                    printer,
                )
            })
            .cond(Cond::MaxRcLt(RC_SEVERE_ERR)),
        )
        .submit(state, verbose, printer);

    state.sysprint.final_rc = report.max_cc;
    step_9000_emit_sysprint(printer, &state.sysprint)
}

/// JCL-style Rust job deck: `//TGCPROT  JOB CLASS=A,MSGCLASS=X`
fn submit_protect_job(
    state: &mut JobState,
    target: Option<String>,
    remove: bool,
    list: bool,
    printer: &Printer,
) -> ExitCode {
    let ledger_disp = if list { Disp::Shr } else { Disp::Old };
    let report = Job::new("TGCPROT", "TGC-MAC STATIC PROTECTION PIN")
        .class('A')
        .msgclass('X')
        .dd(Dd::path("LEDGER", &state.fds.ledger_file, ledger_disp))
        .dd(Dd::path("IGNORE", &state.fds.ignore_file, Disp::Shr))
        .dd(Dd::sysout("SYSPRINT"))
        .step(
            Step::exec("STEP0000", "TGC-LOAD", |s: &mut JobState| {
                step_0000_load_ledger(s, printer)
            })
            .cond(Cond::Always),
        )
        .step(
            Step::exec("STEP6000", "TGC-PROT", move |s: &mut JobState| {
                step_6000_manage_protect(s, target, remove, list, printer)
            })
            .cond(Cond::MaxRcLt(RC_SEVERE_ERR)),
        )
        .submit(state, false, printer);

    state.sysprint.final_rc = report.max_cc;
    step_9000_emit_sysprint(printer, &state.sysprint)
}

/// JCL-style Rust job deck: `//TGCREST  JOB CLASS=A,MSGCLASS=X`
fn submit_restore_job(state: &mut JobState, target: String, printer: &Printer) -> ExitCode {
    let report = Job::new("TGCREST", "TGC-MAC TRASH RESTORE & PROTECT")
        .class('A')
        .msgclass('X')
        .dd(Dd::path("LEDGER", &state.fds.ledger_file, Disp::Old))
        .dd(Dd::path("TRASHDIR", &state.fds.trash_dir, Disp::Old))
        .dd(Dd::path("AUDITLOG", &state.fds.audit_file, Disp::Mod))
        .dd(Dd::sysout("SYSPRINT"))
        .step(
            Step::exec("STEP5000", "TGC-REST", move |s: &mut JobState| {
                match restore::step_5000_restore_archive(
                    &target,
                    &s.fds.trash_dir,
                    &s.fds.ledger_file,
                    &s.home,
                    &s.fds.audit_file,
                ) {
                    Ok(_) => RC_OK,
                    Err(rc) => rc,
                }
            })
            .cond(Cond::Always),
        )
        .submit(state, false, printer);

    state.sysprint.final_rc = report.max_cc;
    step_9000_emit_sysprint(printer, &state.sysprint)
}

/// JCL-style Rust job deck: `//TGCPURGE JOB CLASS=A,MSGCLASS=X`
fn submit_purge_job(
    state: &mut JobState,
    execute: bool,
    force: bool,
    verbose: bool,
    printer: &Printer,
) -> ExitCode {
    let report = Job::new("TGCPURGE", "TGC-MAC 7-DAY TRASH PURGE")
        .class('A')
        .msgclass('X')
        .dd(Dd::path("TRASHDIR", &state.fds.trash_dir, Disp::Old))
        .dd(Dd::path("AUDITLOG", &state.fds.audit_file, Disp::Mod))
        .dd(Dd::sysout("SYSPRINT"))
        .step(
            Step::exec("STEP8000", "TGC-PURG", |s: &mut JobState| {
                step_8000_purge_trash(s, PurgeOptions { execute, force }, printer)
            })
            .cond(Cond::Always),
        )
        .submit(state, verbose, printer);

    state.sysprint.final_rc = report.max_cc;
    step_9000_emit_sysprint(printer, &state.sysprint)
}

/// Emit the current ledger inventory for shell integrations such as Mdsegafire Shell (`tgc inventory --format jsonl`).
fn submit_inventory_job(state: &mut JobState, jsonl: bool, printer: &Printer) -> ExitCode {
    let rc = step_0000_load_ledger(state, printer);
    if rc >= RC_SEVERE_ERR {
        return ExitCode::from(rc);
    }

    for line in render_inventory_lines(&state.ledger, &state.home, state.now, jsonl) {
        println!("{line}");
    }
    ExitCode::from(RC_OK)
}

fn render_inventory_lines(ledger: &Ledger, home: &Path, now: u64, jsonl: bool) -> Vec<String> {
    let mut owned_items: Vec<ledger::LedgerRecord> =
        ledger.quarantined.values().cloned().collect();
    for rec in ledger.protected.values() {
        let raw = rec.path.to_string_lossy();
        let expanded = PathBuf::from(ledger::expand_tilde(&raw, home));
        if expanded.is_absolute() {
            let mut resolved = rec.clone();
            resolved.path = expanded;
            owned_items.push(resolved);
        }
    }
    owned_items.sort_by(|a, b| a.path.cmp(&b.path));

    if jsonl {
        return owned_items
            .iter()
            .map(|item| format_inventory_jsonl(item, now))
            .collect();
    }

    owned_items
        .iter()
        .map(|item| {
            let state_label = inventory_state_label(item, now);
            let drop_at = item.orphaned_epoch.saturating_add(ledger::DROP_TTL_SECS);
            format!(
                "{}\t{}\t{}\t{}\t{}",
                state_label,
                item.size_bytes,
                item.orphaned_epoch,
                drop_at,
                item.path.display(),
            )
        })
        .collect()
}

fn inventory_state_label(item: &ledger::LedgerRecord, _now: u64) -> &'static str {
    if item.status == ledger::STATUS_PROTECTED {
        "protected"
    } else {
        "quarantined"
    }
}

fn format_inventory_jsonl(item: &ledger::LedgerRecord, now: u64) -> String {
    let path_str = item.path.to_string_lossy();
    let protected = item.status == ledger::STATUS_PROTECTED;
    let drop_at = item.orphaned_epoch.saturating_add(ledger::DROP_TTL_SECS);
    format!(
        "{{\"path\":\"{}\",\"size_bytes\":{},\"state\":\"{}\",\"protected\":{},\"orphaned_epoch\":{},\"quarantined_at\":{},\"last_seen_epoch\":{},\"drop_at_epoch\":{}}}",
        json_escape(&path_str),
        item.size_bytes,
        inventory_state_label(item, now),
        protected,
        item.orphaned_epoch,
        item.orphaned_epoch,
        item.last_seen_epoch,
        drop_at,
    )
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

// ======================================================================
// NUMBERED COBOL PROCEDURAL PARAGRAPHS
// ======================================================================

/// `step_0000_load_ledger()` — Opens `FD LEDGER-FILE` and `FD IGNORE-FILE`.
fn step_0000_load_ledger(state: &mut JobState, printer: &Printer) -> u8 {
    match Ledger::load(&state.fds.ledger_file) {
        Ok(ledger) => state.ledger = ledger,
        Err(err) => {
            printer.emit(
                &Diagnostic::error(format!("failed to load FD LEDGER-FILE: {err}"))
                    .code("E0100")
                    .location(shorten_home(&state.fds.ledger_file, &state.home))
                    .help("verify or back up ledger.dat before re-running `tgc check`"),
            );
            return RC_SEVERE_ERR;
        }
    }

    if let Err(err) = state.ledger.load_ignore_file(&state.fds.ignore_file) {
        printer.emit(
            &Diagnostic::warning(format!("could not read FD IGNORE-FILE: {err}"))
                .code("W0100")
                .location(shorten_home(&state.fds.ignore_file, &state.home)),
        );
        return RC_PARTIAL_ERR;
    }

    RC_OK
}

/// `step_1000_index_roots()` — Indexes active `.app` bundles (depth 3, `d_type` pruned) and `$PATH` CLI owners.
fn step_1000_index_roots(state: &mut JobState, verbose: bool, printer: &Printer) -> u8 {
    printer.status("Indexing", "macOS .app bundles (depth 3) and $PATH owners");
    state.owners = OwnerIndex::build(&state.home);
    state.sysprint.roots_indexed = state.owners.total_roots();

    if !state.owners.partial_errors.is_empty() {
        if verbose {
            for (path, reason) in &state.owners.partial_errors {
                printer.emit(
                    &Diagnostic::warning(format!("owner index partial error: {reason}"))
                        .code("W0108")
                        .location(shorten_home(path, &state.home)),
                );
            }
        }
        return RC_PARTIAL_ERR;
    }

    RC_OK
}

/// `step_2000_scan_library()` — Walks `~/Library/` metadata categories with safelist filtering.
fn step_2000_scan_library(state: &mut JobState, verbose: bool, printer: &Printer) -> u8 {
    printer.status(
        "Checking",
        &format!(
            "~/Library ({} apps, {} CLI binaries indexed)",
            state.owners.app_bundle_count, state.owners.cli_binary_count
        ),
    );
    state.scan = scanner::scan_library(&state.home, &state.owners, &state.ledger);
    state.sysprint.targets_scanned = state.scan.total_inspected;

    if !state.scan.partial_errors.is_empty() {
        if verbose {
            for (path, reason) in &state.scan.partial_errors {
                printer.emit(
                    &Diagnostic::warning(format!("library scan partial error: {reason}"))
                        .code("W0109")
                        .location(shorten_home(path, &state.home)),
                );
            }
        }
        return RC_PARTIAL_ERR;
    }

    RC_OK
}

fn reconcile_check(state: &mut JobState) -> u8 {
    let dangling_tuples: Vec<(PathBuf, String, u64)> = state
        .scan
        .dangling
        .iter()
        .map(|d| (d.path.clone(), d.identifier.clone(), d.size_bytes))
        .collect();

    state.reconcile = state.ledger.reconcile(state.now, &dangling_tuples);
    state.sysprint.orphans_tracked = state.ledger.quarantined.len();

    if state.scan.dangling.is_empty() {
        RC_OK
    } else {
        RC_WARNING
    }
}

/// `step_3000_update_ledger()` — Reconciles dangling references, atomically writes `ledger.dat`
/// (when `write_ledger` is true), and emits `rustc`-style diagnostics. Never deletes target files.
fn step_3000_update_ledger(
    state: &mut JobState,
    write_ledger: bool,
    verbose: bool,
    printer: &Printer,
) -> u8 {
    reconcile_check(state);

    if write_ledger {
        if let Err(err) = state.ledger.save(&state.fds.ledger_file) {
            printer.emit(
                &Diagnostic::error(format!("atomic write to FD LEDGER-FILE failed: {err}"))
                    .code("E0101")
                    .location(shorten_home(&state.fds.ledger_file, &state.home)),
            );
            return RC_SEVERE_ERR;
        }
    }

    for entry in &state.reconcile.resurrected {
        printer.emit(
            &Diagnostic::info(format!(
                "reference `{}` is no longer dangling (removed from quarantine)",
                entry.identifier
            ))
            .location(shorten_home(&entry.path, &state.home)),
        );
    }

    let max_display = if verbose { usize::MAX } else { 25 };
    let mut displayed = 0usize;
    let mut expired_count = 0usize;
    let mut total_bytes = 0u64;

    for d in &state.scan.dangling {
        total_bytes = total_bytes.saturating_add(d.size_bytes);
        let q = state.ledger.quarantined.get(&d.path);
        let is_expired = q.map(|e| e.is_expired(state.now)).unwrap_or(false);
        if is_expired {
            expired_count += 1;
        }

        if displayed < max_display {
            let (code, msg, ttl_note) = if is_expired {
                (
                    "W0102",
                    format!(
                        "dangling reference in ~/Library/{} is eligible for trash staging",
                        d.category
                    ),
                    format!(
                        "size: {} | quarantine TTL: {} elapsed (ready for ~/.tgc_trash)",
                        format_bytes(d.size_bytes),
                        format_duration(DROP_TTL_SECS)
                    ),
                )
            } else {
                let rem = q
                    .map(|e| e.remaining_secs(state.now))
                    .unwrap_or(DROP_TTL_SECS);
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
                .location(shorten_home(&d.path, &state.home))
                .note(format!(
                    "zero active owners found for `{}` in /Applications or $PATH",
                    d.identifier
                ))
                .note(ttl_note)
                .help(format!(
                    "run `tgc protect \"{}\"` to pin with `'static` (P) lifetime",
                    d.identifier
                ));
            printer.emit(&diag);
            displayed += 1;
        }
    }

    state.sysprint.reclaimable_bytes = total_bytes;

    if state.scan.dangling.len() > max_display {
        let omitted = state.scan.dangling.len() - max_display;
        printer.emit(
            &Diagnostic::info(format!(
                "... and {omitted} more dangling reference(s) omitted"
            ))
            .help("pass `--verbose` to print all diagnostics"),
        );
    }

    if state.scan.dangling.is_empty() {
        printer.status(
            "Finished",
            &format!(
                "0 dangling references ({} owned, {} safelisted, {} protected)",
                state.scan.owned_count, state.scan.safelisted_count, state.scan.protected_count
            ),
        );
        RC_OK
    } else {
        printer.status_warn(
            "Finished",
            &format!(
                "{} dangling reference(s) ({} total; {} newly quarantined, {} ready to stage){}",
                state.scan.dangling.len(),
                format_bytes(total_bytes),
                state.reconcile.newly_quarantined.len(),
                expired_count,
                if write_ledger {
                    ""
                } else {
                    " [dry-run: ledger not written]"
                }
            ),
        );
        if expired_count > 0 {
            printer.emit(
                &Diagnostic::info(format!(
                    "{expired_count} item(s) have passed the 30-day drop delay"
                ))
                .help("preview with `tgc sweep` or stage reversibly with `tgc sweep --execute`"),
            );
        }
        RC_WARNING
    }
}

/// `step_3900_reorg_ledger()` — VSAM-style `ledger.dat` reorganization before sweeping:
/// drops ghost entries that no longer exist on disk, merges duplicates (keeping earliest epoch),
/// and atomically rewrites `ledger.dat` when executing.
fn step_3900_reorg_ledger(
    state: &mut JobState,
    persist: bool,
    verbose: bool,
    printer: &Printer,
) -> u8 {
    let report = state.ledger.reorg();
    if report.ghosts_dropped > 0 || report.duplicates_merged > 0 {
        printer.status(
            "Reorg",
            &format!(
                "ledger.dat compacted ({} ghost(s) dropped, {} duplicate(s) merged, {} active)",
                report.ghosts_dropped, report.duplicates_merged, report.active_records
            ),
        );
        if persist {
            if let Err(err) = state.ledger.save(&state.fds.ledger_file) {
                printer.emit(
                    &Diagnostic::error(format!(
                        "atomic rewrite of FD LEDGER-FILE failed during REORG: {err}"
                    ))
                    .code("E0101")
                    .location(shorten_home(&state.fds.ledger_file, &state.home)),
                );
                return RC_SEVERE_ERR;
            }
        }
    } else if verbose {
        printer.status(
            "Reorg",
            &format!("ledger.dat already compact ({} active)", report.active_records),
        );
    }
    RC_OK
}

/// `step_4000_sweep_expired()` — Runs `TGC-GUARD` (`step_4100` + `step_4200`),
/// checks `lsof`, and compacts expired references into `.tar.gz` archives via `step_4300`.
fn step_4000_sweep_expired(state: &mut JobState, opts: SweepOptions, printer: &Printer) -> u8 {
    if state.ledger.quarantined.is_empty() {
        printer.emit(
            &Diagnostic::info("nothing in quarantine to sweep")
                .help("run `tgc check --execute` first to index dangling references"),
        );
        return RC_OK;
    }

    let mode_label = if opts.execute { "EXECUTE" } else { "DRY-RUN" };
    let backup_label = if opts.require_backup {
        ", backup=gdrive"
    } else {
        ", backup=off"
    };
    printer.status(
        "Sweeping",
        &format!(
            "mode={mode_label}{}{backup_label} (TGC-GUARD cap/lock + lsof open-handle checks)",
            if opts.force { ", force=true" } else { "" }
        ),
    );

    let execute = opts.execute;
    state.sysprint.targets_scanned = state.ledger.quarantined.len();
    state.sweep = sweeper::sweep(
        &mut state.ledger,
        &state.owners,
        &state.home,
        &state.fds.trash_dir,
        &state.fds.audit_file,
        state.now,
        opts,
    );

    state.sysprint.reclaimable_bytes = state.sweep.bytes_reclaimed;

    for entry in &state.sweep.skipped_in_use {
        printer.emit(
            &Diagnostic::warning("skipped item with open file handles (`lsof` active)")
                .code("W0204")
                .location(shorten_home(&entry.path, &state.home))
                .note("a running process or daemon is actively reading/writing inside this path"),
        );
    }

    for (entry, reason) in &state.sweep.skipped_safety {
        printer.emit(
            &Diagnostic::info(format!("skipped `{}`: {reason}", entry.identifier))
                .location(shorten_home(&entry.path, &state.home)),
        );
    }

    if let Some(rc) = state.sweep.guard_abort_rc {
        state.sysprint.orphans_tracked = state.ledger.quarantined.len();
        return rc;
    }

    let mut step_rc = RC_OK;

    if execute {
        state.sysprint.items_swept = state.sweep.staged.len();
        if let Err(err) = state.ledger.save(&state.fds.ledger_file) {
            printer.emit(
                &Diagnostic::error(format!("atomic write to FD LEDGER-FILE failed: {err}"))
                    .code("E0101")
                    .location(shorten_home(&state.fds.ledger_file, &state.home)),
            );
            step_rc = RC_SEVERE_ERR;
        }
    }

    state.sysprint.orphans_tracked = state.ledger.quarantined.len();

    for entry in &state.sweep.staged {
        if state.sweep.dry_run {
            printer.emit(
                &Diagnostic::warning("would compact dangling reference to .tar.gz in ~/.tgc_trash (dry-run)")
                    .code("W0201")
                    .location(shorten_home(&entry.path, &state.home))
                    .note(format!("size: {}", format_bytes(entry.size_bytes))),
            );
        } else {
            printer.status(
                "Compacted",
                &format!(
                    "{} ({})",
                    shorten_home(&entry.path, &state.home),
                    format_bytes(entry.size_bytes)
                ),
            );
        }
    }

    for (path, err) in &state.sweep.errors {
        printer.emit(
            &Diagnostic::error(err.clone())
                .code("E0201")
                .location(shorten_home(path, &state.home)),
        );
    }

    if state.sweep.dry_run {
        printer.status_warn(
            "Dry-Run",
            &format!(
                "{} item(s) eligible ({}) | {} within 30-day TTL | {} skipped (in-use)",
                state.sweep.staged.len(),
                format_bytes(state.sweep.bytes_reclaimed),
                state.sweep.skipped_ttl.len(),
                state.sweep.skipped_in_use.len(),
            ),
        );
        if !state.sweep.staged.is_empty() {
            printer.emit(
                &Diagnostic::info("no files were modified (safe dry-run default)")
                    .help("pass `tgc sweep --execute` to reversibly stage these items into ~/.tgc_trash"),
            );
        }
    } else {
        printer.status(
            "Finished",
            &format!(
                "compacted {} item(s) into ~/.tgc_trash ({} -> {} .tar.gz; {} waiting TTL, {} in-use, {} error(s))",
                state.sweep.staged.len(),
                format_bytes(state.sweep.bytes_reclaimed),
                format_bytes(state.sweep.bytes_archived),
                state.sweep.skipped_ttl.len(),
                state.sweep.skipped_in_use.len(),
                state.sweep.errors.len(),
            ),
        );
        if let Some(manifest) = &state.sweep.manifest_path {
            printer.emit(
                &Diagnostic::info(format!(
                    "reversible manifest updated at {}",
                    shorten_home(manifest, &state.home)
                ))
                .help("use `tgc restore <path-or-id>` to undo, or `tgc purge --execute` after 7 days"),
            );
        }
    }

    if step_rc == RC_SEVERE_ERR {
        RC_SEVERE_ERR
    } else if !state.sweep.errors.is_empty() {
        RC_PARTIAL_ERR
    } else if !state.sweep.skipped_in_use.is_empty()
        || !state.ledger.quarantined.is_empty()
        || (state.sweep.dry_run && !state.sweep.staged.is_empty())
    {
        RC_WARNING
    } else {
        RC_OK
    }
}

/// `step_5000_report_status()` — Displays quarantined (`Q`) and protected (`P`) entries.
fn step_5000_report_status(state: &mut JobState, verbose: bool, printer: &Printer) -> u8 {
    let mut ready = 0usize;
    let mut waiting = 0usize;
    let mut total_bytes = 0u64;
    let mut ready_bytes = 0u64;

    for entry in state.ledger.quarantined.values() {
        total_bytes = total_bytes.saturating_add(entry.size_bytes);
        if entry.is_expired(state.now) {
            ready += 1;
            ready_bytes = ready_bytes.saturating_add(entry.size_bytes);
        } else {
            waiting += 1;
        }
    }

    state.sysprint.orphans_tracked = state.ledger.quarantined.len();
    state.sysprint.reclaimable_bytes = total_bytes;

    printer.status("FD LEDGER", &shorten_home(&state.fds.ledger_file, &state.home));
    printer.status("FD IGNORE", &shorten_home(&state.fds.ignore_file, &state.home));
    printer.status("FD TRASH", &shorten_home(&state.fds.trash_dir, &state.home));
    printer.status(
        "Quarantine",
        &format!(
            "{} total ({} waiting, {} ready to stage) — {} reclaimable ({} ready now)",
            state.ledger.quarantined.len(),
            waiting,
            ready,
            format_bytes(total_bytes),
            format_bytes(ready_bytes),
        ),
    );
    printer.status(
        "Protected",
        &format!(
            "{} [P] `'static` rule(s) (+{} from ignore.dat)",
            state.ledger.protected.len(),
            state.ledger.external_ignores.len()
        ),
    );

    if !state.ledger.protected.is_empty() {
        for entry in state.ledger.protected.values() {
            println!("  [{}]  {}", printer.green_bold("P"), entry.identifier);
        }
    }

    if state.ledger.quarantined.is_empty() {
        printer.emit(
            &Diagnostic::info("quarantine ledger is empty")
                .help("run `tgc check --execute` to scan ~/Library for dangling references"),
        );
        return RC_OK;
    }

    let mut entries: Vec<_> = state.ledger.quarantined.values().collect();
    entries.sort_by_key(|e| std::cmp::Reverse(e.size_bytes));

    let limit = if verbose { usize::MAX } else { 20 };
    for entry in entries.iter().take(limit) {
        let status_label = if entry.is_expired(state.now) {
            printer.yellow_bold("Q/READY")
        } else {
            printer.dim(&format!(
                "Q TTL {}",
                format_duration(entry.remaining_secs(state.now))
            ))
        };
        println!(
            "  [{status_label}] {:>9}  {}",
            format_bytes(entry.size_bytes),
            shorten_home(&entry.path, &state.home)
        );
    }

    if entries.len() > limit {
        println!(
            "  {} ... and {} more (use `tgc status --verbose`)",
            printer.dim("note:"),
            entries.len() - limit
        );
    }

    RC_WARNING
}

/// `step_6000_manage_protect()` — Lists, pins (`P`), or unpins `'static` lifetime rules.
fn step_6000_manage_protect(
    state: &mut JobState,
    target: Option<String>,
    remove: bool,
    list: bool,
    printer: &Printer,
) -> u8 {
    state.sysprint.orphans_tracked = state.ledger.quarantined.len();

    if list {
        printer.status(
            "Protected",
            &format!(
                "{} [P] `'static` rule(s) (+{} from ignore.dat)",
                state.ledger.protected.len(),
                state.ledger.external_ignores.len()
            ),
        );
        if state.ledger.protected.is_empty() && state.ledger.external_ignores.is_empty() {
            printer.emit(
                &Diagnostic::info("no user-defined protection rules")
                    .help("add one with `tgc protect <bundle-id-or-path>`"),
            );
        } else {
            for entry in state.ledger.protected.values() {
                println!("  [P]  'static  {}", entry.identifier);
            }
            for rule in &state.ledger.external_ignores {
                println!("  [P]  ignore   {rule}");
            }
        }
        return RC_OK;
    }

    let target = target.unwrap();

    if remove {
        if state.ledger.unprotect(&target) {
            if let Err(err) = state.ledger.save(&state.fds.ledger_file) {
                printer.emit(&Diagnostic::error(format!(
                    "atomic write to FD LEDGER-FILE failed: {err}"
                )));
                return RC_SEVERE_ERR;
            }
            printer.status(
                "Unpinned",
                &format!("removed [P] `'static` protection for `{target}`"),
            );
            return RC_OK;
        }
        printer.emit(
            &Diagnostic::warning(format!("`{target}` was not in the protected list"))
                .help("run `tgc protect --list` to view active rules"),
        );
        return RC_WARNING;
    }

    let (inserted, released) = state.ledger.protect(target.clone(), state.now, &state.home);
    state.sysprint.orphans_tracked = state.ledger.quarantined.len();

    if let Err(err) = state.ledger.save(&state.fds.ledger_file) {
        printer.emit(&Diagnostic::error(format!(
            "atomic write to FD LEDGER-FILE failed: {err}"
        )));
        return RC_SEVERE_ERR;
    }

    if inserted {
        printer.status(
            "Protected",
            &format!(
                "`{target}` marked [P] `'static` (released {released} quarantined entry/entries)"
            ),
        );
    } else {
        printer.emit(&Diagnostic::info(format!(
            "`{target}` is already marked [P] (`'static`)"
        )));
    }

    RC_OK
}

/// `step_8000_purge_trash()` — Two-tier permanent purge of `~/.tgc_trash/` archives older than 7 days.
fn step_8000_purge_trash(state: &mut JobState, opts: PurgeOptions, printer: &Printer) -> u8 {
    let mode = if opts.execute { "EXECUTE" } else { "DRY-RUN" };
    printer.status(
        "Purging",
        &format!(
            "{} (mode={mode}, retention={}){}",
            shorten_home(&state.fds.trash_dir, &state.home),
            format_duration(TRASH_PURGE_TTL_SECS),
            if opts.force { ", force=true" } else { "" }
        ),
    );

    let report = sweeper::purge_trash(&state.fds.trash_dir, &state.fds.audit_file, state.now, opts);
    state.sysprint.reclaimable_bytes = report.bytes_freed;

    if let Some(rc) = report.guard_abort_rc {
        return rc;
    }

    if opts.execute {
        state.sysprint.items_swept = report.purged_items;
    }

    for (path, err) in &report.errors {
        printer.emit(
            &Diagnostic::error(err.clone())
                .code("E0401")
                .location(shorten_home(path, &state.home)),
        );
    }

    if report.dry_run {
        printer.status_warn(
            "Dry-Run",
            &format!(
                "{} trashed item(s) eligible for permanent purge ({}) | {} batch(es) within 7-day retention",
                report.purged_items,
                format_bytes(report.bytes_freed),
                report.skipped_retention,
            ),
        );
        if report.purged_items > 0 {
            printer.emit(
                &Diagnostic::info("no trashed files were permanently deleted (safe dry-run default)")
                    .help("pass `tgc purge --execute` to permanently erase expired trash batches"),
            );
        }
    } else {
        printer.status(
            "Purged",
            &format!(
                "{} item(s) permanently erased ({} freed; {} batch(es) retained, {} error(s))",
                report.purged_items,
                format_bytes(report.bytes_freed),
                report.skipped_retention,
                report.errors.len(),
            ),
        );
    }

    if !report.errors.is_empty() {
        RC_PARTIAL_ERR
    } else if report.dry_run && report.purged_items > 0 {
        RC_WARNING
    } else {
        RC_OK
    }
}

/// `step_9000_emit_sysprint()` — Emits the tabular `SYSPRINT` batch summary and returns JCL `ExitCode`.
fn step_9000_emit_sysprint(printer: &Printer, summary: &SysprintSummary) -> ExitCode {
    printer.emit_sysprint(summary);
    ExitCode::from(summary.final_rc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{DROP_TTL_SECS, LedgerRecord};

    #[test]
    fn inventory_jsonl_escapes_path_and_emits_expected_schema() {
        let item = LedgerRecord::new_quarantined(
            PathBuf::from("/Users/test/Library/Caches/com.example.\"quoted\"\\dir"),
            "com.example.quoted".to_string(),
            1_700_000_000,
            1_700_000_500,
            4096,
        );
        let line = format_inventory_jsonl(&item, 1_700_001_000);
        assert_eq!(
            line,
            format!(
                r#"{{"path":"/Users/test/Library/Caches/com.example.\"quoted\"\\dir","size_bytes":4096,"state":"quarantined","protected":false,"orphaned_epoch":1700000000,"quarantined_at":1700000000,"last_seen_epoch":1700000500,"drop_at_epoch":{}}}"#,
                1_700_000_000 + DROP_TTL_SECS
            )
        );
        let prot = LedgerRecord::new_protected("/Users/test/Library/Caches/keep".to_string(), 1_700_000_000);
        let prot_line = format_inventory_jsonl(&prot, 1_700_001_000);
        assert!(prot_line.contains("\"state\":\"protected\""));
        assert!(prot_line.contains("\"protected\":true"));
    }

    #[test]
    fn bh8_inventory_expands_tilde_protected_paths() {
        let home = PathBuf::from("/Users/testuser");
        let mut ledger = Ledger::default();
        ledger.protect(
            "~/Library/Caches/com.example.tilde".to_string(),
            1_700_000_000,
            &home,
        );
        // Bare bundle ID rules are not filesystem paths and remain excluded
        ledger.protect("com.example.bundleonly".to_string(), 1_700_000_000, &home);

        let lines = render_inventory_lines(&ledger, &home, 1_700_001_000, true);
        assert_eq!(
            lines.len(),
            1,
            "tilde-prefixed protected path must be emitted in inventory JSONL"
        );
        assert!(lines[0].contains("/Users/testuser/Library/Caches/com.example.tilde"));
        assert!(lines[0].contains("\"state\":\"protected\""));
    }
}
