//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-JCL
//!   VERSION:      y2026.1 SV v0.00.4-alpha
//!   REMARKS:      JCL-STYLE RUST BATCH JOB ENGINE (`Job`, `Dd`, `Step`, `Cond`).
//!                 PROVIDES DECLARATIVE JOB CARDS, DD ALLOCATIONS, COND GATING,
//!                 AND MAXCC RETURN-CODE PROPAGATION IN PURE RUST `std`.
//!
//! DATA DIVISION (WORKING-STORAGE).
//!   01 WS-JOB-CARD    (JOB-NAME, DESCRIPTION, CLASS, MSGCLASS).
//!   01 WS-DD-CARD     (DD-NAME, TARGET-PATH-OR-SYSOUT, DISP).
//!   01 WS-EXEC-STEP   (STEP-NAME, PGM-NAME, COND-RULE, ACTION).
//!   01 WS-RETURN-CODES.
//!      05 RC-OK           PIC 9(02) VALUE 00.
//!      05 RC-WARNING      PIC 9(02) VALUE 04.
//!      05 RC-PARTIAL-ERR  PIC 9(02) VALUE 08.
//!      05 RC-SEVERE-ERR   PIC 9(02) VALUE 12.
//!
//! PROCEDURE DIVISION.
//!   1000-DEFINE-JOB.
//!   2000-ALLOCATE-DD.
//!   3000-EVALUATE-COND.
//!   4000-SUBMIT-JOB.
//! ======================================================================

use std::path::PathBuf;

use crate::diag::Printer;

/// `RC = 00` — Clean run; zero dangling references found.
pub const RC_OK: u8 = 0;
/// `RC = 04` — Warning; dangling references detected or quarantined (30-hour timer active).
pub const RC_WARNING: u8 = 4;
/// `RC = 08` — Partial error; permission denied on a target path or unreadable `Info.plist`.
pub const RC_PARTIAL_ERR: u8 = 8;
/// `RC = 12` — Severe error; `ledger.dat` corruption or failed atomic write.
pub const RC_SEVERE_ERR: u8 = 12;

/// JCL `DISP=` dataset disposition in Rust.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disp {
    /// `DISP=SHR` — Read-only shared dataset.
    Shr,
    /// `DISP=OLD` — Exclusive read/write dataset.
    Old,
    /// `DISP=MOD` — Append-only log dataset.
    Mod,
    /// `SYSOUT=*` — Standard spool output stream.
    Sysout,
}

impl Disp {
    pub fn as_jcl_str(self) -> &'static str {
        match self {
            Disp::Shr => "SHR",
            Disp::Old => "OLD",
            Disp::Mod => "MOD",
            Disp::Sysout => "SYSOUT=*",
        }
    }
}

/// JCL `DD` target — either a filesystem path (`DSN`/`PATH`) or `SYSOUT=*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DdTarget {
    Path(PathBuf),
    Sysout,
}

/// Declarative JCL-style `//<DDNAME> DD ...` statement in Rust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dd {
    pub name: &'static str,
    pub target: DdTarget,
    pub disp: Disp,
}

impl Dd {
    pub fn path(name: &'static str, path: impl Into<PathBuf>, disp: Disp) -> Self {
        Self {
            name,
            target: DdTarget::Path(path.into()),
            disp,
        }
    }

    pub fn sysout(name: &'static str) -> Self {
        Self {
            name,
            target: DdTarget::Sysout,
            disp: Disp::Sysout,
        }
    }
}

/// Declarative JCL-style `COND=` execution gate.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cond {
    /// Run step unconditionally.
    Always,
    /// Run step only if `MAXCC < threshold` (e.g., skip on severe error `RC >= 12`).
    MaxRcLt(u8),
    /// Run step only if `MAXCC <= threshold` (e.g., `COND=(4,LT)`).
    MaxRcLe(u8),
    /// Run step only if all previous steps finished with `RC = 00`.
    CleanOnly,
}

impl Cond {
    /// 3000-EVALUATE-COND
    pub fn allows(self, max_cc: u8) -> bool {
        match self {
            Cond::Always => true,
            Cond::MaxRcLt(limit) => max_cc < limit,
            Cond::MaxRcLe(limit) => max_cc <= limit,
            Cond::CleanOnly => max_cc == RC_OK,
        }
    }
}

/// Result recorded for each step in a submitted JCL-style Rust `Job`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    Executed {
        step_name: &'static str,
        pgm: &'static str,
        rc: u8,
    },
    Bypassed {
        step_name: &'static str,
        pgm: &'static str,
    },
}

/// Declarative JCL-style `//<STEPNAME> EXEC PGM=<PGM>,COND=...` step in Rust.
pub struct Step<'a, S> {
    pub step_name: &'static str,
    pub pgm: &'static str,
    pub cond: Cond,
    action: Box<dyn FnOnce(&mut S) -> u8 + 'a>,
}

impl<'a, S> Step<'a, S> {
    pub fn exec<F>(step_name: &'static str, pgm: &'static str, action: F) -> Self
    where
        F: FnOnce(&mut S) -> u8 + 'a,
    {
        Self {
            step_name,
            pgm,
            cond: Cond::MaxRcLt(RC_SEVERE_ERR),
            action: Box::new(action),
        }
    }

    pub fn cond(mut self, cond: Cond) -> Self {
        self.cond = cond;
        self
    }
}

/// Outcome of submitting a JCL-style Rust `Job`.
#[derive(Debug)]
pub struct JobReport {
    pub max_cc: u8,
    #[allow(dead_code)]
    pub outcomes: Vec<StepOutcome>,
}

/// Declarative JCL-style `//<JOBNAME> JOB ...` batch pipeline in Rust.
pub struct Job<'a, S> {
    pub job_name: &'static str,
    pub description: &'static str,
    pub class: char,
    pub msgclass: char,
    pub dds: Vec<Dd>,
    steps: Vec<Step<'a, S>>,
}

impl<'a, S> Job<'a, S> {
    /// 1000-DEFINE-JOB
    pub fn new(job_name: &'static str, description: &'static str) -> Self {
        Self {
            job_name,
            description,
            class: 'A',
            msgclass: 'X',
            dds: Vec::new(),
            steps: Vec::new(),
        }
    }

    pub fn class(mut self, class: char) -> Self {
        self.class = class;
        self
    }

    pub fn msgclass(mut self, msgclass: char) -> Self {
        self.msgclass = msgclass;
        self
    }

    /// 2000-ALLOCATE-DD
    pub fn dd(mut self, dd: Dd) -> Self {
        self.dds.push(dd);
        self
    }

    pub fn step(mut self, step: Step<'a, S>) -> Self {
        self.steps.push(step);
        self
    }

    /// 4000-SUBMIT-JOB — Runs steps sequentially, honoring `COND=` gates and propagating `MAXCC`.
    pub fn submit(self, state: &mut S, verbose: bool, printer: &Printer) -> JobReport {
        if verbose {
            let job_banner = format!(
                "//{} JOB CLASS={},MSGCLASS={} '{}'",
                self.job_name, self.class, self.msgclass, self.description
            );
            println!("{}", printer.dim(&job_banner));
            for dd in &self.dds {
                let dd_line = match &dd.target {
                    DdTarget::Path(p) => {
                        format!("//{:<8} DD PATH='{}',DISP={}", dd.name, p.display(), dd.disp.as_jcl_str())
                    }
                    DdTarget::Sysout => format!("//{:<8} DD {}", dd.name, dd.disp.as_jcl_str()),
                };
                println!("{}", printer.dim(&dd_line));
            }
        }

        let mut max_cc = RC_OK;
        let mut outcomes = Vec::with_capacity(self.steps.len());

        for step in self.steps {
            if !step.cond.allows(max_cc) {
                if verbose {
                    let msg = format!(
                        "IEF202I {} {} ({}) - STEP BYPASSED DUE TO COND (MAXCC={max_cc:02})",
                        self.job_name, step.step_name, step.pgm
                    );
                    println!("{}", printer.dim(&msg));
                }
                outcomes.push(StepOutcome::Bypassed {
                    step_name: step.step_name,
                    pgm: step.pgm,
                });
                continue;
            }

            let step_rc = (step.action)(state);
            if step_rc > max_cc {
                max_cc = step_rc;
            }
            if verbose {
                let msg = format!(
                    "IEF142I {} {} ({}) - STEP EXECUTED - COND CODE {step_rc:02}",
                    self.job_name, step.step_name, step.pgm
                );
                println!("{}", printer.dim(&msg));
            }
            outcomes.push(StepOutcome::Executed {
                step_name: step.step_name,
                pgm: step.pgm,
                rc: step_rc,
            });
        }

        JobReport { max_cc, outcomes }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cond_gate_bypasses_steps_after_severe_error() {
        let printer = Printer::plain();
        let mut trace: Vec<&'static str> = Vec::new();

        let report = Job::new("TGCTEST", "COND GATE TEST")
            .class('A')
            .msgclass('X')
            .dd(Dd::sysout("SYSPRINT"))
            .step(Step::exec("STEP1000", "TGC-INIT", |t: &mut Vec<&'static str>| {
                t.push("STEP1000");
                RC_WARNING
            }))
            .step(
                Step::exec("STEP2000", "TGC-FAIL", |t: &mut Vec<&'static str>| {
                    t.push("STEP2000");
                    RC_SEVERE_ERR
                })
                .cond(Cond::MaxRcLe(RC_WARNING)),
            )
            .step(
                Step::exec("STEP3000", "TGC-SKIP", |t: &mut Vec<&'static str>| {
                    t.push("STEP3000");
                    RC_OK
                })
                .cond(Cond::MaxRcLt(RC_SEVERE_ERR)),
            )
            .submit(&mut trace, false, &printer);

        assert_eq!(trace, vec!["STEP1000", "STEP2000"]);
        assert_eq!(report.max_cc, RC_SEVERE_ERR);
        assert_eq!(
            report.outcomes,
            vec![
                StepOutcome::Executed {
                    step_name: "STEP1000",
                    pgm: "TGC-INIT",
                    rc: RC_WARNING
                },
                StepOutcome::Executed {
                    step_name: "STEP2000",
                    pgm: "TGC-FAIL",
                    rc: RC_SEVERE_ERR
                },
                StepOutcome::Bypassed {
                    step_name: "STEP3000",
                    pgm: "TGC-SKIP",
                },
            ]
        );
    }

    #[test]
    fn clean_only_gate_respects_warning() {
        let printer = Printer::plain();
        let mut ran_second = false;

        let report = Job::new("TGCWARN", "CLEAN ONLY TEST")
            .step(Step::exec("STEP01", "PGM1", |_: &mut bool| RC_WARNING))
            .step(
                Step::exec("STEP02", "PGM2", |flag: &mut bool| {
                    *flag = true;
                    RC_OK
                })
                .cond(Cond::CleanOnly),
            )
            .submit(&mut ran_second, false, &printer);

        assert!(!ran_second);
        assert_eq!(report.max_cc, RC_WARNING);
    }
}
