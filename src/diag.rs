//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-DIAG
//!   VERSION:      y2026.11 SV v0.2.8
//!   REMARKS:      RUSTC-STYLE DIAGNOSTICS & `SYSPRINT` BATCH SUMMARY TABLE.
//!
//! DATA DIVISION.
//!   WORKING-STORAGE SECTION.
//!     01 WS-DIAG-LEVEL      (ERROR | WARNING | INFO).
//!     01 WS-SYSPRINT-REPORT (ROOTS, SCANNED, ORPHANS, SWEPT, FINAL-RC).
//!
//! PROCEDURE DIVISION.
//!   1000-EMIT-DIAGNOSTIC.
//!   2000-RENDER-DIAGNOSTIC.
//!   3000-EMIT-SYSPRINT-SUMMARY.
//! ======================================================================

use std::cell::RefCell;
use std::env;
use std::io::{self, IsTerminal, Write};
use std::path::Path;

use crate::cli::VERSION;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Error,
    Warning,
    Info,
}

/// DATA DIVISION — `SYSPRINT` Job Summary counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SysprintSummary {
    pub roots_indexed: usize,   // PIC 9(08)
    pub targets_scanned: usize, // PIC 9(08)
    pub orphans_tracked: usize, // PIC 9(08)
    pub items_swept: usize,     // PIC 9(08)
    pub reclaimable_bytes: u64, // PIC 9(15)
    pub final_rc: u8,           // PIC 9(02) — 00, 04, 08, 12
}

#[derive(Debug)]
pub struct Printer {
    color: bool,
    diagnostics: Option<RefCell<String>>,
}

impl Printer {
    pub fn new(no_color_flag: bool) -> Self {
        let env_no_color = env::var_os("NO_COLOR").is_some();
        let force_color = env::var_os("CLICOLOR_FORCE").is_some();
        let is_tty = io::stdout().is_terminal();
        let color = !no_color_flag && !env_no_color && (is_tty || force_color);
        Self {
            color,
            diagnostics: None,
        }
    }

    #[cfg(test)]
    pub fn plain() -> Self {
        Self {
            color: false,
            diagnostics: None,
        }
    }

    #[cfg(target_os = "macos")]
    pub fn capture_diagnostics() -> Self {
        Self {
            color: false,
            diagnostics: Some(RefCell::default()),
        }
    }

    #[cfg(target_os = "macos")]
    pub fn captured_diagnostics(self) -> String {
        self.diagnostics
            .map(RefCell::into_inner)
            .unwrap_or_default()
    }

    pub fn is_capturing(&self) -> bool {
        self.diagnostics.is_some()
    }

    pub fn emit_error_text(&self, message: &str) {
        if let Some(diagnostics) = &self.diagnostics {
            let mut diagnostics = diagnostics.borrow_mut();
            diagnostics.push_str(message);
            diagnostics.push('\n');
        } else {
            eprintln!("{message}");
        }
    }

    fn style(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn bold(&self, text: &str) -> String {
        self.style("1", text)
    }

    pub fn dim(&self, text: &str) -> String {
        self.style("2", text)
    }

    pub fn red_bold(&self, text: &str) -> String {
        self.style("1;31", text)
    }

    pub fn yellow_bold(&self, text: &str) -> String {
        self.style("1;33", text)
    }

    pub fn green_bold(&self, text: &str) -> String {
        self.style("1;32", text)
    }

    pub fn cyan_bold(&self, text: &str) -> String {
        self.style("1;36", text)
    }

    pub fn blue_bold(&self, text: &str) -> String {
        self.style("1;34", text)
    }

    pub fn status(&self, verb: &str, detail: &str) {
        if self.diagnostics.is_some() {
            return;
        }
        let padded = format!("{verb:>12}");
        println!("{} {}", self.green_bold(&padded), detail);
    }

    pub fn status_warn(&self, verb: &str, detail: &str) {
        if self.diagnostics.is_some() {
            return;
        }
        let padded = format!("{verb:>12}");
        println!("{} {}", self.yellow_bold(&padded), detail);
    }

    /// 1000-EMIT-DIAGNOSTIC
    pub fn emit(&self, diag: &Diagnostic) {
        if let Some(diagnostics) = &self.diagnostics {
            diagnostics.borrow_mut().push_str(&self.render(diag));
            return;
        }
        let mut out: Box<dyn Write> = if diag.level == Level::Error {
            Box::new(io::stderr())
        } else {
            Box::new(io::stdout())
        };
        let _ = write!(out, "{}", self.render(diag));
    }

    /// 2000-RENDER-DIAGNOSTIC
    pub fn render(&self, diag: &Diagnostic) -> String {
        let mut buf = String::new();

        let colored_label = match diag.level {
            Level::Error => self.red_bold("error"),
            Level::Warning => self.yellow_bold("warning"),
            Level::Info => self.green_bold("info"),
        };

        if let Some(code) = diag.code {
            let code_str = match diag.level {
                Level::Error => self.red_bold(&format!("[{code}]")),
                Level::Warning => self.yellow_bold(&format!("[{code}]")),
                Level::Info => self.cyan_bold(&format!("[{code}]")),
            };
            buf.push_str(&format!(
                "{}{}: {}\n",
                colored_label,
                code_str,
                self.bold(&diag.message)
            ));
        } else {
            buf.push_str(&format!("{}: {}\n", colored_label, self.bold(&diag.message)));
        }

        let arrow = self.blue_bold("-->");
        let pipe = self.blue_bold("|");
        let eq = self.blue_bold("=");

        if let Some(loc) = &diag.location {
            buf.push_str(&format!("  {arrow} {loc}\n"));
        }

        if !diag.notes.is_empty() || !diag.helps.is_empty() {
            if diag.location.is_some() {
                buf.push_str(&format!("   {pipe}\n"));
            }
            for note in &diag.notes {
                buf.push_str(&format!("   {eq} {}: {note}\n", self.bold("note")));
            }
            for help in &diag.helps {
                buf.push_str(&format!("   {eq} {}: {help}\n", self.cyan_bold("help")));
            }
        }

        buf
    }

    /// 3000-EMIT-SYSPRINT-SUMMARY — Tabular `SYSPRINT` batch job summary to `stdout`.
    pub fn render_sysprint(&self, s: &SysprintSummary) -> String {
        let rc_text = format!("{:02}", s.final_rc);
        let rc_display = match s.final_rc {
            0 => self.green_bold(&format!("{rc_text:>26}")),
            4 => self.yellow_bold(&format!("{rc_text:>26}")),
            _ => self.red_bold(&format!("{rc_text:>26}")),
        };

        let space_text = format_bytes(s.reclaimable_bytes);
        let border = "+------------------------------------------+----------------------------+";
        format!(
            "\n{border}\n\
             | {:<40} | {:>26} |\n\
             {border}\n\
             | {:<40} | {:>26} |\n\
             | {:<40} | {:>26} |\n\
             | {:<40} | {:>26} |\n\
             | {:<40} | {:>26} |\n\
             | {:<40} | {:>26} |\n\
             | {:<40} | {rc_display} |\n\
             {border}\n",
            "SYSPRINT - TGC-MAC JOB SUMMARY",
            VERSION,
            "ROOTS INDEXED",
            s.roots_indexed,
            "TARGETS SCANNED",
            s.targets_scanned,
            "ORPHANS TRACKED",
            s.orphans_tracked,
            "ITEMS SWEPT",
            s.items_swept,
            "RECLAIMABLE SPACE",
            space_text,
            "FINAL CONDITION CODE (RC)",
        )
    }

    pub fn emit_sysprint(&self, s: &SysprintSummary) {
        print!("{}", self.render_sysprint(s));
    }
}

#[derive(Clone, Debug)]
pub struct Diagnostic {
    pub level: Level,
    pub code: Option<&'static str>,
    pub message: String,
    pub location: Option<String>,
    pub notes: Vec<String>,
    pub helps: Vec<String>,
}

impl Diagnostic {
    pub fn new(level: Level, message: impl Into<String>) -> Self {
        Self {
            level,
            code: None,
            message: message.into(),
            location: None,
            notes: Vec::new(),
            helps: Vec::new(),
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self::new(Level::Error, message)
    }

    pub fn warning(message: impl Into<String>) -> Self {
        Self::new(Level::Warning, message)
    }

    pub fn info(message: impl Into<String>) -> Self {
        Self::new(Level::Info, message)
    }

    pub fn code(mut self, code: &'static str) -> Self {
        self.code = Some(code);
        self
    }

    pub fn location(mut self, loc: impl Into<String>) -> Self {
        self.location = Some(loc.into());
        self
    }

    pub fn note(mut self, note: impl Into<String>) -> Self {
        self.notes.push(note.into());
        self
    }

    pub fn help(mut self, help: impl Into<String>) -> Self {
        self.helps.push(help.into());
        self
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_duration(secs: u64) -> String {
    if secs >= 86_400 {
        let days = secs / 86_400;
        let day_hours = (secs % 86_400) / 3600;
        return format!("{days}d {day_hours}h");
    }
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    let rem_secs = secs % 60;
    if hours > 0 {
        format!("{hours}h {mins:02}m")
    } else if mins > 0 {
        format!("{mins}m {rem_secs:02}s")
    } else {
        format!("{rem_secs}s")
    }
}

pub fn shorten_home(path: &Path, home: &Path) -> String {
    match path.strip_prefix(home) {
        Ok(rel) => format!("~/{}", rel.display()),
        Err(_) => path.display().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bytes_and_durations() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(format_duration(2_592_000), "30d 0h");
        assert_eq!(format_duration(29 * 86_400 + 14 * 3600 + 59 * 60), "29d 14h");
        assert_eq!(format_duration(86_400), "1d 0h");
        assert_eq!(format_duration(86_399), "23h 59m");
        assert_eq!(format_duration(3661), "1h 01m");
        assert_eq!(format_duration(45), "45s");
    }

    #[test]
    fn renders_rustc_style_diagnostic() {
        let p = Printer::plain();
        let d = Diagnostic::warning("dangling reference detected")
            .code("W0101")
            .location("~/Library/Caches/com.example.ghost")
            .note("zero active owners in /Applications or $PATH")
            .help("run `tgc protect com.example.ghost` to pin it");
        let rendered = p.render(&d);
        assert!(rendered.contains("warning[W0101]: dangling reference detected"));
        assert!(rendered.contains("--> ~/Library/Caches/com.example.ghost"));
        assert!(rendered.contains("= note: zero active owners"));
        assert!(rendered.contains("= help: run `tgc protect com.example.ghost`"));
    }

    #[test]
    fn renders_sysprint_table_with_all_required_rows() {
        let p = Printer::plain();
        let table = p.render_sysprint(&SysprintSummary {
            roots_indexed: 2291,
            targets_scanned: 842,
            orphans_tracked: 12,
            items_swept: 3,
            reclaimable_bytes: 5 * 1024 * 1024,
            final_rc: 4,
        });
        assert!(table.contains("ROOTS INDEXED"));
        assert!(table.contains("TARGETS SCANNED"));
        assert!(table.contains("ORPHANS TRACKED"));
        assert!(table.contains("ITEMS SWEPT"));
        assert!(table.contains("RECLAIMABLE SPACE"));
        assert!(table.contains("5.0 MB"));
        assert!(table.contains("FINAL CONDITION CODE (RC)"));
        assert!(table.contains("2291"));
        assert!(table.contains("04"));
    }
}
