//**********************************************************************
//* IDENTIFICATION DIVISION.
//*   PROGRAM-ID.     TGCDIAG.
//*   VERSION.        y2026.1 SV v0.00.1.
//*   REMARKS.        RUSTC-STYLE DIAGNOSTICS & SYSOUT REPORT FORMATTER.
//*
//* DATA DIVISION.
//*   WORKING-STORAGE SECTION.
//*     01 WS-DIAG-LEVEL  (ERROR | WARNING | INFO).
//*     01 WS-PRINTER     (COLOR-ENABLED-FLAG).
//*
//* PROCEDURE DIVISION.
//*   1000-EMIT-DIAGNOSTIC.
//*   2000-RENDER-REPORT-LINE.
//*   3000-FORMAT-BYTES-AND-TTL.
//**********************************************************************

use std::env;
use std::io::{self, IsTerminal, Write};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Error,
    Warning,
    Info,
}

#[derive(Clone, Copy, Debug)]
pub struct Printer {
    color: bool,
}

impl Printer {
    pub fn new(no_color_flag: bool) -> Self {
        let env_no_color = env::var_os("NO_COLOR").is_some();
        let force_color = env::var_os("CLICOLOR_FORCE").is_some();
        let is_tty = io::stdout().is_terminal();
        let color = !no_color_flag && !env_no_color && (is_tty || force_color);
        Self { color }
    }

    #[cfg(test)]
    pub fn plain() -> Self {
        Self { color: false }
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

    /// Prints a rustc-style status line, e.g. `   Checking ~/Library (42 owners indexed)`
    pub fn status(&self, verb: &str, detail: &str) {
        let padded = format!("{verb:>12}");
        println!("{} {}", self.green_bold(&padded), detail);
    }

    pub fn status_warn(&self, verb: &str, detail: &str) {
        let padded = format!("{verb:>12}");
        println!("{} {}", self.yellow_bold(&padded), detail);
    }

    pub fn emit(&self, diag: &Diagnostic) {
        let mut out: Box<dyn Write> = if diag.level == Level::Error {
            Box::new(io::stderr())
        } else {
            Box::new(io::stdout())
        };
        let _ = write!(out, "{}", self.render(diag));
    }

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
                _ => self.cyan_bold(&format!("[{code}]")),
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
        assert_eq!(format_duration(108_000), "30h 00m");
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
}
