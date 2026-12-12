//! Interactive macOS front end for TGC's read-only reports.

use std::collections::BTreeMap;
use std::env;
use std::ffi::{c_int, c_ulong};
use std::fmt::Write as _;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::process::{Command, Output, Stdio};

use crate::{
    cache_cleanup,
    diag::Printer,
    jcl::{RC_OK, RC_SEVERE_ERR},
    resolve_home_dir, JobState,
};

mod ledger_reports;
mod library_report;

struct Action {
    label: &'static str,
    description: &'static str,
    load: fn() -> Report,
}

const ACTIONS: [Action; 4] = [
    Action {
        label: "Ledger status",
        description: "Quarantined entries, grace periods, and reclaimable space.",
        load: ledger_reports::status,
    },
    Action {
        label: "Protected rules",
        description: "Review paths and identifiers pinned for protection.",
        load: ledger_reports::protected,
    },
    Action {
        label: "Library check (dry run)",
        description: "Scan for dangling references without updating the ledger.",
        load: library_report::load,
    },
    Action {
        label: "Aged caches (dry run)",
        description: "Preview recognized cache files at least 365 days old.",
        load: aged_cache_report,
    },
];

const MIN_COLUMNS: usize = 34;
const MIN_ROWS: usize = 12;

pub fn should_launch() -> bool {
    env::args_os().len() == 1
        && io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && env::var_os("TERM").is_some_and(|term| !term.is_empty() && term != "dumb")
}

pub fn run() -> io::Result<()> {
    let terminal = Terminal::enter()?;
    let palette = Palette::detect();
    let mut input = io::stdin().lock();
    let mut selected = 0;
    let mut report: Option<Report> = None;
    let mut scroll = 0;
    let mut last_size = None;
    let mut redraw = true;

    loop {
        let (columns, rows) = terminal_size(input.as_raw_fd())?;
        let fits = columns >= MIN_COLUMNS && rows >= MIN_ROWS;
        let page = rows.saturating_sub(10) + usize::from(rows == MIN_ROWS);
        redraw |= last_size != Some((columns, rows));
        last_size = Some((columns, rows));
        if redraw && fits {
            let mut frame = Frame::new(columns, rows, palette);
            match &mut report {
                Some(report) => {
                    frame.row(ACTIONS[selected].label, Style::Title);
                    frame.row(&report.status, report.status_style);
                    frame.rule('├', '┤');
                    let lines = report.lines(frame.width - 4);
                    scroll = scroll.min(lines.len().saturating_sub(page));
                    for line in lines.iter().skip(scroll).take(page) {
                        frame.draw_row(line.iter().map(|(text, style)| (text.as_str(), *style)));
                    }
                    let footer = if frame.width >= 69 && !lines.is_empty() {
                        format!(
                            "↑/↓ Scroll  PgUp/PgDn Page  B Back  Q Quit   LINE {}/{}",
                            scroll + 1,
                            lines.len()
                        )
                    } else {
                        String::from("↑/↓ Scroll  B Back  Q Quit")
                    };
                    frame.footer(&[&footer]);
                }
                None => {
                    frame.row("MAIN MENU", Style::Title);
                    frame.rule('├', '┤');
                    for (index, action) in ACTIONS.iter().enumerate() {
                        let (marker, style) = if index == selected {
                            ('>', Style::Selected)
                        } else {
                            (' ', Style::Text)
                        };
                        frame.row(&format!("{marker} {} {}", index + 1, action.label), style);
                    }
                    if frame.width >= 66 && rows >= 15 {
                        frame.rule('├', '┤');
                        frame.row(ACTIONS[selected].description, Style::Secondary);
                    }
                    if frame.width >= 50 {
                        frame.footer(&["1-4 Open   ↑/↓ Select   Enter Open   Q Quit"]);
                    } else if rows > MIN_ROWS {
                        frame.footer(&["1-4 Open     Enter Open", "↑/↓ Select   Q Quit"]);
                    } else {
                        frame.footer(&["1-4 Open  ↑/↓ Move  Q Quit"]);
                    }
                }
            }
            frame.finish(&terminal)?;
        } else if redraw {
            terminal.write(&format!(
                "{}\x1b[H\x1b[2JResize to {MIN_COLUMNS}×{MIN_ROWS}\r\nPress a key to refresh\r\nQ Quit",
                palette.sgr(Style::Text),
            ))?;
        }

        let key = read_key(&mut input)?;
        redraw = !matches!(key, Key::Idle);
        match key {
            Key::Quit => return Ok(()),
            Key::Up if report.is_some() => scroll = scroll.saturating_sub(1),
            Key::Down if report.is_some() => scroll = scroll.saturating_add(1),
            Key::PageUp if report.is_some() => scroll = scroll.saturating_sub(page),
            Key::PageDown if report.is_some() => scroll = scroll.saturating_add(page),
            Key::Up => selected = (selected + ACTIONS.len() - 1) % ACTIONS.len(),
            Key::Down => selected = (selected + 1) % ACTIONS.len(),
            Key::Back => report = None,
            Key::Open | Key::Choose(_) if report.is_none() && fits => {
                if let Key::Choose(index) = key {
                    selected = index;
                }
                let action = &ACTIONS[selected];
                let mut frame = Frame::new(columns, rows, palette);
                frame.row(action.label, Style::Title);
                frame.rule('├', '┤');
                frame.row("Reading report…", Style::Text);
                frame.finish(&terminal)?;
                report = Some((action.load)());
                scroll = 0;
            }
            _ => {}
        }
    }
}

fn aged_cache_report() -> Report {
    let mut state = match load_job_state() {
        Ok(state) => state,
        Err(report) => return report,
    };
    let printer = Printer::capture_diagnostics();
    let preview = match cache_cleanup::preview(&mut state, &printer) {
        Ok(preview) => preview,
        Err(rc) => {
            return Report::from_rc(
                rc,
                ReportBody::with_diagnostics(&printer.captured_diagnostics()),
            );
        }
    };
    preview.report_issues(&printer);
    let mut body = ReportBody::default();
    let _ = write!(
        body,
        "Save a plan to review before applying from the shell.\n\
         tgc sweep --aged-caches --plan <file>\n\
         tgc sweep --aged-caches --plan <file> --execute\n\n{}",
        preview.listing()
    );
    let _ = write!(body, "{}", printer.captured_diagnostics());
    Report::from_rc(RC_OK, body)
}

struct Report {
    status: String,
    status_style: Style,
    body: ReportBody,
    wrapped_width: usize,
    wrapped_lines: Vec<ReportLine>,
}

impl Report {
    fn from_rc(rc: u8, body: ReportBody) -> Self {
        Self {
            status: format!("RC {rc:02}"),
            status_style: if rc == RC_OK {
                Style::Title
            } else {
                Style::Attention
            },
            body,
            wrapped_width: 0,
            wrapped_lines: Vec::new(),
        }
    }

    fn lines(&mut self, width: usize) -> &[ReportLine] {
        if width != self.wrapped_width {
            self.wrapped_lines = wrap_report(&self.body, width);
            self.wrapped_width = width;
        }
        &self.wrapped_lines
    }
}

fn load_job_state() -> Result<JobState, Report> {
    resolve_home_dir()
        .map(|home| JobState::init(home, None))
        .ok_or_else(|| {
            Report::from_rc(
                RC_SEVERE_ERR,
                ReportBody::with_diagnostics(
                    "error: could not determine an absolute HOME directory",
                ),
            )
        })
}

#[derive(Default)]
struct ReportBody {
    text: String,
    accents: Vec<(Range<usize>, Style)>,
}

type ReportLine = Vec<(String, Style)>;

impl ReportBody {
    fn with_diagnostics(diagnostics: &str) -> Self {
        let mut body = Self::default();
        for line in diagnostics.lines() {
            let style = if line.starts_with("warning") || line.starts_with("error") {
                Style::Attention
            } else {
                Style::Secondary
            };
            body.styled(line, style);
            body.text.push('\n');
        }
        body
    }

    fn styled(&mut self, text: &str, style: Style) {
        let start = self.text.len();
        self.text.push_str(text);
        if style != Style::Text && !text.is_empty() {
            self.accents.push((start..self.text.len(), style));
        }
    }
}

impl std::fmt::Write for ReportBody {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        self.text.push_str(text);
        Ok(())
    }
}

struct ListingRow<const N: usize> {
    fields: [String; N],
    detail: Option<String>,
    attention: bool,
}

fn append_listing<const N: usize>(
    body: &mut ReportBody,
    headings: [&str; N],
    styles: [Style; N],
    rows: &[ListingRow<N>],
) {
    let width = |s: &str| s.chars().map(cell_budget).sum::<usize>();
    let mut widths = headings.map(width);
    for row in rows {
        for (column, value) in widths.iter_mut().zip(&row.fields) {
            *column = (*column).max(width(value));
        }
    }
    let write_row = |body: &mut ReportBody, fields: [&str; N], styles: [Style; N]| {
        for (index, (value, column)) in fields.into_iter().zip(widths).enumerate() {
            body.styled(value, styles[index]);
            if index + 1 < N {
                body.text.push_str(&" ".repeat(column - width(value) + 2));
            }
        }
        body.text.push('\n');
    };
    body.text.push('\n');
    write_row(body, headings, [Style::Title; N]);
    let rules = headings.map(|heading| "-".repeat(width(heading)));
    write_row(
        body,
        rules.each_ref().map(String::as_str),
        [Style::Secondary; N],
    );
    for row in rows {
        let mut row_styles = styles;
        if row.attention {
            row_styles[0] = Style::Attention;
        }
        write_row(body, row.fields.each_ref().map(String::as_str), row_styles);
        if let Some(detail) = &row.detail {
            body.text.push_str("  ");
            body.styled(
                detail,
                if row.attention {
                    Style::Attention
                } else {
                    Style::Secondary
                },
            );
            body.text.push('\n');
        }
    }
}

fn totals_by_identifier<'a>(
    entries: impl IntoIterator<Item = (&'a str, u64)>,
) -> BTreeMap<&'a str, (usize, u64)> {
    let mut totals = BTreeMap::new();
    for (identifier, bytes) in entries {
        let (count, total) = totals.entry(identifier).or_insert((0, 0_u64));
        *count += 1;
        *total = total.saturating_add(bytes);
    }
    totals
}

fn append_identifier_total(detail: &mut String, (count, bytes): (usize, u64)) {
    if count > 1 {
        let _ = write!(
            detail,
            "  |  ID total: {bytes} estimated B across {count} entries"
        );
    }
}

fn escape_controls(text: &str) -> String {
    let mut escaped = String::new();
    for ch in text.chars() {
        if ch.is_control() || ch == '\\' {
            escaped.extend(ch.escape_default());
        } else {
            escaped.push(ch);
        }
    }
    escaped
}

enum Key {
    Up,
    Down,
    PageUp,
    PageDown,
    Open,
    Choose(usize),
    Back,
    Quit,
    Idle,
    Other,
}

fn read_key(input: &mut impl BufRead) -> io::Result<Key> {
    let mut bytes = input.bytes();
    let Some(byte) = bytes.next().transpose()? else {
        return Ok(Key::Idle);
    };
    Ok(match byte {
        b'q' | b'Q' | 3 | 4 => Key::Quit,
        b'\r' | b'\n' => Key::Open,
        b'1'..=b'4' => Key::Choose(usize::from(byte - b'1')),
        b'b' | b'B' => Key::Back,
        b'k' => Key::Up,
        b'j' => Key::Down,
        27 => match bytes.next().transpose()? {
            Some(b'[') => {
                let mut seq = [0u8; 16];
                let mut len = 0usize;
                while len < seq.len() {
                    let Some(next) = bytes.next().transpose()? else {
                        break;
                    };
                    seq[len] = next;
                    len += 1;
                    if (0x40..=0x7E).contains(&next) {
                        break;
                    }
                }
                match &seq[..len] {
                    b"A" => Key::Up,
                    b"B" => Key::Down,
                    b"5~" => Key::PageUp,
                    b"6~" => Key::PageDown,
                    _ => Key::Other,
                }
            }
            Some(b'O') => match bytes.next().transpose()? {
                Some(b'A') => Key::Up,
                Some(b'B') => Key::Down,
                _ => Key::Other,
            },
            Some(b'q' | b'Q' | 3 | 4) => Key::Quit,
            _ => Key::Other,
        },
        _ => Key::Other,
    })
}

struct Terminal {
    saved: String,
}

impl Terminal {
    fn enter() -> io::Result<Self> {
        let saved = stty(&["-g"])?;
        let terminal = Self {
            saved: String::from_utf8_lossy(&saved.stdout).trim().to_owned(),
        };
        stty(&[
            "-icanon", "-echo", "-isig", "-iexten", "-ixon", "min", "0", "time", "2",
        ])?;
        terminal.write("\x1b[?1049h\x1b[?25l")?;
        Ok(terminal)
    }

    fn write(&self, text: &str) -> io::Result<()> {
        let mut stdout = io::stdout().lock();
        stdout.write_all(text.as_bytes())?;
        stdout.flush()
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = stty(&[&self.saved]);
        let _ = self.write("\x1b[0m\x1b[?25h\x1b[?1049l");
    }
}

fn stty(args: &[&str]) -> io::Result<Output> {
    let output = Command::new("/bin/stty")
        .args(args)
        .stdin(Stdio::inherit())
        .output()?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim(),
        ))
    }
}

#[derive(Default)]
#[repr(C)]
struct WinSize {
    rows: u16,
    columns: u16,
    x_pixels: u16,
    y_pixels: u16,
}

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

fn terminal_size(fd: c_int) -> io::Result<(usize, usize)> {
    // Darwin's TIOCGWINSZ writes one struct winsize to a caller-owned buffer.
    const TIOCGWINSZ: c_ulong = 0x4008_7468;
    let mut size = WinSize::default();
    if unsafe { ioctl(fd, TIOCGWINSZ, &mut size as *mut WinSize) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let columns = if size.columns == 0 {
        80
    } else {
        size.columns.into()
    };
    let rows = if size.rows == 0 { 24 } else { size.rows.into() };
    Ok((columns, rows))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    Text,
    Border,
    Header,
    Title,
    Selected,
    Shortcut,
    Secondary,
    Estimate,
    Attention,
}

#[derive(Clone, Copy)]
enum Palette {
    TrueColor,
    Indexed,
    Basic,
    Plain,
}

impl Palette {
    fn detect() -> Self {
        let term = env::var("TERM").unwrap_or_default();
        let colorterm = env::var("COLORTERM").unwrap_or_default();
        if env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty()) {
            Self::Plain
        } else if matches!(colorterm.as_str(), "truecolor" | "24bit") || term == "xterm-ghostty" {
            Self::TrueColor
        } else if term.contains("256color") {
            Self::Indexed
        } else if term.starts_with("vt") {
            Self::Plain
        } else {
            Self::Basic
        }
    }

    fn sgr(self, style: Style) -> &'static str {
        use Style::{
            Attention, Border, Estimate, Header, Secondary, Selected, Shortcut, Text, Title,
        };

        match (self, style) {
            (Self::TrueColor, Text) => "\x1b[0;38;2;220;232;242;48;2;9;27;49m",
            (Self::TrueColor, Border) => "\x1b[0;38;2;93;148;171;48;2;9;27;49m",
            (Self::TrueColor, Header) => "\x1b[0;1;38;2;188;250;235;48;2;21;64;83m",
            (Self::TrueColor, Title) => "\x1b[0;1;38;2;191;233;236;48;2;9;27;49m",
            (Self::TrueColor, Selected) => "\x1b[0;1;38;2;7;29;46;48;2;105;224;245m",
            (Self::TrueColor, Shortcut) => "\x1b[0;38;2;160;199;219;48;2;9;27;49m",
            (Self::TrueColor, Secondary) => "\x1b[0;38;2;160;182;202;48;2;9;27;49m",
            (Self::TrueColor, Estimate) => "\x1b[0;1;38;2;148;241;192;48;2;9;27;49m",
            (Self::TrueColor, Attention) => "\x1b[0;1;38;2;255;196;104;48;2;9;27;49m",
            (Self::Indexed, Text) => "\x1b[0;38;5;255;48;5;17m",
            (Self::Indexed, Border) => "\x1b[0;38;5;73;48;5;17m",
            (Self::Indexed, Header) => "\x1b[0;1;38;5;159;48;5;23m",
            (Self::Indexed, Title) => "\x1b[0;1;38;5;159;48;5;17m",
            (Self::Indexed, Selected) => "\x1b[0;1;38;5;17;48;5;117m",
            (Self::Indexed, Shortcut) => "\x1b[0;38;5;153;48;5;17m",
            (Self::Indexed, Secondary) => "\x1b[0;38;5;250;48;5;17m",
            (Self::Indexed, Estimate) => "\x1b[0;1;38;5;121;48;5;17m",
            (Self::Indexed, Attention) => "\x1b[0;1;38;5;215;48;5;17m",
            (Self::Basic | Self::Plain, Selected) => "\x1b[0;1;7m",
            (Self::Basic, Estimate) => "\x1b[0;1;32m",
            (Self::Plain, Estimate) => "\x1b[0;1m",
            (Self::Basic, Attention) => "\x1b[0;1;33m",
            (Self::Basic, Header | Title) => "\x1b[0;1;36m",
            (Self::Basic, Border | Shortcut) => "\x1b[0;36m",
            (Self::Plain, Header | Title | Attention) => "\x1b[0;1m",
            (Self::Basic, Text | Secondary)
            | (Self::Plain, Text | Border | Shortcut | Secondary) => "\x1b[0m",
        }
    }
}

struct Frame {
    text: String,
    width: usize,
    next_row: usize,
    bottom: usize,
    palette: Palette,
}

impl Frame {
    fn new(columns: usize, rows: usize, palette: Palette) -> Self {
        let width = columns.saturating_sub(2).max(4);
        let mut frame = Self {
            text: format!("{}\x1b[H\x1b[2J\r\n", palette.sgr(Style::Text)),
            width,
            next_row: 2,
            bottom: rows.saturating_sub(usize::from(rows > MIN_ROWS)),
            palette,
        };
        frame.rule('┌', '┐');
        frame.row("GARBAGE COLLECTOR", Style::Header);
        frame
    }

    fn rule(&mut self, left: char, right: char) {
        self.text.push_str(self.palette.sgr(Style::Border));
        self.text.push(' ');
        self.text.push(left);
        self.text
            .push_str(&"─".repeat(self.width.saturating_sub(2)));
        self.text.push(right);
        self.text.push_str("\r\n");
        self.next_row += 1;
    }

    fn row(&mut self, text: &str, style: Style) {
        self.draw_row([(text, style)]);
    }

    fn draw_row<'a>(&mut self, parts: impl IntoIterator<Item = (&'a str, Style)>) {
        let mut parts = parts.into_iter().peekable();
        let first_style = parts.peek().map_or(Style::Text, |(_, style)| *style);
        self.text.push_str(self.palette.sgr(Style::Border));
        self.text.push(' ');
        self.text.push('│');
        self.text.push_str(self.palette.sgr(first_style));
        if matches!(first_style, Style::Header | Style::Selected) {
            // Fill the bar before drawing its label.
            self.text
                .push_str(&" ".repeat(self.width.saturating_sub(2)));
            let _ = write!(self.text, "\x1b[{}G", 3);
        }
        self.text.push(' ');
        let max_cells = self.width.saturating_sub(4);
        let mut width = 0;
        'row: for (text, style) in parts {
            self.text.push_str(self.palette.sgr(style));
            for ch in text.chars() {
                // Never emit raw terminal control/escape sequences from untrusted text.
                let ch = if ch.is_control() { ' ' } else { ch };
                width += cell_budget(ch);
                if width > max_cells {
                    break 'row;
                }
                self.text.push(ch);
            }
        }
        self.text.push_str(self.palette.sgr(Style::Border));
        let _ = write!(self.text, "\x1b[{}G│\r\n", 1 + self.width);
        self.next_row += 1;
    }

    fn footer(&mut self, shortcuts: &[&str]) {
        let separator = self
            .bottom
            .saturating_sub(shortcuts.len().saturating_add(1));
        while self.next_row < separator {
            self.row("", Style::Text);
        }
        self.rule('├', '┤');
        for shortcut in shortcuts {
            self.row(shortcut, Style::Shortcut);
        }
    }

    fn finish(mut self, terminal: &Terminal) -> io::Result<()> {
        self.rule('└', '┘');
        terminal.write(self.text.trim_end_matches("\r\n"))
    }
}

fn wrap_report(body: &ReportBody, limit: usize) -> Vec<ReportLine> {
    let mut accents = body.accents.iter().peekable();
    let mut lines = Vec::new();
    let mut line: ReportLine = Vec::new();
    let mut width = 0;
    for (offset, ch) in body.text.trim_end().char_indices() {
        if ch == '\n' {
            lines.push(std::mem::take(&mut line));
            width = 0;
            continue;
        }
        while accents.peek().is_some_and(|(range, _)| offset >= range.end) {
            accents.next();
        }
        let style = accents
            .peek()
            .filter(|(range, _)| range.contains(&offset))
            .map_or(Style::Text, |(_, style)| *style);
        // Raw diagnostics can include control characters from filesystem paths.
        let ch = if ch.is_control() { ' ' } else { ch };
        let cells = cell_budget(ch);
        if width + cells > limit {
            lines.push(std::mem::take(&mut line));
            width = 0;
        }
        if let Some((text, _)) = line.last_mut().filter(|(_, existing)| *existing == style) {
            text.push(ch);
        } else {
            line.push((ch.to_string(), style));
        }
        width += cells;
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

fn cell_budget(ch: char) -> usize {
    // Budget two cells for non-ASCII characters so wide paths cannot cross the frame.
    if ch.is_ascii() {
        1
    } else {
        2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_handles_tiny_dimensions_and_strips_escape_sequences() {
        // Tiny dimensions must never panic with integer underflow.
        let mut tiny = Frame::new(2, 2, Palette::Plain);
        tiny.row("tiny", Style::Text);
        tiny.footer(&["Q Quit", "B Back", "Extra"]);

        // Normal dimensions must strip raw terminal escape/control bytes from text.
        let mut frame = Frame::new(40, 14, Palette::Plain);
        frame.row("safe \x1b[31mRED\x07 text", Style::Text);
        frame.footer(&["Q Quit"]);
        assert!(!frame.text.contains("\x1b[31m"));
        assert!(!frame.text.contains('\x07'));
        assert!(frame.text.contains("safe "));
    }

    use std::io::Cursor;

    #[test]
    fn read_key_drains_parameterized_csi_sequences_without_leaking_digits() {
        // Alt+Up (`\x1b[1;3A`) followed by Shift+PageUp (`\x1b[5;2~`) followed by `q`
        // Previously leaked `3` and `2`, triggering `Key::Choose(2)` and `Key::Choose(1)`.
        let mut input = Cursor::new(b"\x1b[1;3A\x1b[5;2~\x1b[5~q");
        assert!(matches!(read_key(&mut input).unwrap(), Key::Other));
        assert!(matches!(read_key(&mut input).unwrap(), Key::Other));
        assert!(matches!(read_key(&mut input).unwrap(), Key::PageUp));
        assert!(matches!(read_key(&mut input).unwrap(), Key::Quit));
    }
}
