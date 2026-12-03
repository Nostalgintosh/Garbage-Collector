//! Interactive macOS front end for TGC's read-only reports.

use std::env;
use std::io::{self, IsTerminal, Read, Write};
use std::process::{Command, Output, Stdio};

struct Action {
    label: &'static str,
    description: &'static str,
    args: &'static [&'static str],
}

const ACTIONS: [Action; 3] = [
    Action {
        label: "Ledger status",
        description: "Quarantined entries, grace periods, and reclaimable space.",
        args: &["status"],
    },
    Action {
        label: "Protected rules",
        description: "Review paths and identifiers pinned for protection.",
        args: &["protect", "--list"],
    },
    Action {
        label: "Check Library",
        description: "Scan for dangling references without updating the ledger.",
        args: &["check", "--dry-run"],
    },
];

const MIN_COLUMNS: usize = 40;
const MIN_ROWS: usize = 13;

pub fn should_launch() -> bool {
    env::args_os().len() == 1
        && io::stdin().is_terminal()
        && io::stdout().is_terminal()
        && env::var_os("TERM").is_some_and(|term| !term.is_empty() && term != "dumb")
}

pub fn run() -> io::Result<()> {
    let terminal = Terminal::enter()?;
    let mut input = io::stdin().lock();
    let mut selected = 0;
    let mut report: Option<String> = None;
    let mut scroll = 0;

    loop {
        let (columns, rows) = terminal_size()?;
        let fits = columns >= MIN_COLUMNS && rows >= MIN_ROWS;
        if fits {
            let mut frame = Frame::new(columns);
            match &report {
                Some(text) => {
                    let lines = wrap_report(text, frame.width - 4);
                    let page = (rows - 9).min(24);
                    scroll = scroll.min(lines.len().saturating_sub(page));
                    frame.row(
                        &format!(
                            "{}   {}/{}",
                            ACTIONS[selected].label,
                            scroll + 1,
                            lines.len()
                        ),
                        "1",
                    );
                    frame.rule('├', '┤');
                    for line in lines.iter().skip(scroll).take(page) {
                        frame.row(line, "");
                    }
                    frame.rule('├', '┤');
                    frame.row("↑/↓ Scroll   b Back   q Quit", "");
                }
                None => {
                    frame.row("Inspect Library and ledger", "1");
                    frame.rule('├', '┤');
                    for (index, action) in ACTIONS.iter().enumerate() {
                        if index == selected {
                            frame.row(&format!("› {}", action.label), "7");
                        } else {
                            frame.row(&format!("  {}", action.label), "");
                        }
                    }
                    frame.rule('├', '┤');
                    for line in wrap_report(ACTIONS[selected].description, frame.width - 4) {
                        frame.row(&line, "");
                    }
                    frame.row("↑/↓ Select   Enter Open   q Quit", "");
                }
            }
            frame.finish(&terminal)?;
        } else {
            terminal.write("\x1b[H\x1b[2JResize terminal · press a key to refresh · q Quit")?;
        }

        match read_key(&mut input)? {
            Key::Quit => return Ok(()),
            Key::Up if report.is_some() => scroll = scroll.saturating_sub(1),
            Key::Down if report.is_some() => scroll = scroll.saturating_add(1),
            Key::Up => selected = (selected + ACTIONS.len() - 1) % ACTIONS.len(),
            Key::Down => selected = (selected + 1) % ACTIONS.len(),
            Key::Back => report = None,
            Key::Open if report.is_none() && fits => {
                let action = &ACTIONS[selected];
                let mut frame = Frame::new(columns);
                frame.row(action.label, "1");
                frame.row("Reading report…", "");
                frame.finish(&terminal)?;
                report = Some(load_report(action));
                scroll = 0;
            }
            _ => {}
        }
    }
}

fn load_report(action: &Action) -> String {
    // Reuse the CLI's job logic and reporting, including its return codes.
    let output = env::current_exe().and_then(|exe| {
        Command::new(exe)
            .args(action.args)
            .arg("--no-color")
            .output()
    });
    match output {
        Ok(output) => {
            let rc = output
                .status
                .code()
                .map_or_else(|| output.status.to_string(), |code| format!("RC {code:02}"));
            format!(
                "{rc}\n\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        }
        Err(err) => format!("Could not open report. {err}"),
    }
}

enum Key {
    Up,
    Down,
    Open,
    Back,
    Quit,
    Other,
}

fn read_key(input: &mut impl Read) -> io::Result<Key> {
    let mut bytes = input.bytes();
    let Some(byte) = bytes.next().transpose()? else {
        return Ok(Key::Quit);
    };
    Ok(match byte {
        b'q' | 3 | 4 => Key::Quit,
        b'\r' | b'\n' => Key::Open,
        b'b' => Key::Back,
        b'k' => Key::Up,
        b'j' => Key::Down,
        27 => match bytes.next().transpose()? {
            Some(b'[' | b'O') => match bytes.next().transpose()? {
                Some(b'A') => Key::Up,
                Some(b'B') => Key::Down,
                _ => Key::Other,
            },
            Some(b'q' | 3 | 4) | None => Key::Quit,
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
            "-icanon", "-echo", "-isig", "-iexten", "-ixon", "min", "1", "time", "0",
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

fn terminal_size() -> io::Result<(usize, usize)> {
    let output = stty(&["size"])?;
    let size = String::from_utf8_lossy(&output.stdout);
    let mut dimensions = size.split_whitespace().filter_map(|part| part.parse().ok());
    let rows = dimensions.next().filter(|n| *n > 0).unwrap_or(24);
    let columns = dimensions.next().filter(|n| *n > 0).unwrap_or(80);
    Ok((columns, rows))
}

struct Frame {
    text: String,
    width: usize,
    left: usize,
}

impl Frame {
    fn new(columns: usize) -> Self {
        let width = (columns - 2).min(92);
        let mut frame = Self {
            text: String::from("\x1b[H\x1b[2J\r\n"),
            width,
            left: (columns - width) / 2,
        };
        frame.rule('╭', '╮');
        frame.row("The Garbage Collector", "1");
        frame.rule('├', '┤');
        frame
    }

    fn rule(&mut self, left: char, right: char) {
        self.text.push_str(&" ".repeat(self.left));
        self.text.push(left);
        self.text.push_str(&"─".repeat(self.width - 2));
        self.text.push(right);
        self.text.push_str("\r\n");
    }

    fn row(&mut self, text: &str, style: &str) {
        use std::fmt::Write as _;

        self.text.push_str(&" ".repeat(self.left));
        self.text.push_str("│ ");
        if !style.is_empty() {
            let _ = write!(self.text, "\x1b[{style}m");
        }
        let mut width = 0;
        for ch in text.chars() {
            width += cell_budget(ch);
            if width > self.width - 4 {
                break;
            }
            self.text.push(ch);
        }
        let _ = write!(self.text, "\x1b[0m\x1b[{}G│\r\n", self.left + self.width);
    }

    fn finish(mut self, terminal: &Terminal) -> io::Result<()> {
        self.rule('╰', '╯');
        terminal.write(self.text.trim_end_matches("\r\n"))
    }
}

fn wrap_report(text: &str, limit: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for source in text.trim_end().lines() {
        let mut line = String::new();
        let mut width = 0;
        for ch in source.chars() {
            // File names and diagnostics can contain terminal control characters.
            let ch = if ch.is_control() { ' ' } else { ch };
            let cells = cell_budget(ch);
            if width + cells > limit {
                lines.push(std::mem::take(&mut line));
                width = 0;
            }
            line.push(ch);
            width += cells;
        }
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
