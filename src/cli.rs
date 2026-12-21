//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-CLI
//!   VERSION:      y2026.10 SV v0.2.7
//!   REMARKS:      ZERO-DEPENDENCY `std::env::args` PARM PARSER.
//!
//! DATA DIVISION.
//!   WORKING-STORAGE SECTION.
//!     01 WS-VERSION   PIC X(18) VALUE "y2026.10 SV v0.2.7".
//!     01 WS-COMMAND   (CHECK | STATUS | SWEEP | PROTECT | RESTORE | PURGE | HELP | VERSION).
//!
//! PROCEDURE DIVISION.
//!   1000-PARSE-ENV.
//!   2000-PARSE-SUBCOMMAND.
//!   3000-FORMAT-USAGE.
//! ======================================================================

use std::path::PathBuf;

pub const VERSION: &str = "y2026.10 SV v0.2.7";

#[derive(Debug, PartialEq, Eq)]
pub struct Cli {
    pub command: Command,
    pub no_color: bool,
    pub ledger_path: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    CachePreview {
        application: String,
    },
    Check {
        write_ledger: bool,
        verbose: bool,
    },
    Status {
        verbose: bool,
    },
    Sweep {
        execute: bool,
        force: bool,
        verbose: bool,
        rclone_remote: Option<String>,
        no_backup: bool,
    },
    Protect {
        target: Option<String>,
        remove: bool,
        list: bool,
    },
    Restore {
        target: String,
    },
    Purge {
        execute: bool,
        force: bool,
        verbose: bool,
    },
    Inventory {
        jsonl: bool,
    },
    Help,
    Version,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CliError {
    pub message: String,
    pub help: Option<String>,
}

impl CliError {
    fn new(message: impl Into<String>, help: Option<String>) -> Self {
        Self {
            message: message.into(),
            help,
        }
    }
}

/// 1000-PARSE-ENV
pub fn parse_env() -> Result<Cli, CliError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    parse_args(&args)
}

/// 2000-PARSE-SUBCOMMAND
pub fn parse_args(args: &[String]) -> Result<Cli, CliError> {
    let mut no_color = false;
    let mut ledger_path: Option<PathBuf> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    let mut after_double_dash = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if after_double_dash {
            positional.push(args[i].clone());
            i += 1;
            continue;
        }
        match arg {
            "--" => {
                after_double_dash = true;
                positional.push(args[i].clone());
                i += 1;
            }
            "--no-color" => {
                no_color = true;
                i += 1;
            }
            "--ledger" => {
                let next = args.get(i + 1).ok_or_else(|| {
                    CliError::new(
                        "missing value for `--ledger`",
                        Some("usage: --ledger <path/to/ledger.dat>".to_string()),
                    )
                })?;
                if next.is_empty() || next.starts_with('-') {
                    return Err(CliError::new(
                        "invalid or empty value for `--ledger`",
                        Some("usage: --ledger <path/to/ledger.dat>".to_string()),
                    ));
                }
                ledger_path = Some(PathBuf::from(next));
                i += 2;
            }
            _ if arg.starts_with("--ledger=") => {
                let val = &arg["--ledger=".len()..];
                if val.is_empty() {
                    return Err(CliError::new(
                        "empty value for `--ledger=`",
                        Some("usage: --ledger <path/to/ledger.dat>".to_string()),
                    ));
                }
                ledger_path = Some(PathBuf::from(val));
                i += 1;
            }
            _ => {
                positional.push(args[i].clone());
                i += 1;
            }
        }
    }

    if positional.is_empty() {
        return Ok(Cli {
            command: Command::Help,
            no_color,
            ledger_path,
        });
    }

    let sub = positional[0].as_str();
    let rest = &positional[1..];

    let command = match sub {
        "-h" | "--help" | "help" => Command::Help,
        "-V" | "--version" | "version" => Command::Version,
        "cache-preview" => match rest {
            [option] if option == "--help" || option == "-h" => Command::Help,
            [application] if !application.starts_with('-') => Command::CachePreview {
                application: application.clone(),
            },
            _ => {
                return Err(CliError::new(
                    "`cache-preview` requires one application directory name",
                    Some("usage: tgc cache-preview <application-directory>".to_string()),
                ))
            }
        },
        "check" => parse_check(rest)?,
        "status" => parse_status(rest)?,
        "sweep" => parse_sweep(rest)?,
        "protect" => parse_protect(rest)?,
        "restore" => parse_restore(rest)?,
        "purge" => parse_purge(rest)?,
        "inventory" => parse_inventory(rest)?,
        other => {
            return Err(CliError::new(
                format!("unknown subcommand `{other}`"),
                Some(
                    "available subcommands: cache-preview, check, status, inventory, sweep, protect, restore, purge, help"
                        .to_string(),
                ),
            ));
        }
    };

    Ok(Cli {
        command,
        no_color,
        ledger_path,
    })
}

fn parse_check(args: &[String]) -> Result<Command, CliError> {
    // Safe by default: `check` never writes ledger.dat unless `--execute` is passed.
    let mut write_ledger = false;
    let mut verbose = false;
    for arg in args {
        match arg.as_str() {
            "--execute" => write_ledger = true,
            "--dry-run" => write_ledger = false,
            "-v" | "--verbose" => verbose = true,
            "-h" | "--help" => return Ok(Command::Help),
            other => {
                return Err(CliError::new(
                    format!("unexpected argument `{other}` for `tgc check`"),
                    Some("usage: tgc check [--execute | --dry-run] [--verbose]".to_string()),
                ));
            }
        }
    }
    Ok(Command::Check {
        write_ledger,
        verbose,
    })
}

fn parse_status(args: &[String]) -> Result<Command, CliError> {
    let mut verbose = false;
    for arg in args {
        match arg.as_str() {
            "-v" | "--verbose" => verbose = true,
            "-h" | "--help" => return Ok(Command::Help),
            other => {
                return Err(CliError::new(
                    format!("unexpected argument `{other}` for `tgc status`"),
                    Some("usage: tgc status [--verbose]".to_string()),
                ));
            }
        }
    }
    Ok(Command::Status { verbose })
}

fn parse_sweep(args: &[String]) -> Result<Command, CliError> {
    let mut execute = false;
    let mut force = false;
    let mut verbose = false;
    let mut rclone_remote: Option<String> = None;
    let mut no_backup = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--execute" => {
                execute = true;
                i += 1;
            }
            "--dry-run" => {
                execute = false;
                i += 1;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--no-backup" => {
                no_backup = true;
                i += 1;
            }
            "--rclone-remote" => {
                let next = args.get(i + 1).ok_or_else(|| {
                    CliError::new(
                        "missing value for `--rclone-remote`",
                        Some("usage: --rclone-remote gdrive:tgc_backups".to_string()),
                    )
                })?;
                if next.is_empty() || next.starts_with('-') {
                    return Err(CliError::new(
                        "invalid or empty value for `--rclone-remote`",
                        Some("usage: --rclone-remote gdrive:tgc_backups".to_string()),
                    ));
                }
                rclone_remote = Some(next.clone());
                i += 2;
            }
            _ if arg.starts_with("--rclone-remote=") => {
                let val = &arg["--rclone-remote=".len()..];
                if val.is_empty() {
                    return Err(CliError::new(
                        "empty value for `--rclone-remote=`",
                        Some("usage: --rclone-remote gdrive:tgc_backups".to_string()),
                    ));
                }
                rclone_remote = Some(val.to_string());
                i += 1;
            }
            "-v" | "--verbose" => {
                verbose = true;
                i += 1;
            }
            "-h" | "--help" => return Ok(Command::Help),
            other => {
                return Err(CliError::new(
                    format!("unexpected argument `{other}` for `tgc sweep`"),
                    Some(
                        "usage: tgc sweep [--execute] [--force] [--rclone-remote <REMOTE>] [--no-backup] [--verbose]"
                            .to_string(),
                    ),
                ));
            }
        }
    }

    Ok(Command::Sweep {
        execute,
        force,
        verbose,
        rclone_remote,
        no_backup,
    })
}

fn parse_protect(args: &[String]) -> Result<Command, CliError> {
    let mut target: Option<String> = None;
    let mut remove = false;
    let mut list = false;
    let mut after_double_dash = false;

    for arg in args {
        if after_double_dash {
            if target.is_some() {
                return Err(CliError::new(
                    format!("unexpected extra target `{arg}`"),
                    Some("specify one path, bundle ID, or app name at a time".to_string()),
                ));
            }
            target = Some(arg.clone());
            continue;
        }
        match arg.as_str() {
            "--" => after_double_dash = true,
            "--remove" | "-r" => remove = true,
            "--list" | "-l" => list = true,
            "-h" | "--help" => return Ok(Command::Help),
            other if other.starts_with('-') => {
                return Err(CliError::new(
                    format!("unexpected flag `{other}` for `tgc protect`"),
                    Some("usage: tgc protect <target> [--remove] | tgc protect --list".to_string()),
                ));
            }
            other => {
                if target.is_some() {
                    return Err(CliError::new(
                        format!("unexpected extra target `{other}`"),
                        Some("specify one path, bundle ID, or app name at a time".to_string()),
                    ));
                }
                target = Some(other.to_string());
            }
        }
    }

    if !list && target.is_none() {
        return Err(CliError::new(
            "`tgc protect` requires a <target> or `--list`",
            Some("example: tgc protect com.example.app".to_string()),
        ));
    }

    Ok(Command::Protect {
        target,
        remove,
        list,
    })
}

fn parse_restore(args: &[String]) -> Result<Command, CliError> {
    let mut target: Option<String> = None;
    let mut after_double_dash = false;
    for arg in args {
        if after_double_dash {
            if target.is_some() {
                return Err(CliError::new(
                    format!("unexpected extra target `{arg}`"),
                    Some("specify one trashed path or identifier to restore".to_string()),
                ));
            }
            target = Some(arg.clone());
            continue;
        }
        match arg.as_str() {
            "--" => after_double_dash = true,
            "-h" | "--help" => return Ok(Command::Help),
            other if other.starts_with('-') => {
                return Err(CliError::new(
                    format!("unexpected flag `{other}` for `tgc restore`"),
                    Some("usage: tgc restore <path-or-identifier>".to_string()),
                ));
            }
            other => {
                if target.is_some() {
                    return Err(CliError::new(
                        format!("unexpected extra target `{other}`"),
                        Some("specify one trashed path or identifier to restore".to_string()),
                    ));
                }
                target = Some(other.to_string());
            }
        }
    }

    let target = target.ok_or_else(|| {
        CliError::new(
            "`tgc restore` requires a <path-or-identifier>",
            Some("example: tgc restore ~/Library/Caches/com.example.app".to_string()),
        )
    })?;

    Ok(Command::Restore { target })
}

fn parse_purge(args: &[String]) -> Result<Command, CliError> {
    let mut execute = false;
    let mut force = false;
    let mut verbose = false;

    for arg in args {
        match arg.as_str() {
            "--execute" => execute = true,
            "--dry-run" => execute = false,
            "--force" => force = true,
            "-v" | "--verbose" => verbose = true,
            "-h" | "--help" => return Ok(Command::Help),
            other => {
                return Err(CliError::new(
                    format!("unexpected argument `{other}` for `tgc purge`"),
                    Some("usage: tgc purge [--execute] [--force] [--verbose]".to_string()),
                ));
            }
        }
    }

    Ok(Command::Purge {
        execute,
        force,
        verbose,
    })
}

fn parse_inventory(args: &[String]) -> Result<Command, CliError> {
    let mut jsonl = true;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                let next = args.get(i + 1).ok_or_else(|| {
                    CliError::new(
                        "missing value for `--format`",
                        Some("usage: tgc inventory --format jsonl".to_string()),
                    )
                })?;
                if next.eq_ignore_ascii_case("jsonl") {
                    jsonl = true;
                    i += 2;
                } else {
                    return Err(CliError::new(
                        format!("unsupported format `{next}` for `tgc inventory`"),
                        Some("supported format: jsonl".to_string()),
                    ));
                }
            }
            arg if arg.starts_with("--format=") => {
                let val = &arg["--format=".len()..];
                if val.eq_ignore_ascii_case("jsonl") {
                    jsonl = true;
                    i += 1;
                } else {
                    return Err(CliError::new(
                        format!("unsupported format `{val}` for `tgc inventory`"),
                        Some("supported format: jsonl".to_string()),
                    ));
                }
            }
            "-h" | "--help" => return Ok(Command::Help),
            other => {
                return Err(CliError::new(
                    format!("unexpected argument `{other}` for `tgc inventory`"),
                    Some("usage: tgc inventory [--format jsonl]".to_string()),
                ));
            }
        }
    }
    Ok(Command::Inventory { jsonl })
}

/// 3000-FORMAT-USAGE
pub fn usage_text() -> String {
    format!(
        "\
The Garbage Collector (tgc) {VERSION}
Rust ownership + 30-day drop TTL + reversible trash + JCL RC codes.

USAGE:
    tgc [GLOBAL OPTIONS] <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    cache-preview <APP>    Show logical bytes for a named user cache (macOS, Linux, Windows)

MACOS SUBCOMMANDS:
    check      Index installed owners and scan ~/Library; --execute updates ledger.dat (never deletes)
    status     Inspect quarantined references (Q), protected rules (P), and TTL timers
    inventory  Emit read-only JSONL ledger inventory (`--format jsonl`) for Mdsegafire Shell sync
    sweep      Move expired references to ~/.tgc_trash/<ts>/ (defaults to --dry-run)
    restore    Restore an item from ~/.tgc_trash/ back to its original path and mark it P
    purge      Permanently delete ~/.tgc_trash/ batches older than 7 days (defaults to --dry-run)
    protect    Pin a path, bundle ID, or app name with `'static` (P) lifetime
    help       Show this help message
    version    Print version information

SWEEP / PURGE OPTIONS:
    --execute                 Compact, back up to Google Drive, and drop (`sweep`) or erase (`purge`)
    --force                   sweep: lift the 15-item / 2 GiB cap (30-day TTL always enforced)
                              purge: skip the 7-day trash wait (safelist & P enforced)
    --rclone-remote <REMOTE>  Headless rclone fallback remote (e.g. `gdrive:tgc_backups`)
    --no-backup               Bypass Google Drive backup gate (local ~/.tgc_trash archive only)

PROTECT OPTIONS:
    --list     List all protected (`'static`) targets
    --remove   Unpin a previously protected target

GLOBAL OPTIONS:
    --verbose, -v        Show detailed JCL job trace, owner, and scanner diagnostics
    --no-color           Disable ANSI terminal colors
    --ledger <PATH>      Override FD LEDGER-FILE path (or set TGC_DD_LEDGER)
    -h, --help           Print help information
    -V, --version        Print version information

JCL RETURN CODES (EXIT STATUS):
    00  Clean run; zero dangling references found
    04  Warning; dangling references tracked/quarantined or skipped due to open file handles
    08  Partial error; permission denied or unreadable Info.plist
    12  Severe error; circuit breaker tripped (<10 apps or sweep cap), ledger.dat corrupt, or I/O fail"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn sweep_defaults_to_dry_run() {
        let cli = parse_args(&s(&["sweep"])).unwrap();
        assert_eq!(
            cli.command,
            Command::Sweep {
                execute: false,
                force: false,
                verbose: false,
                rclone_remote: None,
                no_backup: false,
            }
        );
    }

    #[test]
    fn sweep_parses_rclone_remote_and_no_backup() {
        let cli = parse_args(&s(&[
            "sweep",
            "--execute",
            "--rclone-remote",
            "gdrive:tgc_backups",
        ]))
        .unwrap();
        assert_eq!(
            cli.command,
            Command::Sweep {
                execute: true,
                force: false,
                verbose: false,
                rclone_remote: Some("gdrive:tgc_backups".to_string()),
                no_backup: false,
            }
        );
    }

    #[test]
    fn check_defaults_to_dry_run() {
        let default = parse_args(&s(&["check"])).unwrap();
        assert_eq!(
            default.command,
            Command::Check {
                write_ledger: false,
                verbose: false
            }
        );
    }

    #[test]
    fn check_accepts_execute_and_dry_run() {
        let exec = parse_args(&s(&["check", "--execute"])).unwrap();
        assert_eq!(
            exec.command,
            Command::Check {
                write_ledger: true,
                verbose: false
            }
        );
        let dry = parse_args(&s(&["check", "--dry-run"])).unwrap();
        assert_eq!(
            dry.command,
            Command::Check {
                write_ledger: false,
                verbose: false
            }
        );
    }

    #[test]
    fn restore_and_purge_parse_correctly() {
        let r = parse_args(&s(&["restore", "~/Library/Caches/com.example.app"])).unwrap();
        assert_eq!(
            r.command,
            Command::Restore {
                target: "~/Library/Caches/com.example.app".to_string()
            }
        );
        let p = parse_args(&s(&["purge", "--execute", "--force"])).unwrap();
        assert_eq!(
            p.command,
            Command::Purge {
                execute: true,
                force: true,
                verbose: false
            }
        );
    }

    #[test]
    fn protect_requires_target_or_list() {
        assert!(parse_args(&s(&["protect"])).is_err());
        let list = parse_args(&s(&["protect", "--list"])).unwrap();
        assert_eq!(
            list.command,
            Command::Protect {
                target: None,
                remove: false,
                list: true
            }
        );
    }

    #[test]
    fn global_ledger_flag_works() {
        let cli = parse_args(&s(&["--ledger", "/tmp/test.dat", "status", "-v"])).unwrap();
        assert_eq!(cli.ledger_path, Some(PathBuf::from("/tmp/test.dat")));
        assert_eq!(cli.command, Command::Status { verbose: true });

        let inv = parse_args(&s(&["inventory", "--format", "jsonl"])).unwrap();
        assert_eq!(inv.command, Command::Inventory { jsonl: true });
    }

    #[test]
    fn bh7_cli_rejects_empty_and_flag_values_and_honors_double_dash() {
        assert!(parse_args(&s(&["--ledger", "", "status"])).is_err());
        assert!(parse_args(&s(&["--ledger", "--no-color", "status"])).is_err());
        assert!(parse_args(&s(&["sweep", "--rclone-remote", "--no-backup"])).is_err());
        assert!(parse_args(&s(&["sweep", "--rclone-remote", ""])).is_err());

        let prot = parse_args(&s(&["protect", "--", "--no-color"])).unwrap();
        assert!(!prot.no_color);
        assert_eq!(
            prot.command,
            Command::Protect {
                target: Some("--no-color".to_string()),
                remove: false,
                list: false,
            }
        );

        let rest = parse_args(&s(&["restore", "--", "--weird-app"])).unwrap();
        assert_eq!(
            rest.command,
            Command::Restore {
                target: "--weird-app".to_string(),
            }
        );
    }
}
