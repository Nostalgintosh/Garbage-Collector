//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-CLI
//!   VERSION:      y2026.8 SV v1.0.0-rc.1
//!   REMARKS:      ZERO-DEPENDENCY `std::env::args` PARM PARSER.
//!
//! DATA DIVISION.
//!   WORKING-STORAGE SECTION.
//!     01 WS-VERSION   PIC X(17) VALUE "y2026.8 SV v1.0.0-rc.1".
//!     01 WS-COMMAND   (CHECK | STATUS | SWEEP | PROTECT | RESTORE | PURGE | HELP | VERSION).
//!
//! PROCEDURE DIVISION.
//!   1000-PARSE-ENV.
//!   2000-PARSE-SUBCOMMAND.
//!   3000-FORMAT-USAGE.
//! ======================================================================

use std::path::PathBuf;

pub const VERSION: &str = "y2026.8 SV v1.0.0-rc.1";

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
        aged_caches: bool,
        plan: Option<std::path::PathBuf>,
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
    RestoreList,
    RestoreBackup {
        target: String,
        folder: std::path::PathBuf,
    },
    Purge {
        execute: bool,
        force: bool,
        verbose: bool,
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
    let mut global_verbose = false;
    let mut ledger_path: Option<PathBuf> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--no-color" => {
                no_color = true;
                i += 1;
            }
            "--verbose" | "-v" if positional.is_empty() => {
                global_verbose = true;
                i += 1;
            }
            "--ledger" => {
                let next = args.get(i + 1).ok_or_else(|| {
                    CliError::new(
                        "missing value for `--ledger`",
                        Some("usage: --ledger <path/to/ledger.dat>".to_string()),
                    )
                })?;
                if next.trim().is_empty() || next.starts_with('-') {
                    return Err(CliError::new(
                        format!("invalid value `{next}` for `--ledger`"),
                        Some("usage: --ledger <path/to/ledger.dat>".to_string()),
                    ));
                }
                ledger_path = Some(PathBuf::from(next));
                i += 2;
            }
            _ if arg.starts_with("--ledger=") => {
                let val = &arg["--ledger=".len()..];
                if val.trim().is_empty() {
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
        "check" => parse_check(rest, global_verbose)?,
        "status" => parse_status(rest, global_verbose)?,
        "sweep" => parse_sweep(rest, global_verbose)?,
        "protect" => parse_protect(rest)?,
        "restore" => parse_restore(rest)?,
        "purge" => parse_purge(rest, global_verbose)?,
        other => {
            return Err(CliError::new(
                format!("unknown subcommand `{other}`"),
                Some(
                    "available subcommands: cache-preview, check, status, sweep, protect, restore, purge, help"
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

fn parse_check(args: &[String], global_verbose: bool) -> Result<Command, CliError> {
    // Safe by default: `check` never writes ledger.dat unless `--execute` is passed.
    let mut write_ledger = false;
    let mut verbose = global_verbose;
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

fn parse_status(args: &[String], global_verbose: bool) -> Result<Command, CliError> {
    let mut verbose = global_verbose;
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

fn parse_sweep(args: &[String], global_verbose: bool) -> Result<Command, CliError> {
    let mut aged_caches = false;
    let mut plan = None;
    let mut execute = false;
    let mut force = false;
    let mut verbose = global_verbose;
    let mut rclone_remote: Option<String> = None;
    let mut no_backup = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--aged-caches" => {
                aged_caches = true;
                i += 1;
            }
            "--plan" => {
                let value = args
                    .get(i + 1)
                    .filter(|value| !value.is_empty() && !value.starts_with('-'))
                    .ok_or_else(|| CliError::new("--plan needs a file path", None))?;
                plan = Some(value.into());
                i += 2;
            }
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
                if next.trim().is_empty() || next.starts_with('-') {
                    return Err(CliError::new(
                        format!("invalid value `{next}` for `--rclone-remote`"),
                        Some("usage: --rclone-remote gdrive:tgc_backups".to_string()),
                    ));
                }
                rclone_remote = Some(next.clone());
                i += 2;
            }
            _ if arg.starts_with("--rclone-remote=") => {
                let val = &arg["--rclone-remote=".len()..];
                if val.trim().is_empty() {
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
                        "usage: tgc sweep [--aged-caches [--plan FILE]] [--execute] [--force] [--rclone-remote <REMOTE>] [--no-backup] [--verbose]"
                            .to_string(),
                    ),
                ));
            }
        }
    }

    if plan.is_some() && !aged_caches || aged_caches && execute && plan.is_none() {
        return Err(CliError::new(
            "aged-cache apply requires a saved plan from an aged-cache preview",
            Some("usage: tgc sweep --aged-caches --plan FILE [--execute]".to_owned()),
        ));
    }
    Ok(Command::Sweep {
        aged_caches,
        plan,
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
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            continue;
        }
        match arg.as_str() {
            "--remove" | "-r" if !after_double_dash => remove = true,
            "--list" | "-l" if !after_double_dash => list = true,
            "-h" | "--help" if !after_double_dash => return Ok(Command::Help),
            other if !after_double_dash && other.starts_with('-') => {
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
                if other.trim().is_empty() || other.chars().any(char::is_control) {
                    return Err(CliError::new(
                        "`tgc protect` target cannot be empty or contain control characters",
                        Some("example: tgc protect com.example.app".to_string()),
                    ));
                }
                target = Some(other.to_string());
            }
        }
    }

    if list && (remove || target.is_some()) {
        return Err(CliError::new(
            "`--list` cannot be combined with `--remove` or a `<target>`",
            Some("usage: tgc protect <target> [--remove] | tgc protect --list".to_string()),
        ));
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
    let mut folder = None;
    if args == ["--list"] {
        return Ok(Command::RestoreList);
    }
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            continue;
        }
        match arg.as_str() {
            "-h" | "--help" if !after_double_dash => return Ok(Command::Help),
            "--backup-dir" if !after_double_dash && folder.is_none() => {
                let value = args
                    .next()
                    .filter(|value| !value.is_empty() && !value.starts_with('-'))
                    .ok_or_else(|| CliError::new("--backup-dir needs a directory path", None))?;
                folder = Some(value.into());
            }
            other if !after_double_dash && other.starts_with('-') => {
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
                if other.trim().is_empty() || other.chars().any(char::is_control) {
                    return Err(CliError::new(
                        "`tgc restore` query cannot be empty or contain control characters",
                        Some("example: tgc restore ~/Library/Caches/com.example.app".to_string()),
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

    Ok(match folder {
        Some(folder) => Command::RestoreBackup { target, folder },
        None => Command::Restore { target },
    })
}

fn parse_purge(args: &[String], global_verbose: bool) -> Result<Command, CliError> {
    let mut execute = false;
    let mut force = false;
    let mut verbose = global_verbose;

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
    sweep      Archive eligible cache data in ~/.tgc_trash (defaults to preview)
    restore --list                           List local archive IDs and paths
    restore <archive-id-or-unique-query>     Restore from local trash and protect the path
    restore --backup-dir <DIR> <archive-id>  Restore using a downloaded archive and recovery record
    purge      Permanently delete ~/.tgc_trash/ batches older than 7 days (defaults to --dry-run)
    protect    Pin a path, bundle ID, or app name with `'static` (P) lifetime
    help       Show this help message
    version    Print version information

SWEEP / PURGE OPTIONS:
    --aged-caches             Select regular files in ~/Library/Caches last modified at least 365 days ago
    --plan <FILE>             Save the preview to a new file; use that file when applying
    --execute                 Apply sweep or purge; aged-cache apply requires a reviewed plan
    --force                   sweep: lift the 15-item / 2 GiB cap (age limits always enforced)
                              purge: skip the seven-day local archive wait
    --rclone-remote <REMOTE>  Direct Google Drive rclone remote (e.g. `gdrive:tgc_backups`)
    --no-backup               Use only the local archive (local ~/.tgc_trash archive only)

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
                aged_caches: false,
                plan: None,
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
                aged_caches: false,
                plan: None,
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
        assert!(parse_args(&s(&["protect", "--list", "com.example.app"])).is_err());
        assert!(parse_args(&s(&["protect", "--list", "--remove"])).is_err());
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
    }

    #[test]
    fn protect_and_restore_reject_empty_whitespace_and_control_char_inputs() {
        assert!(parse_args(&s(&["protect", ""])).is_err());
        assert!(parse_args(&s(&["protect", "   "])).is_err());
        assert!(parse_args(&s(&["protect", "com.evil\nline"])).is_err());
        assert!(parse_args(&s(&["restore", ""])).is_err());
        assert!(parse_args(&s(&["restore", "   "])).is_err());
        assert!(parse_args(&s(&["restore", "com.evil\x1b[31m"])).is_err());
    }

    #[test]
    fn global_verbose_and_flag_value_validation_work() {
        let cli = parse_args(&s(&["--verbose", "status"])).unwrap();
        assert_eq!(cli.command, Command::Status { verbose: true });

        let cli2 = parse_args(&s(&["-v", "check", "--execute"])).unwrap();
        assert_eq!(
            cli2.command,
            Command::Check {
                write_ledger: true,
                verbose: true
            }
        );

        assert!(parse_args(&s(&["--ledger", "", "status"])).is_err());
        assert!(parse_args(&s(&["--ledger", "--verbose", "status"])).is_err());
        assert!(parse_args(&s(&["sweep", "--rclone-remote", ""])).is_err());
        assert!(parse_args(&s(&["sweep", "--rclone-remote", "--execute"])).is_err());
    }

    #[test]
    fn protect_and_restore_support_double_dash_for_leading_dash_targets() {
        let p = parse_args(&s(&["protect", "--", "-leading-dash"])).unwrap();
        assert_eq!(
            p.command,
            Command::Protect {
                target: Some("-leading-dash".to_string()),
                remove: false,
                list: false
            }
        );

        let r = parse_args(&s(&["restore", "--", "-leading-dash"])).unwrap();
        assert_eq!(
            r.command,
            Command::Restore {
                target: "-leading-dash".to_string()
            }
        );
    }
}
