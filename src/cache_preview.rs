//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID: TGC-CACHE-PREVIEW
//!   PURPOSE: REVIEW THE LOGICAL SIZE OF ONE EXPLICITLY NAMED USER CACHE.

use std::env;
use std::fs::{self, Metadata};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use crate::diag::{format_bytes, Diagnostic, Printer};
use crate::jcl::{RC_OK, RC_PARTIAL_ERR, RC_SEVERE_ERR};

/// PROCEDURE DIVISION — Read only. No owner inference, ledger writes, or cleanup.
pub fn report(application: &str, printer: &Printer) -> ExitCode {
    let target = match cache_target(application) {
        Ok(target) => target,
        Err(message) => {
            printer.emit(&Diagnostic::error(message));
            return ExitCode::from(RC_SEVERE_ERR);
        }
    };

    match measure(&target) {
        Ok(bytes) => {
            printer.status("Cache", &target.display().to_string());
            printer.status(
                "Logical size",
                &format!("{} ({bytes} bytes)", format_bytes(bytes)),
            );
            printer.emit(&Diagnostic::info(
                "read-only preview; app ownership is unverified",
            ));
            ExitCode::from(RC_OK)
        }
        Err(error) => {
            printer.emit(
                &Diagnostic::error(format!("could not measure cache: {error}"))
                    .location(target.display().to_string()),
            );
            ExitCode::from(RC_PARTIAL_ERR)
        }
    }
}

fn cache_target(application: &str) -> Result<PathBuf, &'static str> {
    let mut components = Path::new(application).components();
    if components.next() != Some(Component::Normal(application.as_ref()))
        || components.next().is_some()
        || application.starts_with('.')
        || application.ends_with(['.', ' '])
        || application.contains(['/', '\\', ':'])
        || application.chars().any(char::is_control)
    {
        return Err("provide one visible application directory name, without a path");
    }

    let absolute_env = |key| {
        env::var_os(key)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let home = || absolute_env("HOME");
    let root = match env::consts::OS {
        "macos" => {
            let lib = home()
                .map(|p| p.join("Library"))
                .ok_or("no absolute user cache location is available")?;
            checked_dir(&lib).map_err(|_| "user cache root is unavailable or redirected")?;
            Some(lib.join("Caches"))
        }
        "linux" => absolute_env("XDG_CACHE_HOME").or_else(|| home().map(|p| p.join(".cache"))),
        "windows" => absolute_env("LOCALAPPDATA"),
        _ => return Err("cache preview is unavailable on this operating system"),
    }
    .ok_or("no absolute user cache location is available")?;

    checked_dir(&root).map_err(|_| "user cache root is unavailable or redirected")?;
    let app_dir = root.join(application);
    if env::consts::OS == "windows" {
        checked_dir(&app_dir).map_err(|_| "application directory is unavailable or redirected")?;
        Ok(app_dir.join("Cache"))
    } else {
        Ok(app_dir)
    }
}

fn checked_dir(path: &Path) -> io::Result<Metadata> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_dir() && !is_redirected(&meta) {
        Ok(meta)
    } else {
        Err(io::Error::other(
            "expected a real directory, without a symlink or junction",
        ))
    }
}

fn is_redirected(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.is_symlink()
    }
}

fn measure(target: &Path) -> io::Result<u64> {
    let root_meta = checked_dir(target)?;
    #[cfg(unix)]
    let device = {
        use std::os::unix::fs::MetadataExt;
        root_meta.dev()
    };
    #[cfg(not(unix))]
    let _ = root_meta;
    // Do not descend into links, special files, or separate Unix filesystems.
    let mut pending = vec![target.to_path_buf()];
    let mut bytes = 0u64;
    while let Some(path) = pending.pop() {
        for entry in fs::read_dir(path)? {
            let path = entry?.path();
            let meta = fs::symlink_metadata(&path)?;
            if is_redirected(&meta) {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if device != meta.dev() {
                    continue;
                }
            }
            if meta.is_dir() {
                pending.push(path);
            } else if meta.is_file() {
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    Ok(bytes)
}
