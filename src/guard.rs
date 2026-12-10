//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-GUARD
//!   VERSION:      y2026.4 SV v0.2.2
//!   PURPOSE:      CIRCUIT BREAKERS & BLAST-RADIUS LOCKS FOR TGC-MAC.
//!
//! DATA DIVISION — WORKING-STORAGE SECTION.
//!   01 WS-GUARD-CONSTANTS.
//!      05 RC-SEVERE        PIC 9(02) VALUE 12.          (* ABEND / ABORT  *)
//!      05 MIN-ROOTS-FLOOR  PIC 9(02) VALUE 10.          (* MIN .APP ROOTS *)
//!      05 MAX-SWEEP-ITEMS  PIC 9(02) VALUE 15.          (* MAX ITEMS/RUN  *)
//!      05 MAX-SWEEP-BYTES  PIC 9(10) VALUE 2147483648.  (* 2 GiB CAP      *)
//!
//! PROCEDURE DIVISION.
//!   step_1900_verify_root_floor()
//!   step_4100_check_sweep_cap()
//!   step_4200_canonical_path_lock()
//!   step_4210_canonical_trash_lock()
//! ======================================================================

use std::fs;
use std::path::{Path, PathBuf};

use crate::diag::Printer;

// =========================================================================
// DATA DIVISION — WORKING-STORAGE SECTION
// =========================================================================
pub const RC_SEVERE: u8 = 12;                         // PIC 9(02) - ABEND / Abort
pub const MIN_ROOTS_FLOOR: usize = 10;                // PIC 9(02) - Min active owners
pub const MAX_SWEEP_ITEMS: usize = 15;                // PIC 9(02) - Max paths per run
pub const MAX_SWEEP_BYTES: u64 = 2 * 1024 * 1024 * 1024; // PIC 9(10) - 2 GiB cap

// =========================================================================
// PROCEDURE DIVISION
// =========================================================================

/// STEP 1900: ZERO-ROOT ABORT
/// Halts the job if root indexing returns abnormally few owners
/// (protects against permissions glitches or unmounted volumes).
pub fn step_1900_verify_root_floor(root_count: usize, printer: &Printer) -> Result<(), u8> {
    if root_count < MIN_ROOTS_FLOOR {
        printer.emit_error_text(&format!(
            "error[GC012]: root floor breach — only {root_count} owners indexed (minimum required: {MIN_ROOTS_FLOOR})\n{}\n{}",
            "  = note: aborting to prevent mass false-positive quarantine",
            "  = help: verify read permissions on /Applications and $PATH",
        ));
        return Err(RC_SEVERE);
    }
    Ok(())
}

/// STEP 4100: MAX SWEEP CAP
/// Calculates total item count and byte footprint before sweeping.
/// Refuses to proceed past the ceiling unless `--force` is explicitly set.
pub fn step_4100_check_sweep_cap(targets: &[PathBuf], force: bool) -> Result<u64, u8> {
    let mut total_bytes: u64 = 0;

    for path in targets {
        total_bytes = total_bytes.saturating_add(dir_size_bytes(path));
    }

    if !force && (targets.len() > MAX_SWEEP_ITEMS || total_bytes > MAX_SWEEP_BYTES) {
        let total_mb = total_bytes as f64 / (1024.0 * 1024.0);
        eprintln!(
            "error[GC013]: sweep cap exceeded ({} items, {:.2} MB)",
            targets.len(),
            total_mb
        );
        eprintln!(
            "  = note: safety ceiling is {} items or 2048.00 MB per run",
            MAX_SWEEP_ITEMS
        );
        eprintln!("  = help: audit `tgc status` and re-run with `--force` if intentional");
        return Err(RC_SEVERE);
    }

    Ok(total_bytes)
}

/// STEP 4200: CANONICAL PATH LOCK
/// Guarantees the target is NOT a symlink, resolves strictly inside
/// `$HOME/Library/`, and is never `tgc`'s own state directory.
pub fn step_4200_canonical_path_lock(target: &Path, home_dir: &Path) -> Result<PathBuf, u8> {
    // 1. Reject symlinks BEFORE canonicalization (symlink_metadata does not follow links)
    let meta = fs::symlink_metadata(target).map_err(|e| {
        eprintln!("error[GC014]: cannot stat target {}: {}", target.display(), e);
        RC_SEVERE
    })?;

    if meta.file_type().is_symlink() {
        eprintln!(
            "error[GC015]: path lock rejected symlink: {}",
            target.display()
        );
        return Err(RC_SEVERE);
    }

    // 2. Resolve canonical paths for both target and allowed Library jail
    let canon_library = fs::canonicalize(home_dir.join("Library")).map_err(|_| RC_SEVERE)?;
    let canon_target = fs::canonicalize(target).map_err(|_| RC_SEVERE)?;
    let self_state = canon_library.join("Application Support").join("tgc");

    // 3. Enforce strict containment (never Library itself, never outside Library, never self)
    let inside_library = canon_target.starts_with(&canon_library) && canon_target != canon_library;
    let is_self = canon_target == self_state || canon_target.starts_with(&self_state);

    if !inside_library || is_self {
        eprintln!(
            "error[GC016]: path lock violation — {} escapes allowed ~/Library jail",
            canon_target.display()
        );
        return Err(RC_SEVERE);
    }

    Ok(canon_target)
}

/// STEP 4210: CANONICAL TRASH PATH LOCK
/// Guarantees a purge target is NOT a symlink and resolves strictly inside `~/.tgc_trash/`.
pub fn step_4210_canonical_trash_lock(target: &Path, trash_dir: &Path) -> Result<PathBuf, u8> {
    let meta = fs::symlink_metadata(target).map_err(|e| {
        eprintln!(
            "error[GC021]: cannot stat trash target {}: {}",
            target.display(),
            e
        );
        RC_SEVERE
    })?;

    if meta.file_type().is_symlink() {
        eprintln!(
            "error[GC022]: trash lock rejected symlink: {}",
            target.display()
        );
        return Err(RC_SEVERE);
    }

    let canon_trash = fs::canonicalize(trash_dir).map_err(|_| RC_SEVERE)?;
    let canon_target = fs::canonicalize(target).map_err(|_| RC_SEVERE)?;

    if !canon_target.starts_with(&canon_trash) || canon_target == canon_trash {
        eprintln!(
            "error[GC023]: trash lock violation — {} escapes ~/.tgc_trash jail",
            canon_target.display()
        );
        return Err(RC_SEVERE);
    }

    Ok(canon_target)
}

/// Helper: Iteratively sum file sizes without following symlinks or crossing Unix filesystems.
/// Uses an explicit heap worklist so deeply nested directories can never overflow the call stack.
pub fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(root_meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if root_meta.file_type().is_symlink() {
        return 0;
    }
    if root_meta.is_file() {
        return root_meta.len();
    }
    if !root_meta.is_dir() {
        return 0;
    }

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        root_meta.dev()
    };

    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.dev() != root_dev {
                    continue;
                }
            }
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() {
                stack.push(entry_path);
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::symlink;

    #[test]
    fn root_floor_breach_returns_rc_12() {
        let printer = Printer::plain();
        assert_eq!(step_1900_verify_root_floor(0, &printer), Err(RC_SEVERE));
        assert_eq!(step_1900_verify_root_floor(9, &printer), Err(RC_SEVERE));
        assert_eq!(step_1900_verify_root_floor(10, &printer), Ok(()));
    }

    #[test]
    fn sweep_cap_enforces_item_limit_unless_forced() {
        let base = std::env::temp_dir().join(format!("tgc_guard_cap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let mut paths = Vec::new();
        for i in 0..=MAX_SWEEP_ITEMS {
            let p = base.join(format!("item_{i}"));
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("a.bin"), vec![1u8; 32]).unwrap();
            paths.push(p);
        }

        assert_eq!(step_4100_check_sweep_cap(&paths, false), Err(RC_SEVERE));
        let bytes = step_4100_check_sweep_cap(&paths, true).unwrap();
        assert_eq!(bytes, ((MAX_SWEEP_ITEMS + 1) * 32) as u64);

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn canonical_path_lock_blocks_symlinks_escapes_and_self_state() {
        let base = std::env::temp_dir().join(format!("tgc_guard_lock_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let lib = base.join("Library");
        let valid = lib.join("Caches/com.deleted.app");
        let self_dir = lib.join("Application Support/tgc");
        let outside = base.join("Desktop/important");
        let link = lib.join("Caches/com.sneaky.link");

        fs::create_dir_all(&valid).unwrap();
        fs::create_dir_all(&self_dir).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, &link).unwrap();

        assert!(step_4200_canonical_path_lock(&valid, &base).is_ok());
        assert_eq!(step_4200_canonical_path_lock(&lib, &base), Err(RC_SEVERE));
        assert_eq!(
            step_4200_canonical_path_lock(&self_dir, &base),
            Err(RC_SEVERE)
        );
        assert_eq!(
            step_4200_canonical_path_lock(&outside, &base),
            Err(RC_SEVERE)
        );
        assert_eq!(step_4200_canonical_path_lock(&link, &base), Err(RC_SEVERE));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dir_size_bytes_handles_deep_nesting_without_stack_overflow() {
        let base = std::env::temp_dir().join(format!("tgc_guard_deep_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let mut cur = base.clone();
        // Nest 200 levels deep (safe on APFS path limits while proving iterative traversal).
        for i in 0..200 {
            cur = cur.join(format!("d{i}"));
        }
        fs::create_dir_all(&cur).unwrap();
        fs::write(cur.join("leaf.bin"), vec![42u8; 128]).unwrap();

        assert_eq!(dir_size_bytes(&base), 128);

        let _ = fs::remove_dir_all(&base);
    }
}
