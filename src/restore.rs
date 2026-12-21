//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-RESTORE
//!   VERSION:      y2026.10 SV v0.2.7
//!   PURPOSE:      UNPACK COMPACTED `.tar.gz` ARCHIVES FROM `~/.tgc_trash`
//!                 USING FLAT `manifest.dat` AND PIN AS `P` (PROTECTED).
//!
//! ENVIRONMENT DIVISION.
//!   INPUT-OUTPUT SECTION.
//!     FILE-CONTROL.
//!       SELECT MANIFEST-FILE ASSIGN TO "~/.tgc_trash/manifest.dat"
//!                            ORGANIZATION IS LINE SEQUENTIAL.
//!       SELECT LEDGER-FILE   ASSIGN TO "~/Library/Application Support/tgc/ledger.dat"
//!                            ORGANIZATION IS LINE SEQUENTIAL.
//!
//! DATA DIVISION — WORKING-STORAGE SECTION.
//!   01 WS-RETURN-CODES.
//!      05 RC-WARN-OR-SKIP  PIC 9(02) VALUE 08.  (* CONFLICT OR MISSING *)
//!      05 RC-SEVERE        PIC 9(02) VALUE 12.  (* I/O OR TAR FAILURE  *)
//!   01 MANIFEST-LINE       (<ARCHIVE_FILENAME>|<ORIGINAL_ABS_PATH>).
//!
//! PROCEDURE DIVISION.
//!   step_5000_restore_archive()
//!   step_5100_mark_protected()
//! ======================================================================

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::ledger::{now_epoch_secs, Ledger};

// =========================================================================
// DATA DIVISION — WORKING-STORAGE SECTION
// =========================================================================
const RC_WARN_OR_SKIP: u8 = 8; // PIC 9(02) - Target conflict or missing archive
const RC_SEVERE: u8 = 12;      // PIC 9(02) - Manifest/Ledger I/O or tar failure

// =========================================================================
// PROCEDURE DIVISION
// =========================================================================

/// STEP 5000: RESTORE ARCHIVE FROM `~/.tgc_trash`
/// `query` can be the archive filename, a `~/...` path, or any substring of the original path.
/// Restores the most recent matching entry, deletes the archive, rewrites `manifest.dat`
/// atomically, and pins the path as `P` (Protected) in `ledger.dat`.
pub fn step_5000_restore_archive(
    query: &str,
    trash_dir: &Path,
    ledger_path: &Path,
    home_dir: &Path,
    audit_file: &Path,
) -> Result<PathBuf, u8> {
    let manifest_path = trash_dir.join("manifest.dat");
    let raw_manifest = fs::read_to_string(&manifest_path).map_err(|_| {
        eprintln!(
            "error[GC020]: cannot read trash manifest at {}",
            manifest_path.display()
        );
        RC_SEVERE
    })?;

    let normalized_query = if let Some(rest) = query.strip_prefix("~/") {
        home_dir.join(rest).to_string_lossy().into_owned()
    } else {
        query.to_string()
    };
    let q_lower = normalized_query.to_ascii_lowercase();

    // Locate the most recent matching record in flat `manifest.dat`
    // Layout: <ARCHIVE_FILENAME>|<ORIGINAL_ABS_PATH>
    let mut matched: Option<(String, PathBuf)> = None;
    let mut remaining_lines: Vec<String> = Vec::new();

    for line in raw_manifest.lines() {
        let record = line.trim_end_matches('\r');
        if record.trim().is_empty() {
            continue;
        }
        let mut parts = record.splitn(2, '|');
        if let (Some(archive_name), Some(orig_path)) = (parts.next(), parts.next()) {
            let arch_lower = archive_name.to_ascii_lowercase();
            let orig_lower = orig_path.to_ascii_lowercase();
            if arch_lower.contains(&q_lower) || orig_lower.contains(&q_lower) {
                // Keep the latest match; push any earlier match back to remaining
                if let Some((prev_arch, prev_path)) = matched.take() {
                    remaining_lines.push(format!("{prev_arch}|{}", prev_path.display()));
                }
                matched = Some((archive_name.to_string(), PathBuf::from(orig_path)));
                continue;
            }
        }
        remaining_lines.push(record.to_string());
    }

    let (archive_name, orig_path) = matched.ok_or_else(|| {
        eprintln!(
            "error[GC021]: no compacted archive matching '{}' found in manifest",
            query
        );
        RC_WARN_OR_SKIP
    })?;

    let archive_path = trash_dir.join(&archive_name);
    if !archive_path.exists() {
        eprintln!(
            "error[GC022]: archive file missing on disk: {}",
            archive_path.display()
        );
        return Err(RC_WARN_OR_SKIP);
    }

    // Refuse to overwrite if the app already recreated the folder
    if orig_path.exists() {
        eprintln!(
            "error[GC023]: destination already exists: {}",
            orig_path.display()
        );
        eprintln!("  = help: move or remove the existing folder before running `tgc restore`");
        return Err(RC_WARN_OR_SKIP);
    }

    let parent_dir = orig_path.parent().ok_or(RC_SEVERE)?;
    fs::create_dir_all(parent_dir).map_err(|_| RC_SEVERE)?;

    // Unpack using native macOS tar directly into the original parent directory
    let status = Command::new("/usr/bin/tar")
        .args(["-xzf"])
        .arg(&archive_path)
        .arg("-C")
        .arg(parent_dir)
        .status()
        .map_err(|_| RC_SEVERE)?;

    if !status.success() || !orig_path.exists() {
        eprintln!(
            "error[GC024]: tar extraction failed for {}",
            archive_path.display()
        );
        return Err(RC_SEVERE);
    }

    let archive_bytes = fs::metadata(&archive_path).map(|m| m.len()).unwrap_or(0);

    // STEP 5100: Mark restored path as 'P' (Protected) in fixed-width ledger.dat
    step_5100_mark_protected(ledger_path, &orig_path, home_dir)?;

    // Clean up unpacked archive and rewrite manifest.dat atomically
    let _ = fs::remove_file(&archive_path);
    let tmp_manifest = trash_dir.join("manifest.dat.tmp");
    let mut out = remaining_lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    fs::write(&tmp_manifest, out).map_err(|_| RC_SEVERE)?;
    fs::rename(&tmp_manifest, &manifest_path).map_err(|_| RC_SEVERE)?;

    // Append audit log record
    append_restore_audit(audit_file, archive_bytes, &orig_path, &archive_name);

    println!("note[GC000]: restored {}", orig_path.display());
    println!("  = status: pinned as 'P' (Protected) in ledger.dat");

    Ok(orig_path)
}

/// STEP 5100: ATOMICALLY UPSERT 'P' (PROTECTED) RECORD IN `ledger.dat`
/// Uses `Ledger::load` / `protect` / `save` to preserve fixed-width `TGC-LEDGER-DAT V1` integrity.
pub fn step_5100_mark_protected(
    ledger_path: &Path,
    target: &Path,
    home_dir: &Path,
) -> Result<(), u8> {
    let now = now_epoch_secs();
    let mut ledger = Ledger::load(ledger_path).map_err(|e| {
        eprintln!(
            "error[GC025]: failed to load ledger.dat during restore protect: {e}"
        );
        RC_SEVERE
    })?;

    ledger.protect(target.to_string_lossy().into_owned(), now, home_dir);

    ledger.save(ledger_path).map_err(|e| {
        eprintln!(
            "error[GC026]: atomic write to ledger.dat failed during restore protect: {e}"
        );
        RC_SEVERE
    })?;

    Ok(())
}

fn append_restore_audit(audit_file: &Path, size_bytes: u64, orig_path: &Path, archive_name: &str) {
    if let Some(parent) = audit_file.parent() {
        if fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(audit_file) {
        let now = now_epoch_secs();
        let _ = writeln!(
            f,
            "{now}\tEXECUTE\tRESTORED\t{size_bytes}\t{}\tarchive={archive_name};pinned=P",
            orig_path.display()
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::sweeper::step_4300_compact_and_drop;

    #[test]
    fn restores_latest_matching_archive_and_pins_protected_in_ledger() {
        let base = std::env::temp_dir().join(format!("tgc_restore_mod_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let trash_dir = base.join(".tgc_trash");
        let ledger_path = base.join("Library/Application Support/tgc/ledger.dat");
        let audit_path = base.join("Library/Application Support/tgc/audit.log");
        let orig = base.join("Library/Caches/com.example.oldapp");
        fs::create_dir_all(&orig).unwrap();
        fs::write(orig.join("state.json"), r#"{"ok":true}"#).unwrap();

        // Compact & append to flat ~/.tgc_trash/manifest.dat (local-only in restore unit test)
        let (archive_name, _) =
            step_4300_compact_and_drop(&orig, &trash_dir, &base, 1_764_718_800, false, None)
                .unwrap();
        assert!(!orig.exists());
        assert!(trash_dir.join(&archive_name).exists());
        assert!(trash_dir.join("manifest.dat").exists());

        // Restore by substring query
        let restored = step_5000_restore_archive(
            "com.example.oldapp",
            &trash_dir,
            &ledger_path,
            &base,
            &audit_path,
        )
        .unwrap();
        assert_eq!(restored, orig);
        assert_eq!(
            fs::read_to_string(orig.join("state.json")).unwrap(),
            r#"{"ok":true}"#
        );
        assert!(!trash_dir.join(&archive_name).exists());

        // Verify manifest.dat was cleaned up and ledger.dat marks it `P` (Protected)
        let manifest_after = fs::read_to_string(trash_dir.join("manifest.dat")).unwrap();
        assert!(manifest_after.trim().is_empty());

        let loaded = Ledger::load(&ledger_path).unwrap();
        assert!(loaded.is_protected(&orig, "com.example.oldapp", &base));

        // Second restore attempt when destination already exists returns RC=08 (conflict)
        let (arch2, _) =
            step_4300_compact_and_drop(&orig, &trash_dir, &base, 1_764_718_900, false, None)
                .unwrap();
        assert!(trash_dir.join(&arch2).exists());
        fs::create_dir_all(&orig).unwrap(); // app recreated folder
        let conflict = step_5000_restore_archive(
            "com.example.oldapp",
            &trash_dir,
            &ledger_path,
            &base,
            &audit_path,
        );
        assert_eq!(conflict, Err(RC_WARN_OR_SKIP));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn bh7_restore_preserves_trailing_space_in_manifest_paths() {
        let base = std::env::temp_dir().join(format!("tgc_bh7_restore_space_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let trash_dir = base.join(".tgc_trash");
        let ledger_path = base.join("Library/Application Support/tgc/ledger.dat");
        let audit_path = base.join("Library/Application Support/tgc/audit.log");
        let orig = base.join("Library/Caches/com.example.trailing ");
        fs::create_dir_all(&orig).unwrap();
        fs::write(orig.join("data.bin"), b"keep-me").unwrap();

        step_4300_compact_and_drop(&orig, &trash_dir, &base, 1_764_718_800, false, None).unwrap();
        assert!(!orig.exists());

        let restored = step_5000_restore_archive(
            "com.example.trailing",
            &trash_dir,
            &ledger_path,
            &base,
            &audit_path,
        )
        .unwrap();
        assert_eq!(restored, orig);
        assert_eq!(fs::read(orig.join("data.bin")).unwrap(), b"keep-me");

        let _ = fs::remove_dir_all(&base);
    }
}
