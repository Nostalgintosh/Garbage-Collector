//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-BACKUP
//!   VERSION:      y2026.1 SV v0.00.4-alpha
//!   PURPOSE:      ZERO-CRATE GOOGLE DRIVE BACKUP GATE BEFORE DELETION.
//!
//! ENVIRONMENT DIVISION.
//!   INPUT-OUTPUT SECTION.
//!     FILE-CONTROL.
//!       SELECT GDRIVE-MOUNT ASSIGN TO "~/Library/CloudStorage/GoogleDrive-*/My Drive/tgc_backups".
//!       SELECT RCLONE-BIN   ASSIGN TO "rclone copy --checksum" (HEADLESS FALLBACK).
//!
//! DATA DIVISION — WORKING-STORAGE SECTION.
//!   01 WS-BACKUP-CONSTANTS.
//!      05 RC-SEVERE      PIC 9(02) VALUE 12.           (* ABORT DELETION *)
//!      05 BACKUP-SUBDIR  PIC X(11) VALUE "tgc_backups".
//!
//! PROCEDURE DIVISION.
//!   step_4350_backup_to_gdrive()
//!   find_macos_gdrive_mount()
//! ======================================================================

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

// =========================================================================
// DATA DIVISION — WORKING-STORAGE SECTION
// =========================================================================
const RC_SEVERE: u8 = 12; // PIC 9(02) - Abort deletion if backup fails
const BACKUP_SUBDIR: &str = "tgc_backups";

// =========================================================================
// PROCEDURE DIVISION
// =========================================================================

/// STEP 4350: BACKUP COMPACTED ARCHIVE TO GOOGLE DRIVE
/// Checks for native macOS Google Drive for Desktop mount first; falls back to `rclone`.
/// Verifies byte-for-byte size match and returns `Err(12)` on any failure so deletion aborts.
pub fn step_4350_backup_to_gdrive(
    archive_path: &Path,
    home_dir: &Path,
    rclone_remote: Option<&str>, // e.g., Some("gdrive:tgc_backups")
) -> Result<(), u8> {
    let expected_bytes = fs::metadata(archive_path)
        .map(|m| m.len())
        .map_err(|_| RC_SEVERE)?;

    // Method 1: Native macOS Google Drive for Desktop mount
    if let Some(gdrive_dir) = find_macos_gdrive_mount(home_dir) {
        let dest_dir = gdrive_dir.join("My Drive").join(BACKUP_SUBDIR);
        fs::create_dir_all(&dest_dir).map_err(|e| {
            eprintln!("error[GC030]: cannot create Google Drive folder: {}", e);
            RC_SEVERE
        })?;

        let file_name = archive_path.file_name().ok_or(RC_SEVERE)?;
        let dest_file = dest_dir.join(file_name);

        let copied_bytes = fs::copy(archive_path, &dest_file).map_err(|e| {
            eprintln!("error[GC031]: Google Drive copy failed: {}", e);
            RC_SEVERE
        })?;

        // Verify byte-for-byte size match before approving deletion
        if copied_bytes != expected_bytes {
            eprintln!(
                "error[GC032]: backup size mismatch (src {} B != dst {} B)",
                expected_bytes, copied_bytes
            );
            return Err(RC_SEVERE);
        }

        println!("note[GC000]: backed up to {}", dest_file.display());
        return Ok(());
    }

    // Method 2: Headless fallback via `rclone`
    if let Some(remote) = rclone_remote {
        let status = Command::new("rclone")
            .args(["copy", "--checksum"])
            .arg(archive_path)
            .arg(remote)
            .status()
            .map_err(|_| {
                eprintln!("error[GC033]: rclone not found and Google Drive mount missing");
                RC_SEVERE
            })?;

        if !status.success() {
            eprintln!(
                "error[GC034]: rclone upload failed for {}",
                archive_path.display()
            );
            return Err(RC_SEVERE);
        }

        println!("note[GC000]: uploaded to {}", remote);
        return Ok(());
    }

    eprintln!("error[GC035]: no Google Drive mount found in ~/Library/CloudStorage/");
    eprintln!(
        "  = help: open Google Drive for Desktop, pass `--rclone-remote gdrive:tgc_backups`, or pass `--no-backup` to stay local-only"
    );
    Err(RC_SEVERE)
}

/// Scans `~/Library/CloudStorage/` for `GoogleDrive-*`
pub fn find_macos_gdrive_mount(home_dir: &Path) -> Option<PathBuf> {
    let cloud_dir = home_dir.join("Library").join("CloudStorage");
    let entries = fs::read_dir(cloud_dir).ok()?;

    let mut mounts: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("GoogleDrive-")
        })
        .map(|e| e.path())
        .collect();
    mounts.sort();
    mounts.into_iter().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backs_up_to_macos_gdrive_mount_and_verifies_size() {
        let base = std::env::temp_dir().join(format!("tgc_backup_ok_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let mount = base.join("Library/CloudStorage/GoogleDrive-example/My Drive");
        fs::create_dir_all(&mount).unwrap();

        let archive = base.join("1764718800_com.example.old.tar.gz");
        let payload = vec![7u8; 512];
        fs::write(&archive, &payload).unwrap();

        step_4350_backup_to_gdrive(&archive, &base, None).unwrap();

        let dest = mount
            .join(BACKUP_SUBDIR)
            .join("1764718800_com.example.old.tar.gz");
        assert!(dest.exists());
        assert_eq!(fs::metadata(&dest).unwrap().len(), 512);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn aborts_with_rc_12_when_no_gdrive_mount_and_no_rclone() {
        let base = std::env::temp_dir().join(format!("tgc_backup_miss_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let archive = base.join("1764718800_orphan.tar.gz");
        fs::write(&archive, b"archive-bytes").unwrap();

        let res = step_4350_backup_to_gdrive(&archive, &base, None);
        assert_eq!(res, Err(RC_SEVERE));

        let _ = fs::remove_dir_all(&base);
    }
}
