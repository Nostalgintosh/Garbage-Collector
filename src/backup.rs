//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-BACKUP
//!   VERSION:      y2026.7 SV v0.2.5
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

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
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
/// Reads back the mounted copy and returns `Err(12)` on any failure so deletion aborts.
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
        match fs::symlink_metadata(&dest_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    eprintln!(
                        "error[GC030]: refusing to write backups through symlinked or non-directory {}",
                        dest_dir.display()
                    );
                    return Err(RC_SEVERE);
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                fs::create_dir_all(&dest_dir).map_err(|e| {
                    eprintln!("error[GC030]: cannot create Google Drive folder: {}", e);
                    RC_SEVERE
                })?;
            }
            Err(err) => {
                eprintln!("error[GC030]: cannot stat Google Drive folder: {}", err);
                return Err(RC_SEVERE);
            }
        }

        let file_name = archive_path.file_name().ok_or(RC_SEVERE)?;
        let dest_file = dest_dir.join(file_name);

        let copied_bytes = fs::copy(archive_path, &dest_file).map_err(|e| {
            eprintln!("error[GC031]: Google Drive copy failed: {}", e);
            RC_SEVERE
        })?;
        if let Ok(f) = File::open(&dest_file) {
            let _ = f.sync_all();
        }

        if copied_bytes != expected_bytes {
            eprintln!(
                "error[GC032]: backup size mismatch (src {} B != dst {} B)",
                expected_bytes, copied_bytes
            );
            return Err(RC_SEVERE);
        }
        match archives_match(archive_path, &dest_file, expected_bytes) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!("error[GC032]: backup content differs from the original archive");
                return Err(RC_SEVERE);
            }
            Err(err) => {
                eprintln!("error[GC032]: could not verify backup content: {err}");
                return Err(RC_SEVERE);
            }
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

fn archives_match(source: &Path, backup: &Path, mut remaining: u64) -> io::Result<bool> {
    let mut source = File::open(source)?;
    let mut backup = File::open(backup)?;
    let mut source_bytes = [0; 16 * 1024];
    let mut backup_bytes = [0; 16 * 1024];

    while remaining > 0 {
        let bytes = remaining.min(source_bytes.len() as u64) as usize;
        source.read_exact(&mut source_bytes[..bytes])?;
        backup.read_exact(&mut backup_bytes[..bytes])?;
        if source_bytes[..bytes] != backup_bytes[..bytes] {
            return Ok(false);
        }
        remaining -= bytes as u64;
    }

    let mut extra = [0];
    Ok(source.read(&mut extra)? == 0 && backup.read(&mut extra)? == 0)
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
    fn backs_up_to_macos_gdrive_mount_and_verifies_content() {
        let base = std::env::temp_dir().join(format!("tgc_backup_ok_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let mount = base.join("Library/CloudStorage/GoogleDrive-example/My Drive");
        fs::create_dir_all(&mount).unwrap();

        let archive = base.join("1764718800_com.example.old.tar.gz");
        let payload = vec![7u8; 32 * 1024 + 1];
        fs::write(&archive, &payload).unwrap();

        step_4350_backup_to_gdrive(&archive, &base, None).unwrap();

        let dest = mount
            .join(BACKUP_SUBDIR)
            .join("1764718800_com.example.old.tar.gz");
        assert!(dest.exists());
        assert_eq!(fs::read(&dest).unwrap(), payload);

        let mut different = payload.clone();
        *different.last_mut().unwrap() = 9;
        fs::write(&dest, different).unwrap();
        assert!(!archives_match(&archive, &dest, payload.len() as u64).unwrap());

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

    #[cfg(unix)]
    #[test]
    fn aborts_rc_12_if_tgc_backups_subdir_is_symlink() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("tgc_backup_dir_link_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let my_drive = base.join("Library/CloudStorage/GoogleDrive-example/My Drive");
        let outside = base.join("outside_trap");
        fs::create_dir_all(&my_drive).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, my_drive.join(BACKUP_SUBDIR)).unwrap();

        let archive = base.join("1764718800_app.tar.gz");
        fs::write(&archive, b"archive-bytes").unwrap();

        assert_eq!(step_4350_backup_to_gdrive(&archive, &base, None), Err(RC_SEVERE));
        assert!(!outside.join("1764718800_app.tar.gz").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
