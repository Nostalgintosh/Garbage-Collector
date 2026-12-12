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
    let src_meta = fs::symlink_metadata(archive_path).map_err(|_| RC_SEVERE)?;
    if src_meta.file_type().is_symlink() || !src_meta.is_file() || src_meta.len() == 0 {
        eprintln!(
            "error[GC031]: refusing to back up symlinked, non-regular, or empty archive: {}",
            archive_path.display()
        );
        return Err(RC_SEVERE);
    }
    let expected_bytes = src_meta.len();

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

        if let Ok(dest_meta) = fs::symlink_metadata(&dest_file) {
            if dest_meta.file_type().is_symlink() {
                eprintln!(
                    "error[GC031]: refusing to overwrite symlink backup target {}",
                    dest_file.display()
                );
                return Err(RC_SEVERE);
            }
        }

        let copied_bytes = fs::copy(archive_path, &dest_file).map_err(|e| {
            eprintln!("error[GC031]: Google Drive copy failed: {}", e);
            RC_SEVERE
        })?;
        if let Ok(f) = File::open(&dest_file) {
            let _ = f.sync_all();
        }

        if copied_bytes != expected_bytes {
            let _ = fs::remove_file(&dest_file);
            eprintln!(
                "error[GC032]: backup size mismatch (src {} B != dst {} B)",
                expected_bytes, copied_bytes
            );
            return Err(RC_SEVERE);
        }
        match archives_match(archive_path, &dest_file, expected_bytes) {
            Ok(true) => {}
            Ok(false) => {
                let _ = fs::remove_file(&dest_file);
                eprintln!("error[GC032]: backup content differs from the original archive");
                return Err(RC_SEVERE);
            }
            Err(err) => {
                let _ = fs::remove_file(&dest_file);
                eprintln!("error[GC032]: could not verify backup content: {err}");
                return Err(RC_SEVERE);
            }
        }

        println!("note[GC000]: backed up to {}", dest_file.display());
        return Ok(());
    }

    // Method 2: Headless fallback via `rclone`
    if let Some(remote) = rclone_remote {
        if remote.is_empty() || remote.starts_with('-') || remote.chars().any(char::is_control) {
            eprintln!("error[GC034]: invalid rclone remote specification: {remote:?}");
            return Err(RC_SEVERE);
        }

        let status = Command::new("rclone")
            .args(["copy", "--checksum", "--"])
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

/// Scans `~/Library/CloudStorage/` for `GoogleDrive-*` mounts containing a live `My Drive/` directory.
pub fn find_macos_gdrive_mount(home_dir: &Path) -> Option<PathBuf> {
    let cloud_dir = home_dir.join("Library").join("CloudStorage");
    let cloud_meta = fs::symlink_metadata(&cloud_dir).ok()?;
    if cloud_meta.file_type().is_symlink() || !cloud_meta.is_dir() {
        return None;
    }
    let entries = fs::read_dir(cloud_dir).ok()?;

    let mut mounts: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| {
            let Ok(ft) = e.file_type() else {
                return false;
            };
            if ft.is_symlink() || !ft.is_dir() {
                return false;
            }
            if !e
                .file_name()
                .to_string_lossy()
                .starts_with("GoogleDrive-")
            {
                return false;
            }
            let my_drive = e.path().join("My Drive");
            fs::symlink_metadata(&my_drive)
                .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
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

    #[test]
    fn rejects_flag_like_rclone_remote_argument_injection() {
        let base = std::env::temp_dir().join(format!("tgc_backup_rclone_inj_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let archive = base.join("1764718800_orphan.tar.gz");
        fs::write(&archive, b"archive-bytes").unwrap();

        assert_eq!(
            step_4350_backup_to_gdrive(&archive, &base, Some("--config=/tmp/evil.conf")),
            Err(RC_SEVERE)
        );
        assert_eq!(
            step_4350_backup_to_gdrive(&archive, &base, Some("")),
            Err(RC_SEVERE)
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn skips_stale_or_symlinked_gdrive_mounts_for_live_mount() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("tgc_backup_mount_filter_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let cloud = base.join("Library/CloudStorage");
        let stale = cloud.join("GoogleDrive-aaa_stale");
        let symlink_target = base.join("outside_mount");
        let live = cloud.join("GoogleDrive-zzz_live/My Drive");
        fs::create_dir_all(&stale).unwrap(); // No `My Drive/` subdirectory
        fs::create_dir_all(symlink_target.join("My Drive")).unwrap();
        fs::create_dir_all(&live).unwrap();
        symlink(&symlink_target, cloud.join("GoogleDrive-000_symlink")).unwrap();

        let archive = base.join("1764718800_app.tar.gz");
        fs::write(&archive, b"archive-bytes").unwrap();

        step_4350_backup_to_gdrive(&archive, &base, None).unwrap();
        assert!(live.join(BACKUP_SUBDIR).join("1764718800_app.tar.gz").exists());
        assert!(!stale.join("My Drive").exists());
        assert!(!symlink_target.join("My Drive").join(BACKUP_SUBDIR).exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_empty_and_symlinked_source_archives() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("tgc_backup_src_check_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let mount = base.join("Library/CloudStorage/GoogleDrive-example/My Drive");
        fs::create_dir_all(&mount).unwrap();

        let empty = base.join("1764718800_empty.tar.gz");
        fs::write(&empty, b"").unwrap();
        assert_eq!(step_4350_backup_to_gdrive(&empty, &base, None), Err(RC_SEVERE));

        let real = base.join("1764718800_real.tar.gz");
        fs::write(&real, b"archive-bytes").unwrap();
        let link = base.join("1764718800_link.tar.gz");
        symlink(&real, &link).unwrap();
        assert_eq!(step_4350_backup_to_gdrive(&link, &base, None), Err(RC_SEVERE));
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
