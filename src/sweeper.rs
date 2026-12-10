//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-SWEEPER
//!   VERSION:      y2026.5 SV v0.2.3
//!   REMARKS:      ARCHIVE-BEFORE-PURGE (`.tar.gz` COMPACTION VIA NATIVE
//!                 `/usr/bin/tar`), GOOGLE DRIVE BACKUP GATE (`step_4350`),
//!                 FLAT `~/.tgc_trash/manifest.dat`, TWO-TIER 7-DAY PURGE,
//!                 LSOF CHECKS, AND TGC-GUARD LOCKS.
//!
//! ENVIRONMENT DIVISION.
//!   INPUT-OUTPUT SECTION.
//!     FILE-CONTROL.
//!       SELECT TRASH-DIR   ASSIGN TO "~/.tgc_trash/".
//!       SELECT MANIFEST-FD ASSIGN TO "~/.tgc_trash/manifest.dat".
//!       SELECT AUDIT-FILE  ASSIGN TO "~/Library/Application Support/tgc/audit.log".
//!
//! DATA DIVISION (WORKING-STORAGE).
//!   01 WS-RETENTION.
//!      05 TRASH-PURGE-TTL     PIC 9(06) VALUE 604800.  (* 7 DAYS *)
//!   01 MANIFEST-LINE          (<ARCHIVE_FILENAME>|<ORIGINAL_ABS_PATH>).
//!
//! PROCEDURE DIVISION.
//!   1000-SWEEP-TO-TRASH (CALLS `guard::step_4100` + `guard::step_4200` + `step_4300_compact_and_drop`).
//!   2000-VERIFY-LEXICAL-BOUNDARY.
//!   3000-CHECK-OPEN-HANDLES.
//!   step_4300_compact_and_drop()
//!   5000-PURGE-EXPIRED-TRASH (CALLS `guard::step_4210_canonical_trash_lock`).
//!   6000-WRITE-AUDIT-RECORD.
//! ======================================================================

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::backup;
use crate::guard;
use crate::ledger::{write_atomic_checked, Ledger, LedgerRecord};
use crate::roots::OwnerIndex;
use crate::scanner::{is_safelisted, SCAN_CATEGORIES};

/// Additional 7-day retention inside `~/.tgc_trash/` before permanent purge (`604_800` s).
pub const TRASH_PURGE_TTL_SECS: u64 = 7 * 24 * 3600;

#[derive(Clone, Debug)]
pub struct SweepOptions {
    pub execute: bool,
    pub force: bool,
    pub check_lsof: bool,
    pub require_backup: bool,
    pub rclone_remote: Option<String>,
}

#[derive(Clone, Copy, Debug)]
pub struct PurgeOptions {
    pub execute: bool,
    pub force: bool,
}

#[derive(Default, Debug)]
pub struct SweepReport {
    pub dry_run: bool,
    pub staged: Vec<LedgerRecord>,
    pub skipped_ttl: Vec<LedgerRecord>,
    pub skipped_in_use: Vec<LedgerRecord>,
    pub skipped_safety: Vec<(LedgerRecord, String)>,
    pub guard_abort_rc: Option<u8>,
    pub errors: Vec<(PathBuf, String)>,
    pub bytes_reclaimed: u64,
    pub bytes_archived: u64,
    pub manifest_path: Option<PathBuf>,
}

#[derive(Default, Debug)]
pub struct PurgeReport {
    pub dry_run: bool,
    pub purged_items: usize,
    pub skipped_retention: usize,
    pub bytes_freed: u64,
    pub guard_abort_rc: Option<u8>,
    pub errors: Vec<(PathBuf, String)>,
}

/// STEP 4300: COMPACT EXPIRED TARGET TO `.tar.gz`, BACKUP TO GOOGLE DRIVE (`STEP 4350`),
/// APPEND FLAT `manifest.dat`, AND ONLY THEN REMOVE ORIGINAL.
/// If Google Drive backup fails (and `require_backup` is true), returns `Err(12)` and
/// leaves the original folder 100% untouched on disk.
pub fn step_4300_compact_and_drop(
    locked_target: &Path,
    trash_dir: &Path,
    home_dir: &Path,
    timestamp: u64,
    require_backup: bool,
    rclone_remote: Option<&str>,
) -> Result<(String, u64), u8> {
    fs::create_dir_all(trash_dir).map_err(|_| guard::RC_SEVERE)?;

    let name = locked_target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("orphan");
    let target_str = locked_target.to_string_lossy();
    if name.chars().any(|c| matches!(c, '\n' | '\r' | '\0'))
        || target_str.chars().any(|c| matches!(c, '\n' | '\r' | '\0'))
    {
        eprintln!(
            "error[GC018]: target name contains invalid line-break or NUL characters: {}",
            locked_target.display()
        );
        return Err(guard::RC_SEVERE);
    }
    let parent_dir = locked_target.parent().ok_or(guard::RC_SEVERE)?;

    // Choose collision-free `<timestamp>_<name>.tar.gz` filename inside trash_dir
    let mut archive_name = format!("{timestamp}_{name}.tar.gz");
    let mut archive_path = trash_dir.join(&archive_name);
    if archive_path.exists() {
        let mut idx = 1u32;
        loop {
            let candidate = format!("{timestamp}_{name}-{idx}.tar.gz");
            let cand_path = trash_dir.join(&candidate);
            if !cand_path.exists() {
                archive_name = candidate;
                archive_path = cand_path;
                break;
            }
            idx += 1;
        }
    }

    // 1. Compress using native macOS tar (-C preserves relative folder/file name cleanly)
    let status = Command::new("/usr/bin/tar")
        .args(["-czf"])
        .arg(&archive_path)
        .arg("-C")
        .arg(parent_dir)
        .arg(name)
        .status()
        .map_err(|e| {
            eprintln!(
                "error[GC017]: failed to invoke /usr/bin/tar for {}: {e}",
                locked_target.display()
            );
            guard::RC_SEVERE
        })?;

    if !status.success() || !archive_path.exists() {
        let _ = fs::remove_file(&archive_path);
        eprintln!(
            "error[GC017]: compaction failed for {}",
            locked_target.display()
        );
        return Err(guard::RC_SEVERE);
    }

    // 2. STEP 4350: Backup to Google Drive (HARD GATE — aborts deletion on error)
    if require_backup {
        if let Err(rc) =
            backup::step_4350_backup_to_gdrive(&archive_path, home_dir, rclone_remote)
        {
            let _ = fs::remove_file(&archive_path);
            return Err(rc);
        }
    }

    let archive_bytes = fs::metadata(&archive_path).map(|m| m.len()).unwrap_or(0);

    // 3. Append `<ARCHIVE_FILENAME>|<ORIGINAL_ABS_PATH>` to flat `~/.tgc_trash/manifest.dat`
    let manifest_path = trash_dir.join("manifest.dat");
    if let Ok(meta) = fs::symlink_metadata(&manifest_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            let _ = fs::remove_file(&archive_path);
            eprintln!(
                "error[GC018]: refusing to append to symlinked or non-regular manifest: {}",
                manifest_path.display()
            );
            return Err(guard::RC_SEVERE);
        }
    }
    let mut manifest = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&manifest_path)
        .map_err(|_| guard::RC_SEVERE)?;
    writeln!(manifest, "{}|{}", archive_name, locked_target.display())
        .map_err(|_| guard::RC_SEVERE)?;
    manifest.sync_all().map_err(|err| {
        eprintln!("error[GC018]: could not sync restore manifest: {err}");
        guard::RC_SEVERE
    })?;

    // 4. Only delete original AFTER compaction + Drive backup + manifest append succeed
    if locked_target.is_dir() {
        fs::remove_dir_all(locked_target).map_err(|_| 8u8)?;
    } else {
        fs::remove_file(locked_target).map_err(|_| 8u8)?;
    }

    Ok((archive_name, archive_bytes))
}

/// 1000-SWEEP-TO-TRASH
/// Compacts expired dangling references into `.tar.gz` archives inside `~/.tgc_trash/`
/// recorded in flat `manifest.dat`, gated by `TGC-GUARD`.
pub fn sweep(
    ledger: &mut Ledger,
    owners: &OwnerIndex,
    home: &Path,
    trash_dir: &Path,
    audit_file: &Path,
    now: u64,
    opts: SweepOptions,
) -> SweepReport {
    let mut report = SweepReport {
        dry_run: !opts.execute,
        ..SweepReport::default()
    };

    let entries: Vec<LedgerRecord> = ledger.quarantined.values().cloned().collect();
    let mut eligible: Vec<LedgerRecord> = Vec::new();
    let mut stale_missing: Vec<PathBuf> = Vec::new();

    for entry in entries {
        // The 30-day quarantine TTL is a hard constraint: `--force` only lifts the
        // TGC-GUARD sweep cap (step_4100), never the TTL.
        if !entry.is_expired(now) {
            report.skipped_ttl.push(entry);
            continue;
        }

        if let Err(reason) = verify_safe_target(&entry.path, home) {
            log_audit(
                audit_file,
                now,
                opts.execute,
                "SKIPPED",
                entry.size_bytes,
                &entry.path,
                &reason,
            );
            report.skipped_safety.push((entry, reason));
            continue;
        }

        if ledger.is_protected(&entry.path, &entry.identifier, home) {
            let reason = "protected (`'static` lifetime)".to_string();
            log_audit(
                audit_file,
                now,
                opts.execute,
                "SKIPPED",
                entry.size_bytes,
                &entry.path,
                &reason,
            );
            report.skipped_safety.push((entry, reason));
            continue;
        }

        if owners.owns_path(&entry.path) {
            let reason = "active owner detected during pre-sweep re-check".to_string();
            log_audit(
                audit_file,
                now,
                opts.execute,
                "SKIPPED",
                entry.size_bytes,
                &entry.path,
                &reason,
            );
            report.skipped_safety.push((entry, reason));
            continue;
        }

        if !entry.path.exists() {
            if opts.execute {
                stale_missing.push(entry.path.clone());
            }
            continue;
        }

        if opts.check_lsof && has_open_handles(&entry.path) {
            log_audit(
                audit_file,
                now,
                opts.execute,
                "IN_USE",
                entry.size_bytes,
                &entry.path,
                "open file handle detected by lsof",
            );
            report.skipped_in_use.push(entry);
            continue;
        }

        eligible.push(entry);
    }

    // TGC-GUARD STEP 4100: MAX SWEEP CAP (halts with RC=12 before any disk mutation)
    let eligible_paths: Vec<PathBuf> = eligible.iter().map(|e| e.path.clone()).collect();
    let reclaimable_bytes = match guard::step_4100_check_sweep_cap(&eligible_paths, opts.force) {
        Ok(bytes) => bytes,
        Err(rc) => {
            log_audit(
                audit_file,
                now,
                opts.execute,
                "CAP_ABORT",
                0,
                trash_dir,
                "TGC-GUARD step_4100_check_sweep_cap returned RC=12",
            );
            report.guard_abort_rc = Some(rc);
            return report;
        }
    };
    report.bytes_reclaimed = reclaimable_bytes;

    if !opts.execute {
        for entry in eligible {
            log_audit(
                audit_file,
                now,
                false,
                "WOULD_COMPACT",
                entry.size_bytes,
                &entry.path,
                "dry-run",
            );
            report.staged.push(entry);
        }
        return report;
    }

    let mut moved_paths: Vec<PathBuf> = stale_missing;

    for entry in eligible {
        // TGC-GUARD STEP 4200: CANONICAL PATH LOCK immediately before touching path on disk
        let locked_path = match guard::step_4200_canonical_path_lock(&entry.path, home) {
            Ok(p) => p,
            Err(rc) => {
                log_audit(
                    audit_file,
                    now,
                    true,
                    "LOCK_ABORT",
                    entry.size_bytes,
                    &entry.path,
                    "TGC-GUARD step_4200_canonical_path_lock returned RC=12",
                );
                report.guard_abort_rc = Some(rc);
                break;
            }
        };

        let live_bytes = guard::dir_size_bytes(&locked_path);

        // STEP 4300 + 4350: COMPACT TO .tar.gz, BACKUP TO GDRIVE, APPEND manifest.dat, AND DROP
        match step_4300_compact_and_drop(
            &locked_path,
            trash_dir,
            home,
            now,
            opts.require_backup,
            opts.rclone_remote.as_deref(),
        ) {
            Ok((archive_name, archive_bytes)) => {
                report.manifest_path = Some(trash_dir.join("manifest.dat"));
                report.bytes_archived = report.bytes_archived.saturating_add(archive_bytes);
                log_audit(
                    audit_file,
                    now,
                    true,
                    "COMPACTED",
                    live_bytes,
                    &entry.path,
                    &format!("archived={archive_name} ({archive_bytes} B)"),
                );
                moved_paths.push(entry.path.clone());
                report.staged.push(entry);
            }
            Err(rc) if rc == guard::RC_SEVERE => {
                log_audit(
                    audit_file,
                    now,
                    true,
                    "COMPACT_ABORT",
                    live_bytes,
                    &entry.path,
                    "step_4300_compact_and_drop failed with RC=12 (original preserved)",
                );
                report.guard_abort_rc = Some(rc);
                break;
            }
            Err(_) => {
                let msg = "archived successfully, but failed to remove original (RC=08)".to_string();
                log_audit(audit_file, now, true, "ERROR", live_bytes, &entry.path, &msg);
                report.errors.push((entry.path.clone(), msg));
            }
        }
    }

    for p in moved_paths {
        ledger.quarantined.remove(&p);
    }

    report
}

/// 2000-VERIFY-LEXICAL-BOUNDARY
pub fn verify_safe_target(path: &Path, home: &Path) -> Result<(), String> {
    let library_root = home.join("Library");
    let rel = path
        .strip_prefix(&library_root)
        .map_err(|_| "target is outside ~/Library".to_string())?;

    let components: Vec<Component<'_>> = rel.components().collect();
    if components.len() != 2 {
        return Err("target must be a direct child of a scanned ~/Library category".to_string());
    }

    let (Component::Normal(cat_os), Component::Normal(entry_os)) = (components[0], components[1])
    else {
        return Err("target contains invalid path traversal components".to_string());
    };

    let cat = cat_os.to_string_lossy();
    if !SCAN_CATEGORIES.contains(&cat.as_ref()) {
        return Err(format!("category `{cat}` is not a permitted sweep target"));
    }

    let entry_name = entry_os.to_string_lossy();
    if is_safelisted(&entry_name) {
        return Err(format!("`{entry_name}` is protected by the built-in safelist"));
    }

    Ok(())
}

/// 3000-CHECK-OPEN-HANDLES — Checks if any live process holds an open handle via `lsof`.
pub fn has_open_handles(path: &Path) -> bool {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return false,
    };

    let mut cmd = Command::new("/usr/sbin/lsof");
    if meta.is_dir() {
        cmd.arg("+D").arg(path);
    } else {
        cmd.arg("--").arg(path);
    }

    match cmd.output() {
        Ok(out) => out.status.success() && !out.stdout.is_empty(),
        Err(_) => false,
    }
}

/// 5000-PURGE-EXPIRED-TRASH
/// Permanently deletes flat `<timestamp>_<name>.tar.gz` archives (and any legacy
/// `<timestamp>/` batches) inside `~/.tgc_trash/` older than 7 days (`604_800` s),
/// protected by `guard::step_4210_canonical_trash_lock`, and prunes `manifest.dat`.
pub fn purge_trash(
    trash_dir: &Path,
    audit_file: &Path,
    now: u64,
    opts: PurgeOptions,
) -> PurgeReport {
    let mut report = PurgeReport {
        dry_run: !opts.execute,
        ..PurgeReport::default()
    };

    match fs::symlink_metadata(trash_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                report.errors.push((
                    trash_dir.to_path_buf(),
                    "refused to purge symlinked or non-directory trash root".to_string(),
                ));
                report.guard_abort_rc = Some(guard::RC_SEVERE);
                return report;
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return report,
        Err(err) => {
            report
                .errors
                .push((trash_dir.to_path_buf(), format!("cannot stat trash dir: {err}")));
            report.guard_abort_rc = Some(guard::RC_SEVERE);
            return report;
        }
    }

    let entries = match fs::read_dir(trash_dir) {
        Ok(e) => e,
        Err(err) => {
            report
                .errors
                .push((trash_dir.to_path_buf(), format!("cannot read trash dir: {err}")));
            return report;
        }
    };

    let mut purged_archive_names: BTreeSet<String> = BTreeSet::new();

    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }

        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name == "manifest.dat" || name == "manifest.dat.tmp" {
            continue;
        }

        // Case 1: Flat `<timestamp>_<name>.tar.gz` archive
        if meta.is_file() && name.ends_with(".tar.gz") {
            let Some(ts_str) = name.split('_').next() else {
                continue;
            };
            let Ok(ts) = ts_str.parse::<u64>() else {
                continue;
            };
            if !opts.force && now.saturating_sub(ts) < TRASH_PURGE_TTL_SECS {
                report.skipped_retention += 1;
                continue;
            }

            let file_bytes = meta.len();
            if !opts.execute {
                log_audit(audit_file, now, false, "WOULD_PURGE", file_bytes, &path, "dry-run");
                report.purged_items += 1;
                report.bytes_freed = report.bytes_freed.saturating_add(file_bytes);
                continue;
            }

            let locked = match guard::step_4210_canonical_trash_lock(&path, trash_dir) {
                Ok(p) => p,
                Err(rc) => {
                    report.guard_abort_rc = Some(rc);
                    break;
                }
            };

            match fs::remove_file(&locked) {
                Ok(()) => {
                    log_audit(
                        audit_file,
                        now,
                        true,
                        "PURGED",
                        file_bytes,
                        &locked,
                        "7-day-archive-purged",
                    );
                    purged_archive_names.insert(name);
                    report.purged_items += 1;
                    report.bytes_freed = report.bytes_freed.saturating_add(file_bytes);
                }
                Err(err) => {
                    let msg = format!("failed to purge archive: {err}");
                    log_audit(audit_file, now, true, "ERROR", file_bytes, &locked, &msg);
                    report.errors.push((locked, msg));
                }
            }
            continue;
        }

        // Case 2: Legacy `<timestamp>/` subdirectory
        if meta.is_dir() {
            let Ok(batch_epoch) = name.parse::<u64>() else {
                continue;
            };
            if !opts.force && now.saturating_sub(batch_epoch) < TRASH_PURGE_TTL_SECS {
                report.skipped_retention += 1;
                continue;
            }
            let batch_bytes = guard::dir_size_bytes(&path);
            if !opts.execute {
                log_audit(audit_file, now, false, "WOULD_PURGE", batch_bytes, &path, "dry-run");
                report.purged_items += 1;
                report.bytes_freed = report.bytes_freed.saturating_add(batch_bytes);
                continue;
            }
            let locked = match guard::step_4210_canonical_trash_lock(&path, trash_dir) {
                Ok(p) => p,
                Err(rc) => {
                    report.guard_abort_rc = Some(rc);
                    break;
                }
            };
            match fs::remove_dir_all(&locked) {
                Ok(()) => {
                    log_audit(audit_file, now, true, "PURGED", batch_bytes, &locked, "legacy-batch-purged");
                    report.purged_items += 1;
                    report.bytes_freed = report.bytes_freed.saturating_add(batch_bytes);
                }
                Err(err) => {
                    let msg = format!("failed to purge legacy trash batch: {err}");
                    log_audit(audit_file, now, true, "ERROR", batch_bytes, &locked, &msg);
                    report.errors.push((locked, msg));
                }
            }
        }
    }

    // Atomically prune purged archive entries from flat `manifest.dat`
    if opts.execute && !purged_archive_names.is_empty() {
        let manifest_path = trash_dir.join("manifest.dat");
        let manifest_ok = match fs::symlink_metadata(&manifest_path) {
            Ok(m) => !m.file_type().is_symlink() && m.is_file(),
            Err(_) => false,
        };
        if manifest_ok {
            if let Ok(raw) = fs::read_to_string(&manifest_path) {
                let kept: Vec<&str> = raw
                    .lines()
                    .filter(|line| {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            return false;
                        }
                        let arch = trimmed.split('|').next().unwrap_or("");
                        !purged_archive_names.contains(arch)
                    })
                    .collect();
                let mut out = kept.join("\n");
                if !out.is_empty() {
                    out.push('\n');
                }
                if let Err(err) = write_atomic_checked(&manifest_path, out.as_bytes()) {
                    report.errors.push((
                        manifest_path,
                        format!("failed to update manifest.dat safely: {err}"),
                    ));
                }
            }
        }
    }

    report
}

/// 6000-WRITE-AUDIT-RECORD
fn log_audit(
    audit_file: &Path,
    now: u64,
    execute: bool,
    action: &str,
    size_bytes: u64,
    path: &Path,
    detail: &str,
) {
    if let Ok(meta) = fs::symlink_metadata(audit_file) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return;
        }
    }
    if let Some(parent) = audit_file.parent() {
        if fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(audit_file) {
        let mode = if execute { "EXECUTE" } else { "DRY_RUN" };
        let clean_path = sanitize_audit_field(&path.to_string_lossy());
        let clean_detail = sanitize_audit_field(detail);
        let _ = writeln!(
            file,
            "{now}\t{mode}\t{action}\t{size_bytes}\t{clean_path}\t{clean_detail}"
        );
    }
}

pub(crate) fn sanitize_audit_field(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\n' | '\r' | '\t' | '\0' => ' ',
            other => other,
        })
        .collect()
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::guard::{MAX_SWEEP_ITEMS, RC_SEVERE};
    use crate::ledger::{FileDescriptors, DROP_TTL_SECS};
    use crate::restore::step_5000_restore_archive;

    #[test]
    fn verify_safe_target_blocks_unsafe_paths() {
        let home = PathBuf::from("/Users/example");
        assert!(verify_safe_target(&home.join("Library"), &home).is_err());
        assert!(verify_safe_target(&home.join("Library/Caches"), &home).is_err());
        assert!(
            verify_safe_target(&home.join("Library/Keychains/login.keychain-db"), &home).is_err()
        );
        assert!(verify_safe_target(&home.join("Library/Caches/com.apple.Safari"), &home).is_err());
        assert!(verify_safe_target(&home.join("Library/Caches/LaunchServices"), &home).is_err());
        assert!(verify_safe_target(&home.join("Desktop/important"), &home).is_err());
        assert!(verify_safe_target(&home.join("Library/Caches/com.deleted.app"), &home).is_ok());
    }

    #[test]
    fn sweep_compacts_flat_manifest_restores_and_purges_after_7_days() {
        let base = std::env::temp_dir().join(format!("tgc_flat_manifest_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        // Simulate macOS Google Drive for Desktop mount so STEP 4350 runs end-to-end
        let gdrive_mount = base.join("Library/CloudStorage/GoogleDrive-example/My Drive");
        fs::create_dir_all(&gdrive_mount).unwrap();

        let cache_target = base.join("Library/Caches/com.ghost.expired");
        fs::create_dir_all(&cache_target).unwrap();
        let payload = "INFO: cached orphan log entry\n".repeat(400);
        fs::write(cache_target.join("debug.log"), &payload).unwrap();

        let mut ledger = Ledger::default();
        ledger.reconcile(
            1000,
            &[(cache_target.clone(), "com.ghost.expired".into(), payload.len() as u64)],
        );
        let owners = OwnerIndex::default();
        let fds = FileDescriptors::resolve(&base, None);
        ledger.save(&fds.ledger_file).unwrap();
        let after_ttl = 1000 + DROP_TTL_SECS;

        // 1. Execute compacts, backs up to Google Drive mount, writes manifest.dat, and removes original
        let exec = sweep(
            &mut ledger,
            &owners,
            &base,
            &fds.trash_dir,
            &fds.audit_file,
            after_ttl,
            SweepOptions {
                execute: true,
                force: false,
                check_lsof: false,
                require_backup: true,
                rclone_remote: None,
            },
        );
        ledger.save(&fds.ledger_file).unwrap();

        assert_eq!(exec.guard_abort_rc, None);
        assert_eq!(exec.staged.len(), 1);
        assert!(!cache_target.exists());
        assert!(exec.bytes_archived > 0 && exec.bytes_archived < payload.len() as u64);
        let archive_name = format!("{after_ttl}_com.ghost.expired.tar.gz");
        assert!(fds.trash_dir.join(&archive_name).exists());
        assert!(
            gdrive_mount.join("tgc_backups").join(&archive_name).exists(),
            "Google Drive backup must contain archived .tar.gz"
        );
        let manifest_text = fs::read_to_string(fds.trash_dir.join("manifest.dat")).unwrap();
        assert!(manifest_text.contains(&format!("{archive_name}|")));

        // 2. Restore via `restore::step_5000_restore_archive`
        let restored = step_5000_restore_archive(
            "com.ghost.expired",
            &fds.trash_dir,
            &fds.ledger_file,
            &base,
            &fds.audit_file,
        )
        .unwrap();
        assert_eq!(
            fs::canonicalize(&restored).unwrap(),
            fs::canonicalize(&cache_target).unwrap()
        );
        assert_eq!(fs::read_to_string(cache_target.join("debug.log")).unwrap(), payload);

        let reloaded = Ledger::load(&fds.ledger_file).unwrap();
        assert!(reloaded.is_protected(&cache_target, "com.ghost.expired", &base));

        // 3. Test 7-day purge on a second compacted archive + manifest pruning
        let second = base.join("Library/Caches/com.ghost.purgeable");
        fs::create_dir_all(&second).unwrap();
        fs::write(second.join("data.plist"), "<plist/>").unwrap();
        ledger.reconcile(1000, &[(second.clone(), "com.ghost.purgeable".into(), 8)]);
        let _ = sweep(
            &mut ledger,
            &owners,
            &base,
            &fds.trash_dir,
            &fds.audit_file,
            after_ttl,
            SweepOptions {
                execute: true,
                force: false,
                check_lsof: false,
                require_backup: true,
                rclone_remote: None,
            },
        );

        let early = purge_trash(
            &fds.trash_dir,
            &fds.audit_file,
            after_ttl + TRASH_PURGE_TTL_SECS - 1,
            PurgeOptions {
                execute: true,
                force: false,
            },
        );
        assert_eq!(early.purged_items, 0);
        assert_eq!(early.skipped_retention, 1);

        let mature = purge_trash(
            &fds.trash_dir,
            &fds.audit_file,
            after_ttl + TRASH_PURGE_TTL_SECS,
            PurgeOptions {
                execute: true,
                force: false,
            },
        );
        assert_eq!(mature.guard_abort_rc, None);
        assert_eq!(mature.purged_items, 1);
        assert!(!fds.trash_dir.join(format!("{after_ttl}_com.ghost.purgeable.tar.gz")).exists());
        let manifest_after = fs::read_to_string(fds.trash_dir.join("manifest.dat")).unwrap();
        assert!(!manifest_after.contains("com.ghost.purgeable"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_gdrive_backup_gate_aborts_rc_12_and_preserves_original() {
        let base = std::env::temp_dir().join(format!("tgc_backup_gate_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let cache_target = base.join("Library/Caches/com.ghost.preserved");
        fs::create_dir_all(&cache_target).unwrap();
        fs::write(cache_target.join("keep.dat"), b"do-not-lose").unwrap();

        let mut ledger = Ledger::default();
        ledger.reconcile(1000, &[(cache_target.clone(), "com.ghost.preserved".into(), 11)]);
        let owners = OwnerIndex::default();
        let fds = FileDescriptors::resolve(&base, None);
        let after_ttl = 1000 + DROP_TTL_SECS;

        // No GoogleDrive-* mount and no rclone_remote -> must abort RC=12 and keep original
        let report = sweep(
            &mut ledger,
            &owners,
            &base,
            &fds.trash_dir,
            &fds.audit_file,
            after_ttl,
            SweepOptions {
                execute: true,
                force: false,
                check_lsof: false,
                require_backup: true,
                rclone_remote: None,
            },
        );
        assert_eq!(report.guard_abort_rc, Some(RC_SEVERE));
        assert!(report.staged.is_empty());
        assert!(cache_target.join("keep.dat").exists(), "original must remain untouched");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn max_sweep_cap_circuit_breaker_returns_rc_12_without_force() {
        let base = std::env::temp_dir().join(format!("tgc_cap_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let mut ledger = Ledger::default();
        let mut items = Vec::new();
        for i in 0..=MAX_SWEEP_ITEMS {
            let p = base.join(format!("Library/Caches/com.ghost.app{i}"));
            fs::create_dir_all(&p).unwrap();
            items.push((p, format!("com.ghost.app{i}"), 64));
        }
        ledger.reconcile(1000, &items);

        let owners = OwnerIndex::default();
        let fds = FileDescriptors::resolve(&base, None);
        let after_ttl = 1000 + DROP_TTL_SECS;

        let report = sweep(
            &mut ledger,
            &owners,
            &base,
            &fds.trash_dir,
            &fds.audit_file,
            after_ttl,
            SweepOptions {
                execute: true,
                force: false,
                check_lsof: false,
                require_backup: false,
                rclone_remote: None,
            },
        );
        assert_eq!(report.guard_abort_rc, Some(RC_SEVERE));
        assert!(report.staged.is_empty());
        assert!(base.join("Library/Caches/com.ghost.app0").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn force_never_bypasses_30_day_ttl() {
        let base = std::env::temp_dir().join(format!("tgc_force_ttl_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let target = base.join("Library/Caches/com.ghost.young");
        fs::create_dir_all(&target).unwrap();
        let mut ledger = Ledger::default();
        ledger.reconcile(1000, &[(target.clone(), "com.ghost.young".into(), 64)]);

        let owners = OwnerIndex::default();
        let fds = FileDescriptors::resolve(&base, None);
        let opts = || SweepOptions {
            execute: true,
            force: true,
            check_lsof: false,
            require_backup: false,
            rclone_remote: None,
        };

        // One second short of 30 days: `--force --execute` must still refuse.
        let early = sweep(
            &mut ledger,
            &owners,
            &base,
            &fds.trash_dir,
            &fds.audit_file,
            1000 + DROP_TTL_SECS - 1,
            opts(),
        );
        assert!(early.staged.is_empty());
        assert_eq!(early.skipped_ttl.len(), 1);
        assert!(target.exists());

        // At exactly 30 days the item becomes eligible.
        let due = sweep(
            &mut ledger,
            &owners,
            &base,
            &fds.trash_dir,
            &fds.audit_file,
            1000 + DROP_TTL_SECS,
            opts(),
        );
        assert!(due.staged.len() == 1);
        assert!(!target.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn purge_trash_blocks_symlinked_trash_and_manifest_tmp_clobber_and_newline_names() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("tgc_sweeper_hardening_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        // 1. Symlinked trash_dir must abort with RC=12 and preserve files in symlink target
        let victim_dir = base.join("victim_dir");
        fs::create_dir_all(&victim_dir).unwrap();
        let victim_file = victim_dir.join("1000_important.tar.gz");
        fs::write(&victim_file, b"keep-me").unwrap();
        let symlink_trash = base.join("symlink_trash");
        symlink(&victim_dir, &symlink_trash).unwrap();

        let purge_report = purge_trash(
            &symlink_trash,
            &base.join("audit.log"),
            1000 + TRASH_PURGE_TTL_SECS,
            PurgeOptions {
                execute: true,
                force: false,
            },
        );
        assert_eq!(purge_report.guard_abort_rc, Some(RC_SEVERE));
        assert!(victim_file.exists(), "victim file must remain intact");

        // 2. Pre-planted symlink at manifest.dat.tmp must NOT be clobbered during purge_trash
        let real_trash = base.join("real_trash");
        fs::create_dir_all(&real_trash).unwrap();
        let old_arch = real_trash.join("1000_old.tar.gz");
        let keep_arch = real_trash.join("9999999999_keep.tar.gz");
        fs::write(&old_arch, b"old").unwrap();
        fs::write(&keep_arch, b"new").unwrap();
        fs::write(
            real_trash.join("manifest.dat"),
            "1000_old.tar.gz|/tmp/old\n9999999999_keep.tar.gz|/tmp/keep\n",
        )
        .unwrap();

        let clobber_target = base.join("do_not_clobber.txt");
        fs::write(&clobber_target, b"ORIGINAL_DATA").unwrap();
        symlink(&clobber_target, real_trash.join("manifest.dat.tmp")).unwrap();

        let report = purge_trash(
            &real_trash,
            &base.join("audit.log"),
            1000 + TRASH_PURGE_TTL_SECS,
            PurgeOptions {
                execute: true,
                force: false,
            },
        );
        assert_eq!(report.purged_items, 1);
        assert_eq!(fs::read_to_string(&clobber_target).unwrap(), "ORIGINAL_DATA");
        let updated_manifest = fs::read_to_string(real_trash.join("manifest.dat")).unwrap();
        assert!(!updated_manifest.contains("1000_old.tar.gz"));
        assert!(updated_manifest.contains("9999999999_keep.tar.gz"));

        // 3. Directory name containing newline must be rejected before manifest injection
        let nl_dir = base.join("Library/Caches/evil\n0_fake.tar.gz");
        fs::create_dir_all(&nl_dir).unwrap();
        let nl_res = step_4300_compact_and_drop(&nl_dir, &real_trash, &base, 2000, false, None);
        assert_eq!(nl_res, Err(RC_SEVERE));
        assert!(nl_dir.exists());

        let _ = fs::remove_dir_all(&base);
    }
}
