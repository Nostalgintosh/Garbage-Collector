//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-SWEEPER
//!   VERSION:      y2026.1 SV v0.00.2-alpha
//!   REMARKS:      ARCHIVE-BEFORE-PURGE (`.tar.gz` COMPACTION VIA NATIVE
//!                 `/usr/bin/tar`), RESTORE, TWO-TIER 7-DAY PURGE, LSOF
//!                 OPEN-HANDLE CHECKS, AND TGC-GUARD CIRCUIT BREAKERS.
//!
//! ENVIRONMENT DIVISION.
//!   INPUT-OUTPUT SECTION.
//!     FILE-CONTROL.
//!       SELECT TRASH-DIR   ASSIGN TO "~/.tgc_trash/<timestamp>/".
//!       SELECT MANIFEST-FD ASSIGN TO "~/.tgc_trash/<timestamp>/manifest.dat".
//!       SELECT AUDIT-FILE  ASSIGN TO "~/Library/Application Support/tgc/audit.log".
//!
//! DATA DIVISION (WORKING-STORAGE).
//!   01 WS-RETENTION.
//!      05 TRASH-PURGE-TTL     PIC 9(06) VALUE 604800.  (* 7 DAYS *)
//!   01 MANIFEST-RECORD.
//!      05 TRASHED-EPOCH       PIC 9(10).
//!      05 SIZE-BYTES          PIC 9(15).
//!      05 IDENTIFIER          PIC X(64).
//!      05 STAGED-NAME         PIC X(64).   (* <ts>_<name>.tar.gz *)
//!      05 ORIGINAL-PATH       PIC X(256).
//!
//! PROCEDURE DIVISION.
//!   1000-SWEEP-TO-TRASH (CALLS `guard::step_4100` + `guard::step_4200` + `step_4300_compact_and_drop`).
//!   2000-VERIFY-LEXICAL-BOUNDARY.
//!   3000-CHECK-OPEN-HANDLES.
//!   step_4300_compact_and_drop()
//!   4000-RESTORE-FROM-TRASH.
//!   5000-PURGE-EXPIRED-TRASH (CALLS `guard::step_4210_canonical_trash_lock`).
//!   6000-WRITE-AUDIT-RECORD.
//! ======================================================================

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::guard;
use crate::ledger::{Ledger, LedgerRecord};
use crate::roots::OwnerIndex;
use crate::scanner::{is_safelisted, SCAN_CATEGORIES};

/// Additional 7-day retention inside `~/.tgc_trash/` before permanent purge (`604_800` s).
pub const TRASH_PURGE_TTL_SECS: u64 = 7 * 24 * 3600;

const MANIFEST_HEADER: &str = "# TGC-TRASH-MANIFEST V1 FIXED-WIDTH";

#[derive(Clone, Copy, Debug)]
pub struct SweepOptions {
    pub execute: bool,
    pub force: bool,
    pub check_lsof: bool,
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
    pub trash_batch_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestRecord {
    pub trashed_epoch: u64, // PIC 9(10)
    pub size_bytes: u64,    // PIC 9(15)
    pub identifier: String, // PIC X(64)
    pub staged_name: String,
    pub original_path: PathBuf,
}

impl ManifestRecord {
    pub fn to_line(&self) -> String {
        format!(
            "{:010} {:015} {:<64} | {} | {}",
            self.trashed_epoch,
            self.size_bytes,
            escape_field(&self.identifier),
            escape_field(&self.staged_name),
            escape_field(&self.original_path.to_string_lossy()),
        )
    }

    pub fn from_line(line: &str) -> Option<Self> {
        let mut parts = line.splitn(3, " | ");
        let head = parts.next()?;
        let staged_raw = parts.next()?;
        let orig_raw = parts.next()?;

        if head.len() < 28 {
            return None;
        }
        let trashed_epoch = head[0..10].parse::<u64>().ok()?;
        let size_bytes = head[11..26].parse::<u64>().ok()?;
        let identifier = unescape_field(head[27..].trim_end());
        let staged_name = unescape_field(staged_raw);
        let original_path = PathBuf::from(unescape_field(orig_raw));

        Some(Self {
            trashed_epoch,
            size_bytes,
            identifier,
            staged_name,
            original_path,
        })
    }
}

#[derive(Debug)]
pub struct RestoreResult {
    pub restored_path: PathBuf,
    pub identifier: String,
    pub size_bytes: u64,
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

/// STEP 4300: COMPACT EXPIRED TARGET TO `.tar.gz` BEFORE REMOVAL
/// Uses native macOS `/usr/bin/tar` (zero external crates). Only deletes the
/// original path after the compressed archive succeeds.
pub fn step_4300_compact_and_drop(
    locked_target: &Path,
    batch_dir: &Path,
    timestamp: u64,
) -> Result<(String, u64), u8> {
    fs::create_dir_all(batch_dir).map_err(|_| guard::RC_SEVERE)?;

    let name = locked_target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("orphan");
    let parent_dir = locked_target.parent().ok_or(guard::RC_SEVERE)?;

    // Choose collision-free `<timestamp>_<name>.tar.gz` filename inside batch_dir
    let mut archive_name = format!("{timestamp}_{name}.tar.gz");
    let mut archive_path = batch_dir.join(&archive_name);
    if archive_path.exists() {
        let mut idx = 1u32;
        loop {
            let candidate = format!("{timestamp}_{name}-{idx}.tar.gz");
            let cand_path = batch_dir.join(&candidate);
            if !cand_path.exists() {
                archive_name = candidate;
                archive_path = cand_path;
                break;
            }
            idx += 1;
        }
    }

    // Compress using native macOS tar (-C preserves relative folder/file name cleanly)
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

    let archive_bytes = fs::metadata(&archive_path).map(|m| m.len()).unwrap_or(0);

    // Only delete original after archive succeeds
    if locked_target.is_dir() {
        fs::remove_dir_all(locked_target).map_err(|_| 8u8)?;
    } else {
        fs::remove_file(locked_target).map_err(|_| 8u8)?;
    }

    Ok((archive_name, archive_bytes))
}

/// 1000-SWEEP-TO-TRASH
/// Compacts expired dangling references into `.tar.gz` archives inside
/// `~/.tgc_trash/<timestamp>/` with `manifest.dat`, gated by `TGC-GUARD`.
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
        // 1. Check 30-hour TTL unless --force
        if !opts.force && !entry.is_expired(now) {
            report.skipped_ttl.push(entry);
            continue;
        }

        // 2. Lexical boundary & immutable safelist check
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

        // 3. Protected (`'static`) & ignore.dat check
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

        // 4. Re-verify active owners
        if let Some(name) = entry.path.file_name().and_then(|n| n.to_str()) {
            if owners.has_owner(name) {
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
        }

        if !entry.path.exists() {
            if opts.execute {
                stale_missing.push(entry.path.clone());
            }
            continue;
        }

        // 5. Open file handle check via `lsof` before touching disk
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

    // 6. TGC-GUARD STEP 4100: MAX SWEEP CAP (halts with RC=12 before any disk mutation)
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

    // 7. Dry-run preview (no files touched)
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

    // 8. Execute mode: lock with STEP 4200, then compact to `.tar.gz` via STEP 4300
    let batch_dir = trash_dir.join(format!("{now}"));
    let mut manifest_records: Vec<ManifestRecord> = Vec::new();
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

        // STEP 4300: COMPACT TO .tar.gz AND DROP ORIGINAL
        match step_4300_compact_and_drop(&locked_path, &batch_dir, now) {
            Ok((archive_name, archive_bytes)) => {
                report.trash_batch_dir = Some(batch_dir.clone());
                report.bytes_archived = report.bytes_archived.saturating_add(archive_bytes);
                manifest_records.push(ManifestRecord {
                    trashed_epoch: now,
                    size_bytes: live_bytes,
                    identifier: entry.identifier.clone(),
                    staged_name: archive_name.clone(),
                    original_path: entry.path.clone(),
                });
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
                log_audit(
                    audit_file,
                    now,
                    true,
                    "ERROR",
                    live_bytes,
                    &entry.path,
                    &msg,
                );
                report.errors.push((entry.path.clone(), msg));
            }
        }
    }

    if !manifest_records.is_empty() {
        let manifest_path = batch_dir.join("manifest.dat");
        if let Err(err) = write_manifest(&manifest_path, &manifest_records) {
            report.errors.push((
                manifest_path,
                format!("failed to write trash manifest.dat: {err}"),
            ));
        }
    }

    for p in moved_paths {
        ledger.quarantined.remove(&p);
    }

    report
}

/// 2000-VERIFY-LEXICAL-BOUNDARY
/// Verifies lexical depth (`~/Library/<category>/<entry>`) and built-in safelist.
/// Symlink & canonical jail enforcement runs via `guard::step_4200_canonical_path_lock()`.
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

fn write_manifest(path: &Path, records: &[ManifestRecord]) -> io::Result<()> {
    let tmp = path.with_extension("dat.tmp");
    let mut f = File::create(&tmp)?;
    writeln!(f, "{MANIFEST_HEADER}")?;
    for rec in records {
        writeln!(f, "{}", rec.to_line())?;
    }
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

fn read_manifest(path: &Path) -> io::Result<Vec<ManifestRecord>> {
    let content = fs::read_to_string(path)?;
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rec) = ManifestRecord::from_line(line) {
            out.push(rec);
        }
    }
    Ok(out)
}

/// 4000-RESTORE-FROM-TRASH
/// Extracts a compacted `.tar.gz` archive (or moves a legacy staged directory)
/// back to its exact original location and marks it `P` (Protected) in `ledger.dat`.
pub fn restore_from_trash(
    trash_dir: &Path,
    ledger: &mut Ledger,
    home: &Path,
    audit_file: &Path,
    query: &str,
    now: u64,
) -> Result<RestoreResult, String> {
    if !trash_dir.exists() {
        return Err(format!("trash directory `{}` does not exist", trash_dir.display()));
    }

    let expanded_query = if let Some(rest) = query.strip_prefix("~/") {
        home.join(rest).to_string_lossy().into_owned()
    } else {
        query.to_string()
    };
    let q_lower = expanded_query.to_ascii_lowercase();

    let mut batches: Vec<PathBuf> = fs::read_dir(trash_dir)
        .map_err(|e| format!("failed to read trash dir: {e}"))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    batches.sort();
    batches.reverse();

    for batch_dir in batches {
        let manifest_path = batch_dir.join("manifest.dat");
        if !manifest_path.exists() {
            continue;
        }
        let Ok(mut records) = read_manifest(&manifest_path) else {
            continue;
        };

        let found_idx = records.iter().position(|rec| {
            let orig_lower = rec.original_path.to_string_lossy().to_ascii_lowercase();
            let id_lower = rec.identifier.to_ascii_lowercase();
            let staged_lower = rec.staged_name.to_ascii_lowercase();
            orig_lower == q_lower
                || id_lower == q_lower
                || staged_lower == q_lower
                || orig_lower.ends_with(&format!("/{q_lower}"))
        });

        let Some(idx) = found_idx else {
            continue;
        };

        let rec = records.remove(idx);
        let staged_path = batch_dir.join(&rec.staged_name);
        if !staged_path.exists() {
            return Err(format!(
                "staged item `{}` is missing from {}",
                rec.staged_name,
                batch_dir.display()
            ));
        }

        if rec.original_path.exists() {
            return Err(format!(
                "refusing to overwrite existing path `{}`",
                rec.original_path.display()
            ));
        }

        let parent = rec
            .original_path
            .parent()
            .ok_or_else(|| "original path has no parent directory".to_string())?;
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to recreate parent directory: {e}"))?;

        if rec.staged_name.ends_with(".tar.gz") {
            let status = Command::new("/usr/bin/tar")
                .args(["-xzf"])
                .arg(&staged_path)
                .arg("-C")
                .arg(parent)
                .status()
                .map_err(|e| format!("failed to invoke /usr/bin/tar for restore: {e}"))?;

            if !status.success() || !rec.original_path.exists() {
                return Err(format!(
                    "failed to extract archive `{}` back to `{}`",
                    staged_path.display(),
                    rec.original_path.display()
                ));
            }
            let _ = fs::remove_file(&staged_path);
        } else {
            fs::rename(&staged_path, &rec.original_path)
                .map_err(|e| format!("failed to move item back to original path: {e}"))?;
        }

        if records.is_empty() {
            let _ = fs::remove_file(&manifest_path);
            let _ = fs::remove_dir(&batch_dir);
        } else {
            let _ = write_manifest(&manifest_path, &records);
        }

        ledger.protect(
            rec.original_path.to_string_lossy().into_owned(),
            now,
            home,
        );

        log_audit(
            audit_file,
            now,
            true,
            "RESTORED",
            rec.size_bytes,
            &rec.original_path,
            "extracted-and-protected",
        );

        return Ok(RestoreResult {
            restored_path: rec.original_path,
            identifier: rec.identifier,
            size_bytes: rec.size_bytes,
        });
    }

    Err(format!(
        "no matching item found for `{query}` in {}",
        trash_dir.display()
    ))
}

/// 5000-PURGE-EXPIRED-TRASH
/// Permanently deletes `~/.tgc_trash/<timestamp>/` batches older than 7 days (`604_800` s),
/// protected by `guard::step_4210_canonical_trash_lock`.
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

    if !trash_dir.exists() {
        return report;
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

    for entry in entries.flatten() {
        let batch_dir = entry.path();
        let Ok(meta) = fs::symlink_metadata(&batch_dir) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }

        let batch_epoch = batch_dir
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let age = now.saturating_sub(batch_epoch);
        if !opts.force && age < TRASH_PURGE_TTL_SECS {
            report.skipped_retention += 1;
            continue;
        }

        let manifest_path = batch_dir.join("manifest.dat");
        let records = read_manifest(&manifest_path).unwrap_or_default();
        let batch_bytes = guard::dir_size_bytes(&batch_dir);
        let item_count = records.len().max(1);

        if !opts.execute {
            log_audit(
                audit_file,
                now,
                false,
                "WOULD_PURGE",
                batch_bytes,
                &batch_dir,
                "dry-run",
            );
            report.purged_items += item_count;
            report.bytes_freed = report.bytes_freed.saturating_add(batch_bytes);
            continue;
        }

        let locked_batch = match guard::step_4210_canonical_trash_lock(&batch_dir, trash_dir) {
            Ok(p) => p,
            Err(rc) => {
                report.guard_abort_rc = Some(rc);
                break;
            }
        };

        match fs::remove_dir_all(&locked_batch) {
            Ok(()) => {
                log_audit(
                    audit_file,
                    now,
                    true,
                    "PURGED",
                    batch_bytes,
                    &locked_batch,
                    "7-day-trash-purged",
                );
                report.purged_items += item_count;
                report.bytes_freed = report.bytes_freed.saturating_add(batch_bytes);
            }
            Err(err) => {
                let msg = format!("failed to purge trash batch: {err}");
                log_audit(audit_file, now, true, "ERROR", batch_bytes, &locked_batch, &msg);
                report.errors.push((locked_batch, msg));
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
    if let Some(parent) = audit_file.parent() {
        if fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(audit_file) {
        let mode = if execute { "EXECUTE" } else { "DRY_RUN" };
        let _ = writeln!(
            file,
            "{now}\t{mode}\t{action}\t{size_bytes}\t{}\t{detail}",
            path.display()
        );
    }
}

fn escape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '|' => out.push_str("\\p"),
            other => out.push(other),
        }
    }
    out
}

fn unescape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('p') => out.push('|'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::{MAX_SWEEP_ITEMS, RC_SEVERE};
    use crate::ledger::{FileDescriptors, DROP_TTL_SECS};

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
    fn sweep_compacts_to_tar_gz_restores_and_purges_after_7_days() {
        let base = std::env::temp_dir().join(format!("tgc_compact_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let cache_target = base.join("Library/Caches/com.ghost.expired");
        fs::create_dir_all(&cache_target).unwrap();
        // Highly compressible log/plist payload
        let payload = "INFO: cached orphan log entry\n".repeat(400);
        fs::write(cache_target.join("debug.log"), &payload).unwrap();

        let mut ledger = Ledger::default();
        ledger.reconcile(
            1000,
            &[(cache_target.clone(), "com.ghost.expired".into(), payload.len() as u64)],
        );
        let owners = OwnerIndex::default();
        let fds = FileDescriptors::resolve(&base, None);
        let after_ttl = 1000 + DROP_TTL_SECS;

        // 1. Dry-run never mutates files
        let dry = sweep(
            &mut ledger,
            &owners,
            &base,
            &fds.trash_dir,
            &fds.audit_file,
            after_ttl,
            SweepOptions {
                execute: false,
                force: false,
                check_lsof: false,
            },
        );
        assert!(dry.dry_run);
        assert_eq!(dry.guard_abort_rc, None);
        assert_eq!(dry.staged.len(), 1);
        assert!(cache_target.exists());

        // 2. Execute compacts into `<ts>_com.ghost.expired.tar.gz` and removes original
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
            },
        );
        assert_eq!(exec.guard_abort_rc, None);
        assert_eq!(exec.staged.len(), 1);
        assert!(!cache_target.exists(), "original should be deleted after compaction");
        assert!(exec.bytes_archived > 0 && exec.bytes_archived < payload.len() as u64);
        let archive_file = fds
            .trash_dir
            .join(format!("{after_ttl}/{after_ttl}_com.ghost.expired.tar.gz"));
        assert!(archive_file.exists(), "tar.gz archive must exist");
        assert!(fds.trash_dir.join(format!("{after_ttl}/manifest.dat")).exists());
        assert!(ledger.quarantined.is_empty());

        // 3. Restore extracts `.tar.gz` back to original path AND marks it `P` (Protected)
        let restored = restore_from_trash(
            &fds.trash_dir,
            &mut ledger,
            &base,
            &fds.audit_file,
            "com.ghost.expired",
            after_ttl + 60,
        )
        .unwrap();
        assert_eq!(restored.restored_path, cache_target);
        let restored_text = fs::read_to_string(cache_target.join("debug.log")).unwrap();
        assert_eq!(restored_text, payload);
        assert!(ledger.is_protected(&cache_target, "com.ghost.expired", &base));

        // 4. Test two-tier 7-day purge on a second compacted item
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
        assert!(!fds.trash_dir.join(format!("{after_ttl}")).exists());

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
            },
        );
        assert_eq!(report.guard_abort_rc, Some(RC_SEVERE));
        assert!(report.staged.is_empty(), "cap abort must stage 0 files");
        assert!(base.join("Library/Caches/com.ghost.app0").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
