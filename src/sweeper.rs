//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-SWEEPER
//!   VERSION:      y2026.1 SV v0.00.1-alpha
//!   REMARKS:      REVERSIBLE TRASH STAGING (`~/.tgc_trash`), RESTORE,
//!                 TWO-TIER 7-DAY PURGE, LSOF OPEN-HANDLE CHECKS,
//!                 MAX SWEEP CIRCUIT BREAKERS, AND CANONICAL PATH LOCK.
//!
//! ENVIRONMENT DIVISION.
//!   INPUT-OUTPUT SECTION.
//!     FILE-CONTROL.
//!       SELECT TRASH-DIR   ASSIGN TO "~/.tgc_trash/<timestamp>/".
//!       SELECT MANIFEST-FD ASSIGN TO "~/.tgc_trash/<timestamp>/manifest.dat".
//!       SELECT AUDIT-FILE  ASSIGN TO "~/Library/Application Support/tgc/audit.log".
//!
//! DATA DIVISION (WORKING-STORAGE).
//!   01 WS-SAFETY-CAPS.
//!      05 MAX-SWEEP-ITEMS     PIC 9(02) VALUE 15.
//!      05 MAX-SWEEP-BYTES     PIC 9(10) VALUE 2147483648.  (* 2 GiB *)
//!      05 TRASH-PURGE-TTL     PIC 9(06) VALUE 604800.      (* 7 DAYS *)
//!   01 MANIFEST-RECORD.
//!      05 TRASHED-EPOCH       PIC 9(10).
//!      05 SIZE-BYTES          PIC 9(15).
//!      05 IDENTIFIER          PIC X(64).
//!      05 STAGED-NAME         PIC X(64).
//!      05 ORIGINAL-PATH       PIC X(256).
//!
//! PROCEDURE DIVISION.
//!   1000-SWEEP-TO-TRASH.
//!   2000-VERIFY-CANONICAL-LOCK.
//!   3000-CHECK-OPEN-HANDLES.
//!   4000-RESTORE-FROM-TRASH.
//!   5000-PURGE-EXPIRED-TRASH.
//!   6000-WRITE-AUDIT-RECORD.
//! ======================================================================

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::ledger::{Ledger, LedgerRecord};
use crate::roots::OwnerIndex;
use crate::scanner::{is_safelisted, SCAN_CATEGORIES};

/// Max items allowed per single sweep without `--force`.
pub const MAX_SWEEP_ITEMS: usize = 15;
/// Max bytes allowed per single sweep without `--force` (2 GiB).
pub const MAX_SWEEP_BYTES: u64 = 2 * 1024 * 1024 * 1024;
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SweepCapExceeded {
    pub item_count: usize,
    pub total_bytes: u64,
}

#[derive(Default, Debug)]
pub struct SweepReport {
    pub dry_run: bool,
    pub staged: Vec<LedgerRecord>,
    pub skipped_ttl: Vec<LedgerRecord>,
    pub skipped_in_use: Vec<LedgerRecord>,
    pub skipped_safety: Vec<(LedgerRecord, String)>,
    pub cap_exceeded: Option<SweepCapExceeded>,
    pub errors: Vec<(PathBuf, String)>,
    pub bytes_reclaimed: u64,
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
    pub errors: Vec<(PathBuf, String)>,
}

/// 1000-SWEEP-TO-TRASH
/// Moves expired dangling references into reversible `~/.tgc_trash/<timestamp>/`
/// with a `manifest.dat` record instead of calling `rm -rf`.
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

        // 2. Canonical Path Lock + lexical boundary + safelist verification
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

    // 6. Circuit Breaker: Max Sweep Cap (15 items OR 2 GiB unless --force)
    let eligible_count = eligible.len();
    let eligible_bytes: u64 = eligible
        .iter()
        .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));

    if !opts.force && (eligible_count > MAX_SWEEP_ITEMS || eligible_bytes > MAX_SWEEP_BYTES) {
        report.cap_exceeded = Some(SweepCapExceeded {
            item_count: eligible_count,
            total_bytes: eligible_bytes,
        });
        if opts.execute {
            log_audit(
                audit_file,
                now,
                true,
                "CAP_ABORT",
                eligible_bytes,
                trash_dir,
                &format!(
                    "sweep cap exceeded ({eligible_count} items / {eligible_bytes} bytes; max {MAX_SWEEP_ITEMS} items / {MAX_SWEEP_BYTES} bytes)"
                ),
            );
            return report;
        }
    }

    // 7. Dry-run preview
    if !opts.execute {
        for entry in eligible {
            log_audit(
                audit_file,
                now,
                false,
                "WOULD_TRASH",
                entry.size_bytes,
                &entry.path,
                "dry-run",
            );
            report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(entry.size_bytes);
            report.staged.push(entry);
        }
        return report;
    }

    // 8. Execute mode: reversible move to `~/.tgc_trash/<timestamp>/` + `manifest.dat`
    let batch_dir = trash_dir.join(format!("{now}"));
    let mut batch_created = false;
    let mut manifest_records: Vec<ManifestRecord> = Vec::new();
    let mut moved_paths: Vec<PathBuf> = stale_missing;

    for entry in eligible {
        if !batch_created {
            if let Err(err) = fs::create_dir_all(&batch_dir) {
                let msg = format!("failed to create trash batch dir: {err}");
                log_audit(
                    audit_file,
                    now,
                    true,
                    "ERROR",
                    entry.size_bytes,
                    &entry.path,
                    &msg,
                );
                report.errors.push((entry.path.clone(), msg));
                continue;
            }
            batch_created = true;
            report.trash_batch_dir = Some(batch_dir.clone());
        }

        match move_to_trash(&entry.path, &batch_dir) {
            Ok(staged_name) => {
                manifest_records.push(ManifestRecord {
                    trashed_epoch: now,
                    size_bytes: entry.size_bytes,
                    identifier: entry.identifier.clone(),
                    staged_name,
                    original_path: entry.path.clone(),
                });
                log_audit(
                    audit_file,
                    now,
                    true,
                    "TRASHED",
                    entry.size_bytes,
                    &entry.path,
                    &format!("staged in {}", batch_dir.display()),
                );
                report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(entry.size_bytes);
                moved_paths.push(entry.path.clone());
                report.staged.push(entry);
            }
            Err(err) => {
                let msg = format!("failed to stage into trash: {err}");
                log_audit(
                    audit_file,
                    now,
                    true,
                    "ERROR",
                    entry.size_bytes,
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

/// 2000-VERIFY-CANONICAL-LOCK
/// Verifies lexical boundary, rejects symlinks, and resolves `std::fs::canonicalize`
/// to assert the real target strictly resides inside `$HOME/Library/<category>/<entry>`.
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

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err("canonical lock: refusing to touch symbolic link".to_string());
        }

        // Canonical Path Lock: resolve symlinks in parent chain and assert target
        // stays strictly inside canonicalized `$HOME/Library/`.
        let canon_lib = fs::canonicalize(&library_root)
            .map_err(|e| format!("canonical lock failed on ~/Library: {e}"))?;
        let canon_target = fs::canonicalize(path)
            .map_err(|e| format!("canonical lock failed on target: {e}"))?;

        if !canon_target.starts_with(&canon_lib) {
            return Err("canonical lock violation: resolved path escapes ~/Library/".to_string());
        }
        let canon_rel = canon_target
            .strip_prefix(&canon_lib)
            .map_err(|_| "canonical lock violation: strip_prefix failed".to_string())?;
        if canon_rel.components().count() != 2 {
            return Err("canonical lock violation: resolved depth != 2 inside ~/Library/".to_string());
        }
    }

    Ok(())
}

/// Canonical Path Lock for permanent deletion inside `~/.tgc_trash/`.
fn verify_safe_trash_target(path: &Path, trash_dir: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect trash entry: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("canonical lock: refusing to purge symbolic link".to_string());
    }
    let canon_trash = fs::canonicalize(trash_dir)
        .map_err(|e| format!("canonical lock failed on trash dir: {e}"))?;
    let canon_target = fs::canonicalize(path)
        .map_err(|e| format!("canonical lock failed on trash entry: {e}"))?;

    if !canon_target.starts_with(&canon_trash) || canon_target == canon_trash {
        return Err("canonical lock violation: target escapes ~/.tgc_trash/".to_string());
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

/// Moves a target into `~/.tgc_trash/<timestamp>/<staged_name>` atomically.
fn move_to_trash(target: &Path, batch_dir: &Path) -> io::Result<String> {
    let file_name = target
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing file name"))?;
    let base_name = file_name.to_string_lossy().into_owned();
    let mut staged_name = base_name.clone();
    let mut dest = batch_dir.join(&staged_name);

    if dest.exists() {
        let mut idx = 1u32;
        loop {
            let candidate = format!("{base_name}-{idx}");
            let cand_path = batch_dir.join(&candidate);
            if !cand_path.exists() {
                staged_name = candidate;
                dest = cand_path;
                break;
            }
            idx += 1;
        }
    }

    fs::rename(target, &dest)?;
    Ok(staged_name)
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
/// Moves a trashed item from `~/.tgc_trash/<timestamp>/` back to its exact original
/// location and automatically marks it `P` (Protected / `'static`) in `ledger.dat`.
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

    // Sort timestamp batches descending (most recent first)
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

        if let Some(parent) = rec.original_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to recreate parent directory: {e}"))?;
        }

        fs::rename(&staged_path, &rec.original_path)
            .map_err(|e| format!("failed to move item back to original path: {e}"))?;

        // Update or clean up manifest.dat and empty batch dir
        if records.is_empty() {
            let _ = fs::remove_file(&manifest_path);
            let _ = fs::remove_dir(&batch_dir);
        } else {
            let _ = write_manifest(&manifest_path, &records);
        }

        // Automatically mark restored path as `P` (Protected) in ledger.dat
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
            "restored-and-protected",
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
/// Two-tier purge: permanently removes `~/.tgc_trash/<timestamp>/` batches older than
/// 7 days (`604_800` s), or immediately when `--force` is passed.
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
        let batch_bytes: u64 = records
            .iter()
            .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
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

        // Canonical Path Lock before calling remove_dir_all
        if let Err(reason) = verify_safe_trash_target(&batch_dir, trash_dir) {
            report.errors.push((batch_dir, reason));
            continue;
        }

        match fs::remove_dir_all(&batch_dir) {
            Ok(()) => {
                log_audit(
                    audit_file,
                    now,
                    true,
                    "PURGED",
                    batch_bytes,
                    &batch_dir,
                    "7-day-trash-purged",
                );
                report.purged_items += item_count;
                report.bytes_freed = report.bytes_freed.saturating_add(batch_bytes);
            }
            Err(err) => {
                let msg = format!("failed to purge trash batch: {err}");
                log_audit(audit_file, now, true, "ERROR", batch_bytes, &batch_dir, &msg);
                report.errors.push((batch_dir, msg));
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
    fn sweep_stages_to_trash_restores_as_protected_and_purges_after_7_days() {
        let base = std::env::temp_dir().join(format!("tgc_trash_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let cache_target = base.join("Library/Caches/com.ghost.expired");
        fs::create_dir_all(&cache_target).unwrap();
        fs::write(cache_target.join("blob.bin"), vec![42u8; 256]).unwrap();

        let mut ledger = Ledger::default();
        ledger.reconcile(
            1000,
            &[(cache_target.clone(), "com.ghost.expired".into(), 256)],
        );
        let owners = OwnerIndex::default();
        let fds = FileDescriptors::resolve(&base, None);
        let after_ttl = 1000 + DROP_TTL_SECS;

        // 1. Dry-run never moves files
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
        assert_eq!(dry.staged.len(), 1);
        assert!(cache_target.exists());

        // 2. Execute stages reversibly into ~/.tgc_trash/<timestamp>/ + manifest.dat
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
        assert_eq!(exec.staged.len(), 1);
        assert!(!cache_target.exists());
        assert!(fds.trash_dir.join(format!("{after_ttl}/manifest.dat")).exists());
        assert!(ledger.quarantined.is_empty());

        // 3. Restore moves it back AND marks it `P` (Protected)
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
        assert!(cache_target.join("blob.bin").exists());
        assert!(ledger.is_protected(&cache_target, "com.ghost.expired", &base));

        // 4. Test two-tier 7-day purge on a second item
        let second = base.join("Library/Caches/com.ghost.purgeable");
        fs::create_dir_all(&second).unwrap();
        ledger.unprotect("com.ghost.purgeable");
        ledger.reconcile(1000, &[(second.clone(), "com.ghost.purgeable".into(), 128)]);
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

        // Before 7 days -> skipped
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

        // At 7 days -> permanently purged
        let mature = purge_trash(
            &fds.trash_dir,
            &fds.audit_file,
            after_ttl + TRASH_PURGE_TTL_SECS,
            PurgeOptions {
                execute: true,
                force: false,
            },
        );
        assert_eq!(mature.purged_items, 1);
        assert!(!fds.trash_dir.join(format!("{after_ttl}")).exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn max_sweep_cap_circuit_breaker_aborts_without_force() {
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
        assert!(report.cap_exceeded.is_some());
        assert!(report.staged.is_empty(), "cap abort must stage 0 files");
        assert!(base.join("Library/Caches/com.ghost.app0").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
