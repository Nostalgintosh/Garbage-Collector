//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-SWEEPER
//!   VERSION:      y2026.1 SV v0.00.1 (0.1.0)
//!   REMARKS:      ATOMIC STAGING/DELETION & AUDIT LOGGING (`FD AUDIT-FILE`).
//!
//! ENVIRONMENT DIVISION.
//!   INPUT-OUTPUT SECTION.
//!     FILE-CONTROL.
//!       SELECT STAGING-DIR ASSIGN TO "~/Library/Application Support/tgc/staging".
//!       SELECT AUDIT-FILE  ASSIGN TO "~/Library/Application Support/tgc/audit.log".
//!
//! DATA DIVISION.
//!   WORKING-STORAGE SECTION.
//!     01 WS-SWEEP-OPTIONS  (EXECUTE, FORCE).
//!     01 WS-SWEEP-REPORT   (DROPPED, SKIPPED-TTL, SKIPPED-SAFETY, ERRORS).
//!
//! PROCEDURE DIVISION.
//!   1000-SWEEP-QUARANTINE.
//!   2000-VERIFY-SAFE-TARGET.
//!   3000-STAGE-AND-DELETE.
//!   4000-WRITE-AUDIT-RECORD.
//! ======================================================================

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use crate::ledger::{Ledger, LedgerRecord};
use crate::roots::OwnerIndex;
use crate::scanner::{is_safelisted, SCAN_CATEGORIES};

#[derive(Clone, Copy, Debug)]
pub struct SweepOptions {
    pub execute: bool,
    pub force: bool,
}

#[derive(Default, Debug)]
pub struct SweepReport {
    pub dry_run: bool,
    pub dropped: Vec<LedgerRecord>,
    pub skipped_ttl: Vec<LedgerRecord>,
    pub skipped_safety: Vec<(LedgerRecord, String)>,
    pub errors: Vec<(PathBuf, String)>,
    pub bytes_reclaimed: u64,
}

/// 1000-SWEEP-QUARANTINE
pub fn sweep(
    ledger: &mut Ledger,
    owners: &OwnerIndex,
    home: &Path,
    audit_file: &Path,
    now: u64,
    opts: SweepOptions,
) -> SweepReport {
    let mut report = SweepReport {
        dry_run: !opts.execute,
        ..SweepReport::default()
    };

    let entries: Vec<LedgerRecord> = ledger.quarantined.values().cloned().collect();
    let staging_root = home
        .join("Library")
        .join("Application Support")
        .join("tgc")
        .join("staging")
        .join(format!("sweep-{now}"));

    let mut staging_created = false;
    let mut dropped_paths: Vec<PathBuf> = Vec::new();

    for entry in entries {
        // 1. Check 30-hour TTL unless --force
        if !opts.force && !entry.is_expired(now) {
            report.skipped_ttl.push(entry);
            continue;
        }

        // 2. Re-verify all safety invariants before touching disk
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
                dropped_paths.push(entry.path.clone());
            }
            continue;
        }

        // 3. Dry-run mode: never mutate target files
        if !opts.execute {
            log_audit(
                audit_file,
                now,
                false,
                "WOULD_DROP",
                entry.size_bytes,
                &entry.path,
                "dry-run",
            );
            report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(entry.size_bytes);
            report.dropped.push(entry);
            continue;
        }

        // 4. Execute mode: atomic stage via rename, then delete staged copy
        if !staging_created {
            if let Err(err) = fs::create_dir_all(&staging_root) {
                let msg = format!("failed to create staging directory: {err}");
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
            staging_created = true;
        }

        match stage_and_delete(&entry.path, &staging_root) {
            Ok(()) => {
                log_audit(
                    audit_file,
                    now,
                    true,
                    "DROPPED",
                    entry.size_bytes,
                    &entry.path,
                    "staged-and-removed",
                );
                report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(entry.size_bytes);
                dropped_paths.push(entry.path.clone());
                report.dropped.push(entry);
            }
            Err(err) => {
                let msg = format!("failed to drop: {err}");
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

    for p in dropped_paths {
        ledger.quarantined.remove(&p);
    }

    if staging_created {
        let _ = fs::remove_dir(&staging_root);
    }

    report
}

/// 2000-VERIFY-SAFE-TARGET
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
            return Err("refusing to drop symbolic link".to_string());
        }
    }

    Ok(())
}

/// 3000-STAGE-AND-DELETE
fn stage_and_delete(target: &Path, staging_root: &Path) -> io::Result<()> {
    let file_name = target
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing file name"))?;
    let mut staged = staging_root.join(file_name);

    if staged.exists() {
        let mut idx = 1u32;
        loop {
            let candidate = staging_root.join(format!("{}-{idx}", file_name.to_string_lossy()));
            if !candidate.exists() {
                staged = candidate;
                break;
            }
            idx += 1;
        }
    }

    fs::rename(target, &staged)?;

    let meta = fs::symlink_metadata(&staged)?;
    if meta.is_dir() {
        fs::remove_dir_all(&staged)?;
    } else {
        fs::remove_file(&staged)?;
    }

    Ok(())
}

/// 4000-WRITE-AUDIT-RECORD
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{FileDescriptors, DROP_TTL_SECS};

    #[test]
    fn verify_safe_target_blocks_unsafe_paths() {
        let home = PathBuf::from("/Users/tester");
        assert!(verify_safe_target(&home.join("Library"), &home).is_err());
        assert!(verify_safe_target(&home.join("Library/Caches"), &home).is_err());
        assert!(
            verify_safe_target(&home.join("Library/Keychains/login.keychain-db"), &home).is_err()
        );
        assert!(verify_safe_target(&home.join("Library/Caches/com.apple.Safari"), &home).is_err());
        assert!(verify_safe_target(&home.join("Desktop/important"), &home).is_err());
        assert!(verify_safe_target(&home.join("Library/Caches/com.deleted.app"), &home).is_ok());
    }

    #[test]
    fn dry_run_never_deletes_and_execute_drops_expired() {
        let base = std::env::temp_dir().join(format!("tgc_sweep_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let cache_target = base.join("Library/Caches/com.ghost.expired");
        fs::create_dir_all(&cache_target).unwrap();
        fs::write(cache_target.join("blob.bin"), vec![0u8; 256]).unwrap();

        let mut ledger = Ledger::default();
        ledger.reconcile(
            1000,
            &[(cache_target.clone(), "com.ghost.expired".into(), 256)],
        );
        let owners = OwnerIndex::default();
        let fds = FileDescriptors::resolve(&base, None);

        let after_ttl = 1000 + DROP_TTL_SECS;
        let dry = sweep(
            &mut ledger,
            &owners,
            &base,
            &fds.audit_file,
            after_ttl,
            SweepOptions {
                execute: false,
                force: false,
            },
        );
        assert!(dry.dry_run);
        assert_eq!(dry.dropped.len(), 1);
        assert!(cache_target.exists(), "dry-run must never delete files");
        assert_eq!(ledger.quarantined.len(), 1);

        let exec = sweep(
            &mut ledger,
            &owners,
            &base,
            &fds.audit_file,
            after_ttl,
            SweepOptions {
                execute: true,
                force: false,
            },
        );
        assert!(!exec.dry_run);
        assert_eq!(exec.dropped.len(), 1);
        assert!(!cache_target.exists(), "execute should drop expired target");
        assert!(ledger.quarantined.is_empty());

        let _ = fs::remove_dir_all(&base);
    }
}
