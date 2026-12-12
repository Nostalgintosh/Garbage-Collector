//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-SWEEPER
//!   VERSION:      y2026.9 SV v1.0.0-rc.2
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
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::backup;
use crate::guard;
use crate::ledger::{parse_ascii_u64, write_atomic_checked, Ledger, LedgerRecord};
use crate::recovery::{private_dir, private_new_file, Recovery};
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

/// Sanitizes an entry basename for use inside `<timestamp>_<name>.tar.gz`
/// so the archive filename never contains manifest delimiters (`|`), path
/// separators, or control characters while remaining human-readable.
fn sanitize_archive_component(name: &str) -> String {
    let sanitized: String = name
        .chars()
        .map(|ch| match ch {
            '|' | '/' | '\\' | '\0' => '_',
            c if c.is_control() => '_',
            other => other,
        })
        .collect();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "orphan".to_string()
    } else {
        sanitized
    }
}

/// Snapshot a legacy whole-cache sweep target. The same tree must still be present
/// after tar and after backup. Never traverse into other filesystems or past protection rules.
fn legacy_tree(
    target: &Path,
    home: &Path,
    protected: impl Fn(&Path, &str) -> bool,
) -> io::Result<std::collections::BTreeMap<PathBuf, String>> {
    let home = fs::canonicalize(home)?;
    verify_safe_target(target, &home).map_err(io::Error::other)?;
    let home_meta = fs::metadata(&home)?;
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let mut snapshot = std::collections::BTreeMap::new();
    let mut pending = vec![target.to_owned()];
    while let Some(path) = pending.pop() {
        let meta = fs::symlink_metadata(&path)?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.chars().any(char::is_control))
            .ok_or_else(|| io::Error::other("cache entry name cannot be recorded"))?;
        if protected(&path, name) {
            return Err(io::Error::other(format!(
                "protected item in cache tree: {path:?}"
            )));
        }
        #[cfg(unix)]
        if meta.dev() != home_meta.dev() || meta.uid() != home_meta.uid() {
            return Err(io::Error::other(
                "cache entry crosses a filesystem or ownership boundary",
            ));
        }
        #[cfg(not(unix))]
        let _ = &home_meta;
        if !meta.is_symlink() && fs::canonicalize(&path)? != path {
            return Err(io::Error::other("cache path changed during traversal"));
        }
        if meta.is_dir() {
            for child in fs::read_dir(&path)? {
                pending.push(child?.path());
            }
        } else if !meta.is_file() && !meta.is_symlink() {
            return Err(io::Error::other("cache tree contains a non-regular entry"));
        }
        let identity = format!(
            "{:?} {:?} {}",
            meta.file_type(),
            meta.modified()?,
            meta.len()
        );
        #[cfg(unix)]
        let identity = format!(
            "{identity} {} {} {} {} {}",
            meta.dev(),
            meta.ino(),
            meta.mode(),
            meta.ctime(),
            meta.ctime_nsec()
        );
        snapshot.insert(path, identity);
    }
    Ok(snapshot)
}

#[cfg(all(test, target_os = "macos"))]
pub fn step_4300_compact_and_drop(
    target: &Path,
    trash: &Path,
    home: &Path,
    now: u64,
    require_backup: bool,
    remote: Option<&str>,
) -> Result<(String, u64), u8> {
    let locked = guard::step_4200_canonical_path_lock(target, home)?;
    archive_and_drop(
        ArchiveSource::Tree(&locked),
        trash,
        home,
        now,
        require_backup,
        remote,
        || Ok(()),
    )
}

pub enum ArchiveSource<'a> {
    Tree(&'a Path),
    #[cfg(target_os = "macos")]
    File(&'a Path),
}

/// Archive and verify recovery before granting the caller permission to remove its source.
pub fn archive_and_drop(
    source: ArchiveSource<'_>,
    trash_dir: &Path,
    home: &Path,
    timestamp: u64,
    require_backup: bool,
    rclone_remote: Option<&str>,
    recheck_source: impl Fn() -> io::Result<()>,
) -> Result<(String, u64), u8> {
    let (target, file_only) = match source {
        ArchiveSource::Tree(path) => (path, false),
        #[cfg(target_os = "macos")]
        ArchiveSource::File(path) => (path, true),
    };
    let result = (|| -> io::Result<_> {
        let canonical_home = fs::canonicalize(home)?;
        let relative = target
            .strip_prefix(home)
            .or_else(|_| target.strip_prefix(&canonical_home))
            .map_err(|_| io::Error::other("source is outside home"))?;
        let canonical_target = canonical_home.join(relative);
        if fs::canonicalize(target)? != canonical_target || !relative.starts_with("Library/Caches")
        {
            return Err(io::Error::other(
                "source is linked or outside Library/Caches",
            ));
        }
        let home = canonical_home;
        let target = canonical_target;
        recheck_source()?;
        if relative
            .to_str()
            .is_none_or(|path| path.chars().any(char::is_control))
        {
            return Err(io::Error::other(
                "source path cannot be recorded losslessly",
            ));
        }
        let name = target
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::other("source name cannot be recorded losslessly"))?;
        let remote = if require_backup {
            Some(backup::require_drive(&home, rclone_remote)?)
        } else {
            None
        };
        match private_dir(trash_dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
        if !fs::symlink_metadata(trash_dir)?.file_type().is_dir() {
            return Err(io::Error::other("trash must be a real directory"));
        }
        let trash_dir = fs::canonicalize(trash_dir)?;
        let manifest_path = trash_dir.join("manifest.dat");
        let manifest = match crate::recovery::regular_file(&manifest_path) {
            Ok(_) => true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => return Err(err),
        };

        // Random suffix keeps archives from different hosts distinct on the same remote.
        let mut random = [0u8; 12];
        fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        let nonce: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let mut stem = sanitize_archive_component(name);
        while stem.len() > 160 {
            stem.pop();
        }
        let archive_name = format!("{timestamp}_{stem}-{nonce}.tar.gz");
        let archive = trash_dir.join(&archive_name);
        let partial = trash_dir.join(format!(".{archive_name}.partial"));
        let output = private_new_file(&partial)?;
        let packed = (|| {
            let parent = target
                .parent()
                .ok_or_else(|| io::Error::other("missing source parent"))?;
            let mut tar = Command::new("/usr/bin/tar");
            tar.arg("--one-file-system");
            if file_only {
                tar.arg("--no-recursion");
            }
            if file_only {
                #[cfg(target_os = "macos")]
                set_tar_parent(&mut tar, parent)?;
            } else {
                tar.arg("-C").arg(parent);
            }
            let status = tar
                .args(["-czf", "-", "--"])
                .arg(name)
                .stdout(output.try_clone()?)
                .status()?;
            if !status.success() {
                return Err(io::Error::other("tar could not archive the source"));
            }
            output.sync_all()?;
            recheck_source()?;
            crate::restore::validate_archive_members(&partial, name)
                .map_err(|_| io::Error::other("archive cannot pass restore validation"))?;
            fs::hard_link(&partial, &archive)
        })();
        let _ = fs::remove_file(&partial);
        packed?;

        let durable = (|| {
            let recovery = Recovery::new(&archive, relative, remote.is_some())?;
            let record = recovery.write(&trash_dir)?;
            if let Some(remote) = remote {
                backup::upload_verified(&archive, &record, remote)?;
            }
            // Keep the legacy manifest readable alongside the independent recovery record.
            let mut opts = OpenOptions::new();
            opts.append(true);
            if !manifest {
                opts.create_new(true);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
                #[cfg(target_os = "macos")]
                opts.custom_flags(0x100 | 0x4); // O_NOFOLLOW | O_NONBLOCK
            }
            let mut manifest = opts.open(&manifest_path)?;
            if !manifest.metadata()?.is_file() {
                return Err(io::Error::other("trash manifest is not a regular file"));
            }
            manifest.write_all(format!("{archive_name}|{}\n", target.display()).as_bytes())?;
            manifest.sync_all()?;
            fs::File::open(&trash_dir)?.sync_all()?;
            Ok(archive.metadata()?.len())
        })();
        if durable.is_err() {
            // The source has not been touched. A partial remote upload is never counted.
            let _ = fs::remove_file(crate::recovery::record_path(&trash_dir, &archive_name));
            let _ = fs::remove_file(&archive);
        }
        Ok((archive_name, durable?))
    })();
    let (archive_name, bytes) = result.map_err(|err| {
        eprintln!("error[GC017]: source retained at {:?}: {err}", target);
        guard::RC_SEVERE
    })?;
    let drop_source = || -> io::Result<()> {
        let parent = fs::canonicalize(
            target
                .parent()
                .ok_or_else(|| io::Error::other("missing source parent"))?,
        )?;
        let parent_handle = crate::recovery::canonical_dir_handle(&parent)?;
        recheck_source()?;
        if !crate::recovery::same_directory_at(&parent_handle, &parent)? {
            return Err(io::Error::other("source parent changed before removal"));
        }
        let meta = fs::symlink_metadata(target)?;
        if meta.is_dir() && !file_only {
            fs::remove_dir_all(target)
        } else if meta.is_file() {
            remove_file_at(&parent_handle, target)
        } else {
            Err(io::Error::other(
                "source is no longer a regular file or directory",
            ))
        }
    };
    drop_source().map_err(|error| {
        eprintln!(
            "warning[GC019]: source retained at {:?}: {error}; archive: {archive_name}",
            target
        );
        crate::jcl::RC_PARTIAL_ERR
    })?;
    Ok((archive_name, bytes))
}

#[cfg(target_os = "macos")]
fn set_tar_parent(tar: &mut Command, parent: &Path) -> io::Result<()> {
    use std::ffi::c_int;
    use std::os::{fd::AsRawFd, unix::process::CommandExt};
    extern "C" {
        fn fchdir(fd: c_int) -> c_int;
    }

    let dir = crate::recovery::canonical_dir_handle(parent)?;
    // The child changes to the already-open directory before exec, without resolving its path again.
    unsafe {
        tar.pre_exec(move || {
            if fchdir(dir.as_raw_fd()) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

fn remove_file_at(parent: &fs::File, target: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::{c_char, c_int, CString};
        use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};
        extern "C" {
            fn unlinkat(dir: c_int, name: *const c_char, flags: c_int) -> c_int;
        }
        let name = target
            .file_name()
            .ok_or_else(|| io::Error::other("missing file name"))?;
        let name = CString::new(name.as_bytes())?;
        // The directory handle and the basename remain live for this call.
        if unsafe { unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (parent, target);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cleanup requires macOS",
        ))
    }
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
        if !entry.path.starts_with(home.join("Library/Caches")) {
            report
                .skipped_safety
                .push((entry, "outside the cache-only sweep scope".to_owned()));
            continue;
        }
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

        if fs::symlink_metadata(&entry.path).is_err() {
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

        if !opts.execute {
            let protection = |path: &Path, name: &str| {
                ledger.is_protected(path, name, home) || is_safelisted(name)
            };
            if let Err(reason) = guard::step_4200_canonical_path_lock(&entry.path, home)
                .map_err(|_| io::Error::other("cache path lock failed"))
                .and_then(|locked| legacy_tree(&locked, home, protection))
            {
                report.skipped_safety.push((entry, reason.to_string()));
                continue;
            }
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

        let protection =
            |path: &Path, name: &str| ledger.is_protected(path, name, home) || is_safelisted(name);
        let tree = match legacy_tree(&locked_path, home, protection) {
            Ok(tree) => tree,
            Err(err) => {
                report.skipped_safety.push((entry, err.to_string()));
                continue;
            }
        };
        let live_bytes = guard::dir_size_bytes(&locked_path);

        // STEP 4300 + 4350: COMPACT TO .tar.gz, BACKUP TO GDRIVE, APPEND manifest.dat, AND DROP
        match archive_and_drop(
            ArchiveSource::Tree(&locked_path),
            trash_dir,
            home,
            now,
            opts.require_backup,
            opts.rclone_remote.as_deref(),
            || {
                if opts.check_lsof && has_open_handles(&locked_path) {
                    return Err(io::Error::other(
                        "cache tree is open or could not be checked",
                    ));
                }
                if legacy_tree(&locked_path, home, protection)? != tree {
                    return Err(io::Error::other("cache tree changed during archival"));
                }
                Ok(())
            },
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
                let msg =
                    "archived successfully, but failed to remove original (RC=08)".to_string();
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
    if entry_name.chars().any(char::is_control) {
        return Err("target name contains disallowed control characters".to_string());
    }
    if is_safelisted(&entry_name) {
        return Err(format!(
            "`{entry_name}` is protected by the built-in safelist"
        ));
    }

    Ok(())
}

/// 3000-CHECK-OPEN-HANDLES — Checks if any live process holds an open handle via `lsof`.
///
/// Uses `-t` (terse PID-only output) because macOS `/usr/sbin/lsof +D <dir>` routinely
/// exits with status `1` when unrelated system processes cannot be inspected, EVEN WHEN
/// matching open handles ARE printed to stdout. Fails closed (`true`) if `lsof` cannot run
/// or returns an unexpected fatal status so an in-use directory is never deleted blindly.
pub fn has_open_handles(path: &Path) -> bool {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return false,
    };

    let mut cmd = Command::new("/usr/sbin/lsof");
    cmd.arg("-t");
    if meta.is_dir() {
        cmd.arg("+D").arg(path);
    } else {
        cmd.arg("--").arg(path);
    }

    match cmd.output() {
        Ok(out) => {
            if out.stdout.iter().any(|b| !b.is_ascii_whitespace()) {
                return true;
            }
            // lsof exits 0 (matches) or 1 (no matches / partial warnings); fail closed on other codes.
            !matches!(out.status.code(), Some(0 | 1))
        }
        Err(_) => true,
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
            report.errors.push((
                trash_dir.to_path_buf(),
                format!("cannot stat trash dir: {err}"),
            ));
            report.guard_abort_rc = Some(guard::RC_SEVERE);
            return report;
        }
    }

    let entries = match fs::read_dir(trash_dir) {
        Ok(e) => e,
        Err(err) => {
            report.errors.push((
                trash_dir.to_path_buf(),
                format!("cannot read trash dir: {err}"),
            ));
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
            let Some(ts) = parse_ascii_u64(ts_str) else {
                continue;
            };
            if !opts.force && now.saturating_sub(ts) < TRASH_PURGE_TTL_SECS {
                report.skipped_retention += 1;
                continue;
            }

            let file_bytes = meta.len();
            if !opts.execute {
                log_audit(
                    audit_file,
                    now,
                    false,
                    "WOULD_PURGE",
                    file_bytes,
                    &path,
                    "dry-run",
                );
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
                    let record = crate::recovery::record_path(trash_dir, &name);
                    if let Err(err) = fs::remove_file(&record) {
                        if err.kind() != io::ErrorKind::NotFound {
                            report
                                .errors
                                .push((record, format!("failed to remove recovery record: {err}")));
                        }
                    }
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
            let Some(batch_epoch) = parse_ascii_u64(&name) else {
                continue;
            };
            if !opts.force && now.saturating_sub(batch_epoch) < TRASH_PURGE_TTL_SECS {
                report.skipped_retention += 1;
                continue;
            }
            let batch_bytes = guard::dir_size_bytes(&path);
            if !opts.execute {
                log_audit(
                    audit_file,
                    now,
                    false,
                    "WOULD_PURGE",
                    batch_bytes,
                    &path,
                    "dry-run",
                );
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
                    log_audit(
                        audit_file,
                        now,
                        true,
                        "PURGED",
                        batch_bytes,
                        &locked,
                        "legacy-batch-purged",
                    );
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
pub(crate) fn log_audit(
    audit_file: &Path,
    now: u64,
    execute: bool,
    action: &str,
    size_bytes: u64,
    path: &Path,
    detail: &str,
) {
    if !execute {
        return;
    }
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
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_file)
    {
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
        let cache_target = base.join("Library/Caches/com.ghost.expired");
        fs::create_dir_all(&cache_target).unwrap();
        let payload = "INFO: cached orphan log entry\n".repeat(400);
        fs::write(cache_target.join("debug.log"), &payload).unwrap();

        let mut ledger = Ledger::default();
        ledger.reconcile(
            1000,
            &[(
                cache_target.clone(),
                "com.ghost.expired".into(),
                payload.len() as u64,
            )],
        );
        let owners = OwnerIndex::default();
        let fds = FileDescriptors::resolve(&base, None);
        ledger.save(&fds.ledger_file).unwrap();
        let after_ttl = 1000 + DROP_TTL_SECS;

        // 1. Execute writes a local archive and independent recovery record before removing the source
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
                require_backup: false,
                rclone_remote: None,
            },
        );
        ledger.save(&fds.ledger_file).unwrap();

        assert_eq!(exec.guard_abort_rc, None);
        assert_eq!(exec.staged.len(), 1);
        assert!(!cache_target.exists());
        assert!(exec.bytes_archived > 0 && exec.bytes_archived < payload.len() as u64);
        let manifest_text = fs::read_to_string(fds.trash_dir.join("manifest.dat")).unwrap();
        let (archive_name, _) = manifest_text.split_once('|').unwrap();
        assert!(fds.trash_dir.join(archive_name).exists());
        assert!(crate::recovery::record_path(&fds.trash_dir, archive_name).exists());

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
        assert_eq!(
            fs::read_to_string(cache_target.join("debug.log")).unwrap(),
            payload
        );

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
                require_backup: false,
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
        assert_eq!(
            fs::read_dir(&fds.trash_dir).unwrap().count(),
            1,
            "purge should leave only manifest.dat",
        );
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
        ledger.reconcile(
            1000,
            &[(cache_target.clone(), "com.ghost.preserved".into(), 11)],
        );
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
        assert!(
            cache_target.join("keep.dat").exists(),
            "original must remain untouched"
        );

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
    fn compacts_and_restores_leading_dash_and_pipe_names_safely() {
        let base = std::env::temp_dir().join(format!("tgc_bounty_names_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let fds = FileDescriptors::resolve(&base, None);

        // 1. Leading `-` folder name would inject a CLI flag into `/usr/bin/tar` without `--`
        let dash_dir = base.join("Library/Caches/--exclude=secret");
        fs::create_dir_all(&dash_dir).unwrap();
        fs::write(dash_dir.join("data.bin"), b"dash-payload").unwrap();

        let (dash_arch, _) = step_4300_compact_and_drop(
            &dash_dir,
            &fds.trash_dir,
            &base,
            1_764_718_801,
            false,
            None,
        )
        .expect("leading-dash entry must compact without tar argument injection");
        assert!(!dash_dir.exists());
        assert!(fds.trash_dir.join(&dash_arch).exists());

        let restored_dash = step_5000_restore_archive(
            "--exclude=secret",
            &fds.trash_dir,
            &fds.ledger_file,
            &base,
            &fds.audit_file,
        )
        .expect("leading-dash entry must restore cleanly");
        assert_eq!(restored_dash, fs::canonicalize(dash_dir.clone()).unwrap());
        assert_eq!(
            fs::read(dash_dir.join("data.bin")).unwrap(),
            b"dash-payload"
        );

        // 2. Folder containing `|` must not corrupt `manifest.dat` delimiter splitting
        let pipe_dir = base.join("Library/Caches/App | Special");
        fs::create_dir_all(&pipe_dir).unwrap();
        fs::write(pipe_dir.join("note.txt"), b"pipe-payload").unwrap();

        let (pipe_arch, _) = step_4300_compact_and_drop(
            &pipe_dir,
            &fds.trash_dir,
            &base,
            1_764_718_802,
            false,
            None,
        )
        .expect("pipe-containing entry must compact cleanly");
        assert!(
            !pipe_arch.contains('|'),
            "sanitized archive filename must not contain manifest delimiter `|`"
        );
        assert!(!pipe_dir.exists());

        let restored_pipe = step_5000_restore_archive(
            "App | Special",
            &fds.trash_dir,
            &fds.ledger_file,
            &base,
            &fds.audit_file,
        )
        .expect("pipe-containing entry must restore cleanly from manifest.dat");
        assert_eq!(restored_pipe, fs::canonicalize(pipe_dir.clone()).unwrap());
        assert_eq!(
            fs::read(pipe_dir.join("note.txt")).unwrap(),
            b"pipe-payload"
        );

        // 3. Control characters (newline) must be rejected to prevent manifest/audit injection
        let nl_path = base.join("Library/Caches/evil\n1764718800_fake.tar.gz|/tmp/pwn");
        assert!(verify_safe_target(&nl_path, &base).is_err());
        assert_eq!(
            step_4300_compact_and_drop(&nl_path, &fds.trash_dir, &base, 1_764_718_803, false, None),
            Err(RC_SEVERE)
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn open_handle_guard_detects_open_file_inside_directory_and_skips_dangling_symlink_archive() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("tgc_lsof_bh2_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("Library/Caches/com.active.app");
        fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("lock.db");

        // Open file inside directory: has_open_handles MUST return true even though macOS lsof +D exits 1.
        let handle = fs::File::create(&file_path).unwrap();
        assert!(
            has_open_handles(&dir),
            "lsof +D must detect open handles inside a directory even on exit status 1"
        );
        assert!(has_open_handles(&file_path));
        drop(handle);

        // Once closed, no open handles remain.
        assert!(!has_open_handles(&file_path));
        assert!(!has_open_handles(&dir));

        // Dangling symlink at primary archive path inside trash_dir must not be followed/clobbered.
        let trash_dir = base.join(".tgc_trash");
        fs::create_dir_all(&trash_dir).unwrap();
        let outside_victim = base.join("never_create_me.bin");
        let ts = 1_764_718_800u64;
        symlink(
            &outside_victim,
            trash_dir.join(format!("{ts}_com.active.app.tar.gz")),
        )
        .unwrap();

        let (archive_name, _) =
            step_4300_compact_and_drop(&dir, &trash_dir, &base, ts, false, None).unwrap();
        assert!(archive_name.starts_with(&format!("{ts}_com.active.app-")));
        assert!(trash_dir.join(archive_name).is_file());
        assert!(
            !outside_victim.exists(),
            "dangling symlink target must never be created"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn purge_trash_blocks_symlinked_trash_and_manifest_tmp_clobber_and_newline_names() {
        use std::os::unix::fs::symlink;

        let base =
            std::env::temp_dir().join(format!("tgc_sweeper_hardening_{}", std::process::id()));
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
        assert_eq!(
            fs::read_to_string(&clobber_target).unwrap(),
            "ORIGINAL_DATA"
        );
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

    #[test]
    fn compact_rejects_missing_or_non_utf8_filename_without_orphan_fallback() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let base = std::env::temp_dir().join(format!("tgc_nonutf8_compact_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let trash = base.join(".tgc_trash");
        let parent = base.join("Library/Caches");
        fs::create_dir_all(&parent).unwrap();
        // Plant a sibling literally named "orphan" to verify we never fall back to it
        fs::create_dir_all(parent.join("orphan")).unwrap();

        let bad_target = parent.join(OsStr::from_bytes(b"bad_\xff_name"));
        let res =
            step_4300_compact_and_drop(&bad_target, &trash, &base, 1_764_718_800, false, None);
        assert_eq!(res, Err(RC_SEVERE));
        assert!(
            !trash.join("1764718800_orphan.tar.gz").exists(),
            "must never silently archive sibling `orphan` when file_name() is non-UTF-8"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn purge_trash_ignores_plus_prefixed_archive_filenames() {
        let base = std::env::temp_dir().join(format!("tgc_purge_plus_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let trash = base.join(".tgc_trash");
        fs::create_dir_all(&trash).unwrap();

        let weird = trash.join("+0_important.tar.gz");
        fs::write(&weird, b"keep").unwrap();

        let rep = purge_trash(
            &trash,
            &base.join("audit.log"),
            10_000_000,
            PurgeOptions {
                execute: true,
                force: false,
            },
        );
        assert_eq!(rep.purged_items, 0);
        assert!(weird.exists());

        let _ = fs::remove_dir_all(&base);
    }
}
