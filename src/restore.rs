//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-RESTORE
//!   VERSION:      y2026.9 SV v1.0.0-rc.2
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

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::guard;
use crate::ledger::{now_epoch_secs, write_atomic_checked, Ledger};
use crate::recovery::{self, Recovery};
use crate::sweeper::sanitize_audit_field;

// =========================================================================
// DATA DIVISION — WORKING-STORAGE SECTION
// =========================================================================
const RC_WARN_OR_SKIP: u8 = 8; // PIC 9(02) - Target conflict or missing archive
const RC_SEVERE: u8 = 12; // PIC 9(02) - Manifest/Ledger I/O or tar failure

// =========================================================================
// PROCEDURE DIVISION
// =========================================================================

/// Restore an exact archive ID or an unambiguous legacy query from local trash.
pub fn step_5000_restore_archive(
    query: &str,
    trash_dir: &Path,
    ledger_path: &Path,
    home_dir: &Path,
    audit_file: &Path,
) -> Result<PathBuf, u8> {
    let result = restore_local(query, trash_dir, ledger_path, home_dir, audit_file);
    result.map_err(report_error)
}

pub fn restore_backup(
    name: &str,
    folder: &Path,
    ledger: &Path,
    home: &Path,
    audit: &Path,
) -> Result<PathBuf, u8> {
    let result = (|| {
        ensure_real_directory(folder)?;
        let recovery = Recovery::read(folder, name)?;
        let destination = fs::canonicalize(home)?.join(&recovery.relative);
        restore_one(
            folder,
            name,
            &destination,
            Some(&recovery),
            ledger,
            home,
            audit,
        )?;
        Ok(destination)
    })();
    result.map_err(report_error)
}

pub fn list_local(trash: &Path, home: &Path) -> Result<(), u8> {
    let result = (|| {
        let (_, entries) = local_entries(trash, home)?;
        for (name, path) in entries {
            println!("{name:?}  {}", crate::diag::shorten_home(&path, home));
        }
        Ok(())
    })();
    result.map_err(report_error)
}

fn restore_local(
    query: &str,
    trash: &Path,
    ledger: &Path,
    home: &Path,
    audit: &Path,
) -> io::Result<PathBuf> {
    if query.trim().is_empty() || query.chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "restore query is empty or invalid",
        ));
    }
    let (raw, entries) = local_entries(trash, home)?;
    let canonical_home = fs::canonicalize(home)?;
    let query = query.trim_end_matches('/');
    let queries = match query.strip_prefix("~/") {
        Some(relative) => vec![home.join(relative), canonical_home.join(relative)]
            .into_iter()
            .map(|path| path.to_string_lossy().to_ascii_lowercase())
            .collect(),
        None => vec![query.to_ascii_lowercase()],
    };
    let mut matches = entries.iter().filter(|(name, path)| {
        queries.iter().any(|query| {
            !query.is_empty()
                && (name.to_ascii_lowercase().contains(query)
                    || path.to_string_lossy().to_ascii_lowercase().contains(query))
        })
    });
    let (name, path) = if let Some(entry) = entries.get_key_value(query) {
        entry
    } else {
        let first = matches.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no archive matches the restore query",
            )
        })?;
        if let Some(second) = matches.next() {
            eprintln!("Multiple archives match. Run tgc restore with one exact archive ID:");
            for (name, path) in std::iter::once(first)
                .chain(std::iter::once(second))
                .chain(matches)
            {
                eprintln!("  {name:?}  {}", crate::diag::shorten_home(path, home));
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "archive selection is ambiguous",
            ));
        }
        first
    };
    let recovery = match Recovery::read(trash, name) {
        Ok(recovery) => {
            if canonical_home.join(&recovery.relative) != *path {
                return Err(io::Error::other(
                    "recovery record and local manifest disagree",
                ));
            }
            Some(recovery)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };
    restore_one(trash, name, path, recovery.as_ref(), ledger, home, audit)?;

    // Until the destination is published and its parent synced, leave both recovery files alone.
    let manifest_path = trash.join("manifest.dat");
    let mut remaining = String::new();
    for line in raw
        .lines()
        .filter(|line| !line.split_once('|').is_some_and(|(id, _)| id == name))
    {
        remaining.push_str(line);
        remaining.push('\n');
    }
    if raw != remaining {
        write_atomic_checked(&manifest_path, remaining.as_bytes())?;
        fs::File::open(trash)?.sync_all()?;
    }
    fs::remove_file(trash.join(name))?;
    if recovery.is_some() {
        fs::remove_file(recovery::record_path(trash, name))?;
    }
    Ok(path.clone())
}

fn local_entries(trash: &Path, home: &Path) -> io::Result<(String, BTreeMap<String, PathBuf>)> {
    match ensure_real_directory(trash) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok((String::new(), BTreeMap::new()))
        }
        result => result?,
    }
    let raw = match recovery::regular_file(&trash.join("manifest.dat")) {
        Ok(file) => {
            const MAX_MANIFEST: u64 = 64 * 1024 * 1024;
            let mut raw = String::new();
            file.take(MAX_MANIFEST + 1).read_to_string(&mut raw)?;
            if raw.len() as u64 > MAX_MANIFEST {
                return Err(io::Error::other("trash manifest is too large"));
            }
            raw
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err),
    };
    let mut entries = BTreeMap::new();
    for (name, path) in raw.lines().filter_map(|line| line.split_once('|')) {
        if !recovery::valid_archive_name(name) || path.chars().any(char::is_control) {
            return Err(io::Error::other("invalid entry in trash manifest"));
        }
        let path = PathBuf::from(path);
        if entries
            .insert(name.to_owned(), path.clone())
            .is_some_and(|old| old != path)
        {
            return Err(io::Error::other(
                "trash manifest maps one archive to different destinations",
            ));
        }
    }
    let canonical_home = fs::canonicalize(home)?;
    for entry in fs::read_dir(trash)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(name) = file_name
            .to_str()
            .and_then(|name| name.strip_suffix(".tgc-recovery"))
        else {
            continue;
        };
        if entries.contains_key(name) || !trash.join(name).is_file() {
            continue;
        }
        // Save independent records before removing a source. They can recover a missing manifest.
        match Recovery::read(trash, name) {
            Ok(record) => {
                entries.insert(name.to_owned(), canonical_home.join(record.relative));
            }
            Err(err) => eprintln!("Skipping incomplete recovery record {name:?}: {err}"),
        }
    }
    Ok((raw, entries))
}

fn restore_one(
    folder: &Path,
    name: &str,
    destination: &Path,
    record: Option<&Recovery>,
    ledger: &Path,
    home: &Path,
    audit: &Path,
) -> io::Result<()> {
    let archive = folder.join(name);
    let locked = guard::step_4210_canonical_trash_lock(&archive, folder)
        .map_err(|_| io::Error::other("archive is unavailable or outside the selected folder"))?;
    let original = recovery::regular_file(&locked)?;
    let (parent, dest) = restore_parent(destination, home)?;
    let parent_handle = recovery::canonical_dir_handle(&parent)?;
    match fs::symlink_metadata(&dest) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("destination exists: {dest:?}"),
            ))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    // Tar inspects and extracts the same private snapshot. Publish the complete extracted root
    // with an exclusive rename only after validation and protection succeed.
    let scratch = RestoreScratch::new(&parent)?;
    let snapshot = scratch.0.join("archive");
    let mut copy = recovery::private_new_file(&snapshot)?;
    let bytes = io::copy(&mut &original, &mut copy)?;
    if let Some(record) = record {
        record.verify(&snapshot)?;
    }
    let expected = dest
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("invalid restore name"))?;
    validate_archive_members(&snapshot, expected)
        .map_err(|_| io::Error::other("archive contains unexpected members"))?;
    let unpack = scratch.0.join("unpack");
    recovery::private_dir(&unpack)?;
    let status = Command::new("/usr/bin/tar")
        .args(["--no-same-owner", "--no-same-permissions", "-xzf"])
        .arg(&snapshot)
        .arg("-C")
        .arg(&unpack)
        .status()?;
    let root = unpack.join(expected);
    let meta = fs::symlink_metadata(&root)?;
    if !status.success() || !(meta.is_dir() || meta.is_file()) {
        return Err(io::Error::other(
            "archive did not extract to a regular file or directory",
        ));
    }
    sync_tree(&root)?;
    if restore_parent(destination, home)? != (parent.clone(), dest.clone())
        || !recovery::same_directory_at(&parent_handle, &parent)?
    {
        return Err(io::Error::other(
            "restore destination changed during extraction",
        ));
    }
    step_5100_mark_protected(ledger, &dest, home)
        .map_err(|_| io::Error::other("could not save restored-path protection"))?;
    let unpack_handle = recovery::canonical_dir_handle(&unpack)?;
    rename_exclusive(&unpack_handle, &parent_handle, expected)?;
    parent_handle.sync_all()?;
    append_restore_audit(audit, bytes, &dest, name);
    println!(
        "Restored {} and added it to the protection ledger.",
        crate::diag::shorten_home(&dest, home)
    );
    Ok(())
}

fn ensure_real_directory(path: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(path)?.file_type().is_dir() {
        return Err(io::Error::other("expected a real directory"));
    }
    Ok(())
}

fn restore_parent(destination: &Path, home: &Path) -> io::Result<(PathBuf, PathBuf)> {
    let canonical_home = fs::canonicalize(home)?;
    let relative = destination
        .strip_prefix(home)
        .or_else(|_| destination.strip_prefix(&canonical_home))
        .map_err(|_| io::Error::other("restore destination is outside home"))?;
    let parts: Vec<_> = relative.components().collect();
    if parts.len() < 3
        || !parts
            .iter()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(io::Error::other("invalid restore destination"));
    }
    let first_entry = canonical_home.join(parts[..3].iter().collect::<PathBuf>());
    crate::sweeper::verify_safe_target(&first_entry, &canonical_home).map_err(io::Error::other)?;
    if parts.len() > 3 && !relative.starts_with("Library/Caches") {
        return Err(io::Error::other(
            "nested restore is limited to Library/Caches",
        ));
    }
    let canonical_dest = canonical_home.join(relative);
    let mut parent = canonical_home;
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    #[cfg(unix)]
    let device = parent.metadata()?.dev();
    for part in &parts[..parts.len() - 1] {
        parent.push(part.as_os_str());
        match ensure_real_directory(&parent) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&parent)?;
                ensure_real_directory(&parent)?;
            }
            result => result?,
        }
        #[cfg(unix)]
        if fs::symlink_metadata(&parent)?.dev() != device {
            return Err(io::Error::other(
                "restore destination crosses a filesystem boundary",
            ));
        }
    }
    Ok((parent, canonical_dest))
}

fn sync_tree(root: &Path) -> io::Result<()> {
    let mut pending = vec![root.to_owned()];
    let mut dirs = Vec::new();
    while let Some(path) = pending.pop() {
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_file() {
            recovery::regular_file(&path)?.sync_all()?;
        } else if meta.is_dir() {
            for entry in fs::read_dir(&path)? {
                pending.push(entry?.path());
            }
            dirs.push(path);
        }
    }
    for path in dirs.iter().rev() {
        fs::File::open(path)?.sync_all()?;
    }
    Ok(())
}

struct RestoreScratch(PathBuf);

impl RestoreScratch {
    fn new(parent: &Path) -> io::Result<Self> {
        for attempt in 0..128 {
            let path = parent.join(format!(".tgc-restore-{}-{attempt}", std::process::id()));
            match recovery::private_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::other(
            "could not reserve a private restore directory",
        ))
    }
}

impl Drop for RestoreScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rename_exclusive(from: &fs::File, to: &fs::File, basename: &str) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::{c_char, c_int, c_uint, CString};
        use std::os::fd::AsRawFd;
        extern "C" {
            fn renameatx_np(
                from_dir: c_int,
                from: *const c_char,
                to_dir: c_int,
                to: *const c_char,
                flags: c_uint,
            ) -> c_int;
        }
        let name = CString::new(basename)?;
        const RENAME_EXCL: c_uint = 0x00000004;
        // Both handles and the basename remain live. RENAME_EXCL requires a vacant target.
        if unsafe {
            renameatx_np(
                from.as_raw_fd(),
                name.as_ptr(),
                to.as_raw_fd(),
                name.as_ptr(),
                RENAME_EXCL,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (from, to, basename);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "restore requires macOS",
        ))
    }
}

fn report_error(err: io::Error) -> u8 {
    eprintln!(
        "error[GC023]: {}",
        crate::diag::sanitize_terminal_text(&err.to_string())
    );
    match err.kind() {
        io::ErrorKind::AlreadyExists | io::ErrorKind::NotFound | io::ErrorKind::InvalidInput => {
            RC_WARN_OR_SKIP
        }
        _ => RC_SEVERE,
    }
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
        eprintln!("error[GC025]: failed to load ledger.dat during restore protect: {e}");
        RC_SEVERE
    })?;

    ledger.protect(target.to_string_lossy().into_owned(), now, home_dir);

    ledger.save(ledger_path).map_err(|e| {
        eprintln!("error[GC026]: atomic write to ledger.dat failed during restore protect: {e}");
        RC_SEVERE
    })?;

    Ok(())
}

/// Pre-validates `.tar.gz` member paths and link types before extraction so a tampered
/// archive cannot overwrite sibling paths, traverse directories, or create unsafe links.
pub(crate) fn validate_archive_members(archive_path: &Path, expected_root: &str) -> Result<(), u8> {
    let list_out = Command::new("/usr/bin/tar")
        .args(["-tzf"])
        .arg(archive_path)
        .output()
        .map_err(|_| RC_SEVERE)?;
    if !list_out.status.success() {
        eprintln!(
            "error[GC024]: failed to inspect archive members for {}",
            archive_path.display()
        );
        return Err(RC_SEVERE);
    }

    let listing = String::from_utf8(list_out.stdout).map_err(|_| RC_SEVERE)?;
    let mut member_count = 0usize;
    for raw_entry in listing.lines() {
        let entry = raw_entry.trim_end_matches('/');
        if entry.is_empty() {
            continue;
        }
        member_count += 1;
        let normalized = entry.strip_prefix("./").unwrap_or(entry);
        let mut comps = Path::new(normalized).components();
        match comps.next() {
            Some(Component::Normal(first)) if first == expected_root => {}
            _ => {
                eprintln!(
                    "error[GC024]: archive member {:?} escapes expected restore root {:?}",
                    raw_entry, expected_root
                );
                return Err(RC_SEVERE);
            }
        }
        for comp in comps {
            if !matches!(comp, Component::Normal(_)) {
                eprintln!(
                    "error[GC024]: archive member {:?} contains disallowed path component",
                    raw_entry
                );
                return Err(RC_SEVERE);
            }
        }
    }

    if member_count == 0 {
        eprintln!(
            "error[GC024]: refusing to extract empty archive {}",
            archive_path.display()
        );
        return Err(RC_SEVERE);
    }

    // Inspect verbose listing to block special device nodes, hardlinks, and escaping symlinks
    let verbose_out = Command::new("/usr/bin/tar")
        .args(["-tvzf"])
        .arg(archive_path)
        .output()
        .map_err(|_| RC_SEVERE)?;
    if !verbose_out.status.success() {
        return Err(RC_SEVERE);
    }
    let verbose = String::from_utf8_lossy(&verbose_out.stdout);
    for line in verbose.lines() {
        let Some(kind) = line.chars().next() else {
            continue;
        };
        match kind {
            '-' | 'd' => {}
            'l' => {
                let Some((_, link_target)) = line.rsplit_once(" -> ") else {
                    eprintln!("error[GC024]: malformed symlink entry in archive: {line}");
                    return Err(RC_SEVERE);
                };
                let target_path = Path::new(link_target);
                let escapes = target_path.is_absolute()
                    || target_path
                        .components()
                        .any(|c| matches!(c, Component::ParentDir | Component::RootDir));
                if escapes {
                    eprintln!(
                        "error[GC024]: archive contains unsafe symlink target {:?}",
                        link_target
                    );
                    return Err(RC_SEVERE);
                }
            }
            _ => {
                eprintln!("error[GC024]: archive contains disallowed entry type `{kind}`: {line}");
                return Err(RC_SEVERE);
            }
        }
    }

    Ok(())
}

fn append_restore_audit(audit_file: &Path, size_bytes: u64, orig_path: &Path, archive_name: &str) {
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
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_file)
    {
        let now = now_epoch_secs();
        let clean_path = sanitize_audit_field(&orig_path.to_string_lossy());
        let clean_arch = sanitize_audit_field(archive_name);
        let _ = writeln!(
            f,
            "{now}\tEXECUTE\tRESTORED\t{size_bytes}\t{clean_path}\tarchive={clean_arch};pinned=P",
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::sweeper::step_4300_compact_and_drop;

    #[test]
    fn restores_unique_matching_archive_and_pins_protected_in_ledger() {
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
        assert_eq!(restored, fs::canonicalize(&orig).unwrap());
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

        // Third restore using trailing-slash `~/.../` query (tab-completion) + canonical home
        fs::remove_dir_all(&orig).unwrap();
        let restored_slash = step_5000_restore_archive(
            "~/Library/Caches/com.example.oldapp/",
            &trash_dir,
            &ledger_path,
            &base,
            &audit_path,
        )
        .unwrap();
        assert_eq!(restored_slash, fs::canonicalize(&orig).unwrap());
        assert!(orig.exists());

        // Empty or whitespace-only query must never wildcard-match manifest.dat
        assert_eq!(
            step_5000_restore_archive("", &trash_dir, &ledger_path, &base, &audit_path),
            Err(RC_WARN_OR_SKIP)
        );
        assert_eq!(
            step_5000_restore_archive("   ", &trash_dir, &ledger_path, &base, &audit_path),
            Err(RC_WARN_OR_SKIP)
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn restore_blocks_jail_escapes_dangling_symlinks_and_tar_slip() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("tgc_restore_sec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        let trash_dir = base.join(".tgc_trash");
        let ledger_path = base.join("Library/Application Support/tgc/ledger.dat");
        let audit_path = base.join("Library/Application Support/tgc/audit.log");
        fs::create_dir_all(&trash_dir).unwrap();
        fs::create_dir_all(base.join("Library/Caches")).unwrap();

        // Build a benign archive outside trash_dir to test archive-name traversal escape
        let outside_stage = base.join("outside_stage");
        fs::create_dir_all(outside_stage.join("com.evil.app")).unwrap();
        fs::write(outside_stage.join("com.evil.app/a.txt"), b"x").unwrap();
        let outside_tar = base.join("outside.tar.gz");
        assert!(Command::new("/usr/bin/tar")
            .args(["-czf"])
            .arg(&outside_tar)
            .arg("-C")
            .arg(&outside_stage)
            .arg("com.evil.app")
            .status()
            .unwrap()
            .success());

        // Attack 1: Manifest archive filename traverses outside `~/.tgc_trash`
        fs::write(
            trash_dir.join("manifest.dat"),
            format!(
                "../outside.tar.gz|{}\n",
                base.join("Library/Caches/com.evil.app").display()
            ),
        )
        .unwrap();
        assert_eq!(
            step_5000_restore_archive("com.evil.app", &trash_dir, &ledger_path, &base, &audit_path),
            Err(RC_SEVERE)
        );
        assert!(
            outside_tar.exists(),
            "outside archive must never be read or deleted"
        );

        // Attack 2: Manifest `orig_path` escapes `~/Library/<category>` jail (e.g., `~/.ssh/evil`)
        let valid_arch = trash_dir.join("1764718800_evil.tar.gz");
        fs::copy(&outside_tar, &valid_arch).unwrap();
        fs::write(
            trash_dir.join("manifest.dat"),
            format!(
                "1764718800_evil.tar.gz|{}\n",
                base.join(".ssh/com.evil.app").display()
            ),
        )
        .unwrap();
        assert_eq!(
            step_5000_restore_archive(
                "1764718800_evil.tar.gz",
                &trash_dir,
                &ledger_path,
                &base,
                &audit_path
            ),
            Err(RC_SEVERE)
        );
        assert!(
            !base.join(".ssh").exists(),
            "must not create directories outside ~/Library"
        );

        // Attack 3: Destination is a dangling symlink (`Path::exists()` would return false!)
        let dangling_dest = base.join("Library/Caches/com.evil.app");
        symlink(base.join("nonexistent_sensitive_target"), &dangling_dest).unwrap();
        fs::write(
            trash_dir.join("manifest.dat"),
            format!("1764718800_evil.tar.gz|{}\n", dangling_dest.display()),
        )
        .unwrap();
        assert_eq!(
            step_5000_restore_archive("com.evil.app", &trash_dir, &ledger_path, &base, &audit_path),
            Err(RC_WARN_OR_SKIP)
        );
        fs::remove_file(&dangling_dest).unwrap();

        // Attack 4: Archive Slip — archive contains sibling `com.apple.Safari/pwn.txt`
        let slip_stage = base.join("slip_stage");
        fs::create_dir_all(slip_stage.join("com.evil.app")).unwrap();
        fs::create_dir_all(slip_stage.join("com.apple.Safari")).unwrap();
        fs::write(slip_stage.join("com.evil.app/ok.txt"), b"ok").unwrap();
        fs::write(slip_stage.join("com.apple.Safari/pwn.txt"), b"pwned").unwrap();
        let slip_tar = trash_dir.join("1764718800_slip.tar.gz");
        assert!(Command::new("/usr/bin/tar")
            .args(["-czf"])
            .arg(&slip_tar)
            .arg("-C")
            .arg(&slip_stage)
            .args(["com.evil.app", "com.apple.Safari"])
            .status()
            .unwrap()
            .success());
        fs::write(
            trash_dir.join("manifest.dat"),
            format!("1764718800_slip.tar.gz|{}\n", dangling_dest.display()),
        )
        .unwrap();
        assert_eq!(
            step_5000_restore_archive(
                "1764718800_slip.tar.gz",
                &trash_dir,
                &ledger_path,
                &base,
                &audit_path
            ),
            Err(RC_SEVERE)
        );
        assert!(
            !base.join("Library/Caches/com.apple.Safari").exists(),
            "sibling overwrite from tampered tar must be blocked before extraction"
        );

        // Attack 5: Archive contains an escaping symlink (`com.evil.app/link -> /tmp`)
        let link_stage = base.join("link_stage");
        fs::create_dir_all(link_stage.join("com.evil.app")).unwrap();
        symlink("/tmp", link_stage.join("com.evil.app/escape")).unwrap();
        let link_tar = trash_dir.join("1764718800_link.tar.gz");
        assert!(Command::new("/usr/bin/tar")
            .args(["-czf"])
            .arg(&link_tar)
            .arg("-C")
            .arg(&link_stage)
            .arg("com.evil.app")
            .status()
            .unwrap()
            .success());
        fs::write(
            trash_dir.join("manifest.dat"),
            format!("1764718800_link.tar.gz|{}\n", dangling_dest.display()),
        )
        .unwrap();
        assert_eq!(
            step_5000_restore_archive(
                "1764718800_link.tar.gz",
                &trash_dir,
                &ledger_path,
                &base,
                &audit_path
            ),
            Err(RC_SEVERE)
        );
        assert!(!dangling_dest.exists());

        let _ = fs::remove_dir_all(&base);
    }
}
