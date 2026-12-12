//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-RESTORE
//!   VERSION:      y2026.7 SV v0.2.5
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
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::guard;
use crate::ledger::{now_epoch_secs, write_atomic_checked, Ledger};
use crate::sweeper::{self, sanitize_audit_field};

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
    if query.trim().is_empty() || query.chars().any(char::is_control) {
        eprintln!("error[GC021]: restore query cannot be empty or contain control characters");
        return Err(RC_WARN_OR_SKIP);
    }
    let manifest_path = trash_dir.join("manifest.dat");
    if let Ok(meta) = fs::symlink_metadata(&manifest_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            eprintln!(
                "error[GC020]: refusing to read symlinked or non-regular manifest at {}",
                manifest_path.display()
            );
            return Err(RC_SEVERE);
        }
    }
    let raw_manifest = fs::read_to_string(&manifest_path).map_err(|_| {
        eprintln!(
            "error[GC020]: cannot read trash manifest at {}",
            manifest_path.display()
        );
        RC_SEVERE
    })?;

    let query_trimmed = query.trim_end_matches('/');
    let mut query_candidates: Vec<String> = Vec::new();
    if let Some(rest) = query_trimmed.strip_prefix("~/") {
        let logical = home_dir.join(rest).to_string_lossy().to_ascii_lowercase();
        query_candidates.push(logical);
        if let Ok(canon_home) = fs::canonicalize(home_dir) {
            let canon = canon_home.join(rest).to_string_lossy().to_ascii_lowercase();
            if !query_candidates.contains(&canon) {
                query_candidates.push(canon);
            }
        }
    } else {
        query_candidates.push(query_trimmed.to_ascii_lowercase());
    }

    // Locate the most recent matching record in flat `manifest.dat`
    // Layout: <ARCHIVE_FILENAME>|<ORIGINAL_ABS_PATH>
    let mut matched: Option<(String, PathBuf)> = None;
    let mut remaining_lines: Vec<String> = Vec::new();

    for line in raw_manifest.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, '|');
        if let (Some(archive_name), Some(orig_path)) = (parts.next(), parts.next()) {
            let arch_lower = archive_name.to_ascii_lowercase();
            let orig_lower = orig_path.trim_end_matches('/').to_ascii_lowercase();
            let is_match = query_candidates
                .iter()
                .any(|q| arch_lower.contains(q.as_str()) || orig_lower.contains(q.as_str()));
            if is_match {
                // Keep the latest match; push any earlier match back to remaining
                if let Some((prev_arch, prev_path)) = matched.take() {
                    remaining_lines.push(format!("{prev_arch}|{}", prev_path.display()));
                }
                matched = Some((archive_name.to_string(), PathBuf::from(orig_path)));
                continue;
            }
        }
        remaining_lines.push(trimmed.to_string());
    }

    let (archive_name, orig_path) = matched.ok_or_else(|| {
        eprintln!(
            "error[GC021]: no compacted archive matching '{}' found in manifest",
            query
        );
        RC_WARN_OR_SKIP
    })?;

    // Validate `archive_name` is a single normal filename inside `trash_dir`
    let mut arch_comps = Path::new(&archive_name).components();
    if arch_comps.next() != Some(Component::Normal(archive_name.as_ref()))
        || arch_comps.next().is_some()
        || archive_name.contains(['/', '\\'])
        || archive_name.chars().any(char::is_control)
    {
        eprintln!(
            "error[GC022]: manifest contains invalid archive filename: {:?}",
            archive_name
        );
        return Err(RC_SEVERE);
    }

    let archive_path = trash_dir.join(&archive_name);
    if fs::symlink_metadata(&archive_path).is_err() {
        eprintln!(
            "error[GC022]: archive file missing on disk: {}",
            archive_path.display()
        );
        return Err(RC_WARN_OR_SKIP);
    }
    let locked_archive = guard::step_4210_canonical_trash_lock(&archive_path, trash_dir)?;

    // Enforce Library boundary on the restore destination (accepting either raw or canonical home)
    let target_ok = sweeper::verify_safe_target(&orig_path, home_dir).is_ok()
        || fs::canonicalize(home_dir)
            .ok()
            .is_some_and(|canon_home| sweeper::verify_safe_target(&orig_path, &canon_home).is_ok());
    if !target_ok {
        eprintln!(
            "error[GC023]: restore destination escapes allowed ~/Library category jail: {}",
            orig_path.display()
        );
        return Err(RC_SEVERE);
    }

    // Refuse to overwrite if destination exists OR is a dangling symlink
    if fs::symlink_metadata(&orig_path).is_ok() {
        eprintln!(
            "error[GC023]: destination already exists: {}",
            orig_path.display()
        );
        eprintln!("  = help: move or remove the existing folder before running `tgc restore`");
        return Err(RC_WARN_OR_SKIP);
    }

    let library_dir = home_dir.join("Library");
    if let Ok(lib_meta) = fs::symlink_metadata(&library_dir) {
        if lib_meta.file_type().is_symlink() {
            eprintln!(
                "error[GC023]: restore rejected symlinked Library root: {}",
                library_dir.display()
            );
            return Err(RC_SEVERE);
        }
    }

    let parent_dir = orig_path.parent().ok_or(RC_SEVERE)?;
    if let Ok(parent_meta) = fs::symlink_metadata(parent_dir) {
        if parent_meta.file_type().is_symlink() {
            eprintln!(
                "error[GC023]: restore rejected symlinked parent directory: {}",
                parent_dir.display()
            );
            return Err(RC_SEVERE);
        }
    }
    fs::create_dir_all(parent_dir).map_err(|_| RC_SEVERE)?;

    let canon_library = fs::canonicalize(&library_dir).map_err(|_| RC_SEVERE)?;
    let canon_parent = fs::canonicalize(parent_dir).map_err(|_| RC_SEVERE)?;
    if !canon_parent.starts_with(&canon_library) || canon_parent == canon_library {
        eprintln!(
            "error[GC023]: restore parent directory escapes ~/Library jail: {}",
            canon_parent.display()
        );
        return Err(RC_SEVERE);
    }

    let expected_name = orig_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(RC_SEVERE)?;
    validate_archive_members(&locked_archive, expected_name)?;

    // Unpack using native macOS tar directly into the locked canonical parent directory
    let status = Command::new("/usr/bin/tar")
        .args(["-xzf"])
        .arg(&locked_archive)
        .arg("-C")
        .arg(&canon_parent)
        .status()
        .map_err(|_| RC_SEVERE)?;

    if !status.success() || fs::symlink_metadata(&orig_path).is_err() {
        eprintln!(
            "error[GC024]: tar extraction failed for {}",
            locked_archive.display()
        );
        return Err(RC_SEVERE);
    }

    let archive_bytes = fs::metadata(&locked_archive).map(|m| m.len()).unwrap_or(0);

    // STEP 5100: Mark restored path as 'P' (Protected) in fixed-width ledger.dat
    step_5100_mark_protected(ledger_path, &orig_path, home_dir)?;

    let _ = fs::remove_file(&locked_archive);
    let mut out = remaining_lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    write_atomic_checked(&manifest_path, out.as_bytes()).map_err(|_| RC_SEVERE)?;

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

/// Pre-validates `.tar.gz` member paths and link types before extraction so a tampered
/// archive cannot overwrite sibling paths, traverse directories, or create unsafe links.
fn validate_archive_members(archive_path: &Path, expected_root: &str) -> Result<(), u8> {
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
                eprintln!(
                    "error[GC024]: archive contains disallowed entry type `{kind}`: {line}"
                );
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
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(audit_file) {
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
        assert_eq!(restored_slash, orig);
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
            format!("../outside.tar.gz|{}\n", base.join("Library/Caches/com.evil.app").display()),
        )
        .unwrap();
        assert_eq!(
            step_5000_restore_archive("com.evil.app", &trash_dir, &ledger_path, &base, &audit_path),
            Err(RC_SEVERE)
        );
        assert!(outside_tar.exists(), "outside archive must never be read or deleted");

        // Attack 2: Manifest `orig_path` escapes `~/Library/<category>` jail (e.g., `~/.ssh/evil`)
        let valid_arch = trash_dir.join("1764718800_evil.tar.gz");
        fs::copy(&outside_tar, &valid_arch).unwrap();
        fs::write(
            trash_dir.join("manifest.dat"),
            format!("1764718800_evil.tar.gz|{}\n", base.join(".ssh/com.evil.app").display()),
        )
        .unwrap();
        assert_eq!(
            step_5000_restore_archive("1764718800_evil.tar.gz", &trash_dir, &ledger_path, &base, &audit_path),
            Err(RC_SEVERE)
        );
        assert!(!base.join(".ssh").exists(), "must not create directories outside ~/Library");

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
            step_5000_restore_archive("1764718800_slip.tar.gz", &trash_dir, &ledger_path, &base, &audit_path),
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
            step_5000_restore_archive("1764718800_link.tar.gz", &trash_dir, &ledger_path, &base, &audit_path),
            Err(RC_SEVERE)
        );
        assert!(!dangling_dest.exists());

        let _ = fs::remove_dir_all(&base);
    }
}
