//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-SCANNER
//!   VERSION:      y2026.9 SV v1.0.0-rc.2
//!   REMARKS:      ~/Library WALKER & MACOS SYSTEM SAFELIST FILTER.
//!
//! ENVIRONMENT DIVISION.
//!   INPUT-OUTPUT SECTION.
//!     FILE-CONTROL.
//!       SELECT LIBRARY-ROOT ASSIGN TO "~/Library/*".
//!
//! DATA DIVISION.
//!   WORKING-STORAGE SECTION.
//!     01 WS-SCAN-CATEGORIES  (9 MACOS LIBRARY SUBDIRECTORIES).
//!     01 WS-SCAN-SUMMARY     (DANGLING, OWNED, SAFELISTED, PROTECTED, PARTIAL-ERRORS).
//!
//! PROCEDURE DIVISION.
//!   1000-SCAN-LIBRARY.
//!   2000-CHECK-SAFELIST.
//!   3000-COMPUTE-ENTRY-BYTES.
//! ======================================================================

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::ledger::Ledger;
use crate::roots::{strip_known_suffixes, OwnerIndex};

/// Top-level `~/Library/` subdirectories scanned for app-owned metadata.
pub const SCAN_CATEGORIES: &[&str] = &[
    "Application Support",
    "Caches",
    "Preferences",
    "Containers",
    "Group Containers",
    "Saved Application State",
    "Logs",
    "HTTPStorages",
    "WebKit",
];

#[derive(Clone, Debug)]
pub struct DanglingRef {
    pub path: PathBuf,
    pub category: &'static str,
    pub identifier: String,
    pub size_bytes: u64,
    #[cfg(target_os = "macos")]
    pub metadata: fs::Metadata,
}

#[derive(Default, Debug)]
pub struct ScanSummary {
    pub dangling: Vec<DanglingRef>,
    pub total_inspected: usize,
    pub owned_count: usize,
    pub safelisted_count: usize,
    pub protected_count: usize,
    pub skipped_categories: Vec<PathBuf>,
    pub partial_errors: Vec<(PathBuf, String)>,
}

/// 1000-SCAN-LIBRARY
pub fn scan_library(home: &Path, owners: &OwnerIndex, ledger: &Ledger) -> ScanSummary {
    let mut summary = ScanSummary::default();
    let library_root = home.join("Library");

    match fs::symlink_metadata(&library_root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                summary.partial_errors.push((
                    library_root,
                    "refused to traverse symlinked or non-directory ~/Library".to_string(),
                ));
                return summary;
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return summary,
        Err(err) => {
            if err.kind() == ErrorKind::PermissionDenied {
                summary
                    .partial_errors
                    .push((library_root, format!("permission denied: {err}")));
            }
            return summary;
        }
    }

    for &category in SCAN_CATEGORIES {
        let cat_dir = library_root.join(category);
        match fs::symlink_metadata(&cat_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    summary.partial_errors.push((
                        cat_dir,
                        "refused to traverse symlinked or non-directory category".to_string(),
                    ));
                    continue;
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                if err.kind() == ErrorKind::PermissionDenied {
                    summary
                        .partial_errors
                        .push((cat_dir, format!("permission denied: {err}")));
                }
                continue;
            }
        }
        let entries = match fs::read_dir(&cat_dir) {
            Ok(e) => e,
            Err(err) => {
                if err.kind() == ErrorKind::PermissionDenied {
                    summary.skipped_categories.push(cat_dir.clone());
                    summary
                        .partial_errors
                        .push((cat_dir, format!("permission denied: {err}")));
                }
                continue;
            }
        };

        for entry in entries.flatten() {
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(err) => {
                    if err.kind() == ErrorKind::PermissionDenied {
                        summary
                            .partial_errors
                            .push((path, format!("permission denied: {err}")));
                    }
                    continue;
                }
            };

            if meta.file_type().is_symlink() {
                summary.safelisted_count += 1;
                continue;
            }

            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };

            summary.total_inspected += 1;

            if is_safelisted(&name) {
                summary.safelisted_count += 1;
                continue;
            }

            let identifier = strip_known_suffixes(&name).to_string();

            if ledger.is_protected(&path, &identifier, home) {
                summary.protected_count += 1;
                continue;
            }

            if owners.owns_path(&path) {
                summary.owned_count += 1;
                continue;
            }

            let size_bytes = entry_size_bytes(&path, &meta, &mut summary.partial_errors);
            summary.dangling.push(DanglingRef {
                path,
                category,
                identifier,
                size_bytes,
                #[cfg(target_os = "macos")]
                metadata: meta,
            });
        }
    }

    summary
        .dangling
        .sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes).then_with(|| a.path.cmp(&b.path)));
    summary
}

/// 2000-CHECK-SAFELIST — Built-in macOS & system safelist.
pub fn is_safelisted(entry_name: &str) -> bool {
    if entry_name.starts_with('.') {
        return true;
    }

    let lower = entry_name.to_ascii_lowercase();
    let stripped = strip_known_suffixes(&lower);

    if stripped.starts_with("com.apple.")
        || stripped.starts_with("apple.")
        || stripped.starts_with("group.com.apple.")
        || stripped.starts_with("systemgroup.com.apple.")
        || stripped.contains(".com.apple.")
        || stripped.starts_with("com.apple")
        // Apple services whose ~/Library state carries no `com.apple` prefix
        || stripped.starts_with("group.is.workflow.") // Shortcuts (legacy Workflow IDs)
        || stripped.starts_with("group.tvappservices.") // TV app
        || stripped.starts_with("org.cups.") // macOS printing (CUPS)
        || stripped.starts_with("aaprofilepicture_") // Apple Account profile picture
    {
        return true;
    }

    matches!(
        stripped,
        "tgc"
            | "apple"
            | "accessibility"
            | "accounts"
            | "addressbook"
            | "assistant"
            | "biome"
            | "byhost"
            | "caches"
            | "callhistorydb"
            | "callhistorytransactions"
            | "clouddocs"
            | "cloudkit"
            | "colorsync"
            | "contextstoreagent"
            | "coredata"
            | "corefollowup"
            | "coreservices"
            | "crashreporter"
            | "diagnosticreports"
            | "dock"
            | "familycircle"
            | "fileprovider"
            | "finder"
            | "fonts"
            | "geoservices"
            | "globalpreferences"
            | "homebrew"
            | "homekit"
            | "icloud"
            | "identityservices"
            | "intents"
            | "keychains"
            | "knowledge"
            | "launchagents"
            | "launchservices"
            | "loginwindow"
            | "mail"
            | "messages"
            | "metadata"
            | "mobilemeaccounts"
            | "mobilesync"
            | "passkit"
            | "pbs"
            | "personas"
            | "preferences"
            | "reminders"
            | "safari"
            | "screentime"
            | "sharedfilelist"
            | "siri"
            | "spotlight"
            | "suggestions"
            | "syncservices"
            | "trial"
            | "ubiquity"
            | "weather"
            | "windowserver"
            // Apple system caches/logs without a `com.apple` prefix (v0.1.0 audit)
            | "amsdatamigratortool"
            | "animoji"
            | "arfilecache"
            | "avatar cache index"
            | "baseband"
            | "databases"
            | "diagnosticreportsfornewhardware"
            | "discrecording.log"
            | "embeddedbinaryvalidationutility"
            | "energykit"
            | "lsmimagecache"
            | "photossearch.aapbz"
            | "photosupgrade.aapbz"
            | "privacypreservingmeasurement"
            | "sharedimagecache"
            | "temporaryitems"
            | "tokenbucketratelimiter"
            | "trickplay"
            | "tvapp_bag"
            | "cargo"
            | "rustup"
            | "pip"
            | "uv"
            | "npm"
            | "yarn"
            | "pnpm"
            | "go-build"
            | "huggingface"
            | "ollama"
            | "typescript"
            | "ms-playwright"
    )
}

/// 3000-COMPUTE-ENTRY-BYTES — Recursive byte count without following symlinks or crossing mount points.
fn entry_size_bytes(
    path: &Path,
    root_meta: &fs::Metadata,
    partial_errors: &mut Vec<(PathBuf, String)>,
) -> u64 {
    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        root_meta.dev()
    };
    #[cfg(not(unix))]
    let _ = root_meta;

    entry_size_bytes_bounded(
        path,
        0,
        #[cfg(unix)]
        root_dev,
        partial_errors,
    )
}

fn entry_size_bytes_bounded(
    path: &Path,
    depth: usize,
    #[cfg(unix)] root_dev: u64,
    partial_errors: &mut Vec<(PathBuf, String)>,
) -> u64 {
    const MAX_DEPTH: usize = 16;
    if depth > MAX_DEPTH {
        return 0;
    }

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) => {
            if err.kind() == ErrorKind::PermissionDenied && depth == 0 {
                partial_errors.push((path.to_path_buf(), format!("permission denied: {err}")));
            }
            return 0;
        }
    };

    if meta.file_type().is_symlink() {
        return 0;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != root_dev {
            return 0;
        }
    }

    if meta.is_file() {
        return meta.len();
    }

    if meta.is_dir() {
        let mut total = 0u64;
        match fs::read_dir(path) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    total = total.saturating_add(entry_size_bytes_bounded(
                        &entry.path(),
                        depth + 1,
                        #[cfg(unix)]
                        root_dev,
                        partial_errors,
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::PermissionDenied && depth == 0 => {
                partial_errors.push((path.to_path_buf(), format!("permission denied: {err}")));
            }
            Err(_) => {}
        }
        return total;
    }

    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safelist_protects_apple_and_tgc() {
        assert!(is_safelisted("com.apple.Safari"));
        assert!(is_safelisted("com.apple.finder.plist"));
        assert!(is_safelisted("group.com.apple.notes"));
        assert!(is_safelisted(".GlobalPreferences.plist"));
        assert!(is_safelisted("tgc"));
        assert!(is_safelisted("CrashReporter"));
        assert!(is_safelisted("Homebrew"));
        // Apple items without a `com.apple` prefix
        for name in [
            "PhotosSearch.aapbz",
            "LSMImageCache",
            "EnergyKit",
            "TemporaryItems",
            "org.cups.PrintingPrefs.plist",
            "group.is.workflow.my.app",
            "group.tvappservices.container",
            "tvapp_bag",
            "AAProfilePicture_518AD20B-8B48-4470-A219-F337A9DF07CC.png",
            "Avatar Cache Index.plist",
            "TokenBucketRateLimiter.plist",
            "embeddedBinaryValidationUtility.plist",
        ] {
            assert!(is_safelisted(name), "{name} must be safelisted");
        }
        // Third-party look-alikes stay unsafelisted
        assert!(!is_safelisted("ADPWebView"));
        assert!(!is_safelisted("PHTPhenotype"));
        assert!(!is_safelisted("com.deleted.vaporware"));
        assert!(!is_safelisted("Vaporware"));
        // Regression: case-insensitive `.savedState` stripping in safelist
        assert!(is_safelisted("Safari.savedState"));
        assert!(is_safelisted("Finder.savedState"));
        assert!(is_safelisted("tgc.savedState"));
        assert!(is_safelisted("Homebrew.SAVEDSTATE"));
        assert!(!is_safelisted("com.deleted.vaporware.savedState"));
    }

    #[cfg(unix)]
    #[test]
    fn scan_library_skips_symlinked_categories() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("tgc_scan_symlink_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let lib = base.join("Library");
        let outside = base.join("outside_secrets");
        fs::create_dir_all(&lib).unwrap();
        fs::create_dir_all(outside.join("com.important.secret")).unwrap();
        symlink(&outside, lib.join("Caches")).unwrap();

        let owners = OwnerIndex::default();
        let ledger = Ledger::default();
        let summary = scan_library(&base, &owners, &ledger);

        assert!(
            summary.dangling.is_empty(),
            "symlinked ~/Library/Caches must not yield dangling entries"
        );
        assert!(
            !summary.partial_errors.is_empty(),
            "symlinked category must be reported in partial_errors"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn scan_library_records_unreadable_category_in_skipped_categories() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!("tgc_scan_perm_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let containers = base.join("Library/Containers");
        fs::create_dir_all(&containers).unwrap();
        fs::set_permissions(&containers, fs::Permissions::from_mode(0o000)).unwrap();

        let owners = OwnerIndex::default();
        let ledger = Ledger::default();
        let summary = scan_library(&base, &owners, &ledger);

        let _ = fs::set_permissions(&containers, fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&base);

        assert!(
            summary.skipped_categories.contains(&containers),
            "PermissionDenied category must be recorded in skipped_categories to protect ledger TTLs"
        );
    }

    #[cfg(unix)]
    #[test]
    fn entry_size_bytes_ignores_cross_device_entries_and_symlinks() {
        use std::os::unix::fs::{symlink, MetadataExt};

        let base = std::env::temp_dir().join(format!("tgc_scanner_dev_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("Library/Caches/com.example.devtest");
        let outside = base.join("outside");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(dir.join("local.bin"), [1u8; 64]).unwrap();
        fs::write(outside.join("big.bin"), [2u8; 4096]).unwrap();
        symlink(&outside, dir.join("mount_link")).unwrap();

        let meta = fs::symlink_metadata(&dir).unwrap();
        let mut errs = Vec::new();
        // Matching dev counts local bytes only (64 B)
        assert_eq!(entry_size_bytes(&dir, &meta, &mut errs), 64);
        // Mismatched root_dev simulates a foreign mount point and returns 0
        assert_eq!(
            entry_size_bytes_bounded(&dir, 0, meta.dev().wrapping_add(1), &mut errs),
            0
        );

        let _ = fs::remove_dir_all(&base);
    }
}
