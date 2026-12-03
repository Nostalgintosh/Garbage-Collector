//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-ROOTS
//!   VERSION:      y2026.1 SV v0.00.1-alpha
//!   REMARKS:      MACOS `.app` BUNDLE (BOUNDED DEPTH-3, D_TYPE PRUNED)
//!                 & `$PATH` ACTIVE OWNER INDEXER.
//!
//! ENVIRONMENT DIVISION.
//!   INPUT-OUTPUT SECTION.
//!     FILE-CONTROL.
//!       SELECT APP-ROOTS  ASSIGN TO "/Applications", "/System/Applications", "~/Applications".
//!       SELECT PATH-BINS  ASSIGN TO "$PATH", "/opt/homebrew/bin", "/usr/local/bin".
//!
//! DATA DIVISION (WORKING-STORAGE).
//!   01 WS-SCAN-CONSTANTS.
//!      05 MIN-ACTIVE-APPS    PIC 9(02) VALUE 10.
//!      05 MAX-SCAN-DEPTH     PIC 9(01) VALUE 3.
//!   01 WS-OWNER-INDEX.
//!      05 BUNDLE-IDS         (BTreeSet<String>).
//!      05 APP-NAMES          (BTreeSet<String>).
//!      05 VENDOR-NAMESPACES  (BTreeSet<String>).
//!      05 CLI-BINARIES       (BTreeSet<String>).
//!      05 PARTIAL-ERRORS     (Vec<(PathBuf, String)> — ESCALATES TO RC=08).
//!
//! PROCEDURE DIVISION.
//!   step_1100_walk_app_dir()
//!   step_1110_index_bundle_plist()
//!   step_1120_scan_path_bins()
//!   step_1130_resolve_owner_match()
//! ======================================================================

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

// WORKING-STORAGE CONSTANTS
/// Minimum active `.app` bundles required before `tgc` trusts the root index (`RC = 12` if fewer).
pub const MIN_ACTIVE_APP_BUNDLES: usize = 10; // PIC 9(02)
/// Maximum directory depth inside `/Applications` (catches `/Applications/Vendor/Version/App.app`).
pub const MAX_SCAN_DEPTH: u8 = 3; // PIC 9(01)

/// Index of all active "Owners" on the macOS system:
/// - Installed `.app` bundles (bundle IDs, app names, display names, executables, vendor namespaces)
/// - CLI binaries discoverable via `$PATH` and standard macOS developer bin directories
#[derive(Default, Debug)]
pub struct OwnerIndex {
    pub bundle_ids: BTreeSet<String>,
    pub app_names: BTreeSet<String>,
    pub vendor_namespaces: BTreeSet<String>,
    pub cli_binaries: BTreeSet<String>,
    pub app_bundle_count: usize,
    pub cli_binary_count: usize,
    pub partial_errors: Vec<(PathBuf, String)>,
}

impl OwnerIndex {
    pub fn total_roots(&self) -> usize {
        self.app_bundle_count + self.cli_binary_count
    }

    pub fn build(home: &Path) -> Self {
        let mut index = Self::default();

        // 1. Bounded depth-3 recursive walk of macOS application roots (pruned at .app boundaries)
        let app_roots = [
            PathBuf::from("/Applications"),
            PathBuf::from("/System/Applications"),
            PathBuf::from("/System/Library/CoreServices"),
            home.join("Applications"),
        ];

        for root in &app_roots {
            index.step_1100_walk_app_dir(root, 0);
        }

        // 2. Index CLI binaries from $PATH + standard macOS bin directories
        let mut bin_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        if let Some(path_var) = env::var_os("PATH") {
            for dir in env::split_paths(&path_var) {
                if !dir.as_os_str().is_empty() {
                    bin_dirs.insert(dir);
                }
            }
        }
        bin_dirs.insert(PathBuf::from("/opt/homebrew/bin"));
        bin_dirs.insert(PathBuf::from("/usr/local/bin"));
        bin_dirs.insert(home.join(".cargo").join("bin"));
        bin_dirs.insert(home.join(".local").join("bin"));

        for dir in &bin_dirs {
            index.step_1120_scan_path_bins(dir);
        }

        // 3. Index Homebrew Caskroom names if present
        for cask_dir in [
            Path::new("/opt/homebrew/Caskroom"),
            Path::new("/usr/local/Caskroom"),
        ] {
            if let Ok(entries) = fs::read_dir(cask_dir) {
                for entry in entries.flatten() {
                    if let Some(name) = entry.file_name().to_str() {
                        if !name.starts_with('.') {
                            index.insert_name(name);
                        }
                    }
                }
            }
        }

        index
    }

    /// PROCEDURE DIVISION: `step_1100_walk_app_dir()`
    /// Bounded depth-3 recursive `.app` scanner:
    /// 1. Uses `entry.file_type()` (`d_type`) to avoid extra `stat()` syscalls on APFS.
    /// 2. Immediately skips symlinks, non-directories, and hidden dotfiles.
    /// 3. Strictly prunes at `.app` boundaries (never descends into `.app` internals).
    pub fn step_1100_walk_app_dir(&mut self, dir: &Path, depth: u8) {
        if depth > MAX_SCAN_DEPTH {
            return;
        }

        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(err) => {
                if err.kind() == ErrorKind::PermissionDenied {
                    self.partial_errors
                        .push((dir.to_path_buf(), format!("permission denied: {err}")));
                }
                return;
            }
        };

        for entry in entries.flatten() {
            // Read d_type directly via file_type() to avoid extra stat() syscalls on APFS.
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }

            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();

            // Skip hidden folders (dotfiles)
            if name.starts_with('.') {
                continue;
            }

            let path = entry.path();

            // PRUNE POINT: Found an `.app` bundle — index it and DO NOT recurse inside.
            if name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".app") {
                let app_stem = &name[..name.len() - 4];
                self.insert_name(app_stem);
                self.step_1110_index_bundle_plist(&path);

                // If nested (depth > 0), index the parent folder name as a vendor owner
                if depth > 0 {
                    if let Some(parent_name) = dir.file_name().and_then(|n| n.to_str()) {
                        let parent_lower = parent_name.to_ascii_lowercase();
                        if parent_lower != "applications"
                            && parent_lower != "utilities"
                            && parent_lower != "coreservices"
                        {
                            self.insert_vendor(parent_name);
                        }
                    }
                }
                continue;
            }

            // Recurse into vendor subfolders up to MAX_SCAN_DEPTH
            if depth < MAX_SCAN_DEPTH {
                let before_count = self.app_bundle_count;
                self.step_1100_walk_app_dir(&path, depth + 1);
                // If this intermediate vendor folder contained nested .app bundles
                // (e.g., /Applications/Autodesk/maya2027/Maya.app), index "autodesk".
                if self.app_bundle_count > before_count {
                    let folder_lower = name.to_ascii_lowercase();
                    if folder_lower != "utilities" && folder_lower != "coreservices" {
                        self.insert_vendor(&name);
                    }
                }
            }
        }
    }

    /// PROCEDURE DIVISION: `step_1110_index_bundle_plist()`
    fn step_1110_index_bundle_plist(&mut self, app_path: &Path) {
        self.app_bundle_count += 1;

        let plist_path = app_path.join("Contents").join("Info.plist");
        if !plist_path.exists() {
            return;
        }

        match parse_info_plist(&plist_path) {
            Ok(meta) => {
                if let Some(bid) = meta.bundle_id {
                    self.insert_bundle_id(&bid);
                }
                if let Some(name) = meta.bundle_name {
                    self.insert_name(&name);
                }
                if let Some(display) = meta.display_name {
                    self.insert_name(&display);
                }
                if let Some(exec) = meta.executable {
                    self.insert_name(&exec);
                }
            }
            Err(reason) => {
                self.partial_errors.push((plist_path, reason));
            }
        }
    }

    /// PROCEDURE DIVISION: `step_1120_scan_path_bins()`
    fn step_1120_scan_path_bins(&mut self, dir: &Path) {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(err) => {
                if err.kind() == ErrorKind::PermissionDenied {
                    self.partial_errors
                        .push((dir.to_path_buf(), format!("permission denied: {err}")));
                }
                return;
            }
        };

        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(s) = name.to_str() {
                if s.starts_with('.') {
                    continue;
                }
                let lower = s.to_ascii_lowercase();
                if self.cli_binaries.insert(lower) {
                    self.cli_binary_count += 1;
                }
                let compact = normalize_token(s);
                if compact.len() >= 3 {
                    self.cli_binaries.insert(compact);
                }
            }
        }
    }

    pub fn insert_bundle_id(&mut self, bundle_id: &str) {
        let lower = bundle_id.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return;
        }
        self.bundle_ids.insert(lower.clone());

        // Split reverse-DNS bundle ID (e.g., `com.autodesk.maya`) to index vendor & product
        let parts: Vec<&str> = lower.split('.').filter(|p| !p.is_empty()).collect();
        if parts.len() >= 2 {
            let vendor = parts[1];
            if vendor.len() > 2 && vendor != "apple" && !is_generic_tld_or_token(vendor) {
                self.insert_vendor(vendor);
            }
        }
        if parts.len() >= 3 {
            let product = parts[2];
            if product.len() > 2 && !is_generic_tld_or_token(product) {
                self.app_names.insert(product.to_string());
                self.app_names.insert(normalize_token(product));
            }
        }
    }

    pub fn insert_vendor(&mut self, vendor: &str) {
        let trimmed = vendor.trim();
        if trimmed.is_empty() {
            return;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.len() > 2 && lower != "apple" && !is_generic_tld_or_token(&lower) {
            self.vendor_namespaces.insert(lower);
        }
        let compact = normalize_token(trimmed);
        if compact.len() > 2 && compact != "apple" && !is_generic_tld_or_token(&compact) {
            self.vendor_namespaces.insert(compact);
        }
    }

    pub fn insert_name(&mut self, name: &str) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }
        let lower = trimmed.to_ascii_lowercase();
        self.app_names.insert(lower);
        let compact = normalize_token(trimmed);
        if compact.len() >= 2 {
            self.app_names.insert(compact);
        }
    }

    /// PROCEDURE DIVISION: `step_1130_resolve_owner_match()`
    pub fn has_owner(&self, entry_name: &str) -> bool {
        let cleaned = strip_known_suffixes(entry_name);
        let lower = cleaned.to_ascii_lowercase();
        let compact = normalize_token(cleaned);

        for candidate in bundle_id_candidates(&lower) {
            if self.bundle_ids.contains(&candidate) {
                return true;
            }
            for owned in &self.bundle_ids {
                if candidate.starts_with(owned)
                    && candidate
                        .as_bytes()
                        .get(owned.len())
                        .copied()
                        .map(|b| b == b'.' || b == b'-' || b == b'_')
                        .unwrap_or(false)
                {
                    return true;
                }
            }
        }

        if self.app_names.contains(&lower)
            || self.vendor_namespaces.contains(&lower)
            || self.cli_binaries.contains(&lower)
        {
            return true;
        }

        if compact.len() >= 2
            && (self.app_names.contains(&compact)
                || self.vendor_namespaces.contains(&compact)
                || self.cli_binaries.contains(&compact))
        {
            return true;
        }

        let parts: Vec<&str> = lower.split('.').filter(|p| !p.is_empty()).collect();
        if parts.len() >= 3 {
            let vendor = parts[1];
            let product = parts[2];
            if self.vendor_namespaces.contains(vendor)
                && (self.app_names.contains(product)
                    || self.app_names.contains(&normalize_token(product)))
            {
                return true;
            }
        }

        false
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
struct PlistMeta {
    bundle_id: Option<String>,
    bundle_name: Option<String>,
    display_name: Option<String>,
    executable: Option<String>,
}

fn parse_info_plist(path: &Path) -> Result<PlistMeta, String> {
    let raw = fs::read(path).map_err(|e| format!("unreadable Info.plist: {e}"))?;
    let xml = if raw.starts_with(b"bplist00") {
        let output = Command::new("/usr/bin/plutil")
            .args(["-convert", "xml1", "-o", "-"])
            .arg(path)
            .output()
            .map_err(|e| format!("plutil failed on Info.plist: {e}"))?;
        if !output.status.success() {
            return Err("plutil returned non-zero status on binary Info.plist".to_string());
        }
        String::from_utf8_lossy(&output.stdout).into_owned()
    } else {
        String::from_utf8_lossy(&raw).into_owned()
    };

    Ok(extract_plist_keys(&xml))
}

fn extract_plist_keys(xml: &str) -> PlistMeta {
    let mut meta = PlistMeta::default();
    let mut cursor = xml;

    while let Some(key_start) = cursor.find("<key>") {
        let after_key_open = &cursor[key_start + 5..];
        let Some(key_end) = after_key_open.find("</key>") else {
            break;
        };
        let key = after_key_open[..key_end].trim();
        let after_key = &after_key_open[key_end + 6..];

        let target_field = match key {
            "CFBundleIdentifier" => Some(&mut meta.bundle_id),
            "CFBundleName" => Some(&mut meta.bundle_name),
            "CFBundleDisplayName" => Some(&mut meta.display_name),
            "CFBundleExecutable" => Some(&mut meta.executable),
            _ => None,
        };

        if let Some(slot) = target_field {
            if let Some(val) = parse_next_xml_string(after_key) {
                *slot = Some(val);
            }
        }

        cursor = after_key;
    }

    meta
}

fn parse_next_xml_string(s: &str) -> Option<String> {
    let trimmed = s.trim_start();
    if let Some(rest) = trimmed.strip_prefix("<string>") {
        let end = rest.find("</string>")?;
        return Some(decode_xml_entities(rest[..end].trim()));
    }
    None
}

fn decode_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

pub fn strip_known_suffixes(name: &str) -> &str {
    for suffix in [".savedState", ".plist", ".app", ".binarycookies"] {
        if let Some(stripped) = name.strip_suffix(suffix) {
            return stripped;
        }
    }
    name
}

fn bundle_id_candidates(lower: &str) -> Vec<String> {
    let mut out = vec![lower.to_string()];

    for prefix in ["group.", "systemgroup."] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            out.push(rest.to_string());
        }
    }

    if let Some((prefix, rest)) = lower.split_once('.') {
        if prefix.len() == 10 && prefix.chars().all(|c| c.is_ascii_alphanumeric()) {
            out.push(rest.to_string());
            if let Some(inner) = rest.strip_prefix("group.") {
                out.push(inner.to_string());
            }
        }
    }

    out
}

pub fn normalize_token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_generic_tld_or_token(token: &str) -> bool {
    matches!(
        token,
        "com" | "org" | "net" | "app" | "mac" | "macos" | "ios" | "dev" | "io" | "co" | "inc"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xml_info_plist() {
        let sample = r#"
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0">
        <dict>
            <key>CFBundleIdentifier</key>
            <string>com.example.GhostApp</string>
            <key>CFBundleName</key>
            <string>Ghost &amp; Friends</string>
            <key>CFBundleExecutable</key>
            <string>GhostApp</string>
        </dict>
        </plist>
        "#;
        let meta = extract_plist_keys(sample);
        assert_eq!(meta.bundle_id.as_deref(), Some("com.example.GhostApp"));
        assert_eq!(meta.bundle_name.as_deref(), Some("Ghost & Friends"));
        assert_eq!(meta.executable.as_deref(), Some("GhostApp"));
    }

    #[test]
    fn matches_owners_and_detects_dangling() {
        let mut idx = OwnerIndex::default();
        idx.insert_bundle_id("com.spotify.client");
        idx.insert_name("Spotify");
        idx.cli_binaries.insert("ripgrep".to_string());

        assert!(idx.has_owner("com.spotify.client"));
        assert!(idx.has_owner("com.spotify.client.plist"));
        assert!(idx.has_owner("com.spotify.client.savedState"));
        assert!(idx.has_owner("com.spotify.client.ShipIt"));
        assert!(idx.has_owner("group.com.spotify.client"));
        assert!(idx.has_owner("ABCDEF1234.com.spotify.client"));
        assert!(idx.has_owner("Spotify"));
        assert!(idx.has_owner("ripgrep"));

        assert!(!idx.has_owner("com.deleted.vaporware"));
        assert!(!idx.has_owner("Vaporware.savedState"));
    }

    #[test]
    fn scans_nested_vendor_suites_and_prunes_at_app_and_dotfiles() {
        let base = std::env::temp_dir().join(format!("tgc_nested_prune_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        // Depth 2 nested suite: Autodesk/maya2027/Maya.app
        let nested_app = base.join("Autodesk/maya2027/Maya.app/Contents");
        fs::create_dir_all(&nested_app).unwrap();
        fs::write(
            nested_app.join("Info.plist"),
            r#"<plist><dict><key>CFBundleIdentifier</key><string>com.autodesk.Maya</string></dict></plist>"#,
        )
        .unwrap();

        // Embedded helper inside Maya.app MUST be pruned (never counted as a separate app)
        let inner_helper = base.join("Autodesk/maya2027/Maya.app/Contents/Helpers/InnerHelper.app");
        fs::create_dir_all(&inner_helper).unwrap();

        // Hidden folder MUST be skipped
        let hidden_app = base.join(".HiddenVendor/Hidden.app");
        fs::create_dir_all(&hidden_app).unwrap();

        // Depth 4 (beyond MAX_SCAN_DEPTH=3) MUST be ignored
        let too_deep = base.join("A/B/C/D/TooDeep.app");
        fs::create_dir_all(&too_deep).unwrap();

        let mut idx = OwnerIndex::default();
        idx.step_1100_walk_app_dir(&base, 0);

        assert_eq!(idx.app_bundle_count, 1, "must prune inside .app, skip dotfiles, and cap depth 3");
        assert!(idx.has_owner("com.autodesk.Maya"));
        assert!(idx.has_owner("Autodesk"));
        assert!(idx.has_owner("Maya"));
        assert!(!idx.has_owner("InnerHelper"));
        assert!(!idx.has_owner("Hidden"));
        assert!(!idx.has_owner("TooDeep"));

        let _ = fs::remove_dir_all(&base);
    }
}
