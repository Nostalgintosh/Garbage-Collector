//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-ROOTS
//!   VERSION:      y2026.9 SV v1.0.0-rc.2
//!   REMARKS:      MACOS `.app` BUNDLE (BOUNDED DEPTH-3, D_TYPE PRUNED)
//!                 & `$PATH` ACTIVE OWNER INDEXER.
//!
//! ENVIRONMENT DIVISION.
//!   INPUT-OUTPUT SECTION.
//!     FILE-CONTROL.
//!       SELECT APP-ROOTS  ASSIGN TO "/Applications", "/System/Applications", "~/Applications".
//!       SELECT PATH-BINS  ASSIGN TO "$PATH" + default_bin_dirs() (Homebrew, ~/.*/bin, nvm, Python.framework, ...).
//!       SELECT LAUNCHD    ASSIGN TO "/System/Library/Launch{Agents,Daemons}", "/Library/Launch{Agents,Daemons}".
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
//!   step_1150_index_launchd_labels()
//! ======================================================================

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Cap Info.plist reads at 4 MiB so a hostile or corrupt plist cannot OOM owner indexing.
const MAX_PLIST_BYTES: usize = 4 * 1024 * 1024;

// WORKING-STORAGE CONSTANTS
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
    /// Apple framework and daemon names (exact-match owners only).
    pub system_names: BTreeSet<String>,
    /// Compact names of third-party apps (outside `/System`), used for vendor-folder children.
    pub installed_app_names: BTreeSet<String>,
    indexing_system: bool,
    pub app_bundle_count: usize,
    pub cli_binary_count: usize,
    pub app_root_errors: usize,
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
            index.indexing_system = root.starts_with("/System");
            index.step_1100_walk_app_dir(root, 0);
        }
        index.indexing_system = false;

        // 2. Index CLI binaries from $PATH + standard macOS bin directories
        let mut bin_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        if let Some(path_var) = env::var_os("PATH") {
            for dir in env::split_paths(&path_var) {
                if !dir.as_os_str().is_empty() && dir.is_absolute() {
                    bin_dirs.insert(dir);
                }
            }
        }
        // launchd starts jobs with a minimal PATH (/usr/bin:/bin:/usr/sbin:/sbin), so the
        // standard install locations are always indexed, whatever $PATH holds.
        bin_dirs.extend(default_bin_dirs(home));

        for dir in &bin_dirs {
            index.step_1120_scan_path_bins(dir);
        }

        // 3. Index launchd job labels (Apple daemons + installed vendor helper services)
        for dir in [
            "/System/Library/LaunchAgents",
            "/System/Library/LaunchDaemons",
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons",
        ] {
            index.step_1150_index_launchd_labels(Path::new(dir));
        }

        // 4. Index Apple framework names: system services keep ~/Library state under their
        //    framework name (`DifferentialPrivacy`, `SiriTTS`, `CoreSimulator`, ...).
        for dir in [
            "/System/Library/Frameworks",
            "/System/Library/PrivateFrameworks",
            "/Library/Developer/PrivateFrameworks",
        ] {
            index.step_1160_index_framework_names(Path::new(dir));
        }

        // 5. Index Homebrew Caskroom names if present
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
                    self.app_root_errors += 1;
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
            let name_bytes = name.as_bytes();
            if name_bytes.len() > 4 && name_bytes[name_bytes.len() - 4..].eq_ignore_ascii_case(b".app")
            {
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
                self.app_root_errors += 1;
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
                    self.app_root_errors += 1;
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

    /// PROCEDURE DIVISION: `step_1150_index_launchd_labels()`
    /// Indexes installed launchd job labels from their `<label>.plist` file names.
    /// - `com.apple.<daemon>`: the daemon name becomes an owner (e.g. `familycircled`),
    ///   because Apple daemons keep ~/Library state under names without a `com.apple.` prefix.
    /// - Third-party labels are owned as exact bundle IDs only (never as a whole vendor),
    ///   so a leftover helper daemon cannot shield an entire uninstalled vendor namespace.
    pub fn step_1150_index_launchd_labels(&mut self, dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(label) = name.to_str().and_then(|n| n.strip_suffix(".plist")) else {
                continue;
            };
            self.insert_launchd_label(label);
        }
    }

    /// PROCEDURE DIVISION: `step_1160_index_framework_names()`
    pub fn step_1160_index_framework_names(&mut self, dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(stem) = name.to_str().and_then(|n| n.strip_suffix(".framework")) {
                if stem.len() > 2 {
                    self.insert_system_name(stem);
                }
            }
        }
    }

    /// Owner check for an on-disk entry: the entry name itself, or — for vendor/company
    /// folders such as `Application Support/Toge Productions/CoffeeTalk` — any of its
    /// first 64 immediate children.
    pub fn owns_path(&self, path: &Path) -> bool {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return true; // unnamed path: never treat as dangling
        };
        if self.has_owner(name) {
            return true;
        }
        let is_dir = fs::symlink_metadata(path).map(|m| m.is_dir()).unwrap_or(false);
        if !is_dir {
            return false;
        }
        let children = match fs::read_dir(path) {
            Ok(c) => c,
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                // Unreadable vendor directory: err toward keeping rather than quarantining.
                return true;
            }
            Err(_) => return false,
        };
        children
            .flatten()
            .take(64)
            .filter_map(|c| c.file_name().to_str().map(str::to_string))
            .filter(|c| !c.starts_with('.'))
            .any(|c| self.names_installed_app(&c))
    }

    /// Strict match used for children of vendor folders: the child must name an installed
    /// app or bundle ID exactly (generic children like `Cache` or `logs` never match).
    fn names_installed_app(&self, child: &str) -> bool {
        let cleaned = strip_known_suffixes(child);
        let lower = cleaned.to_ascii_lowercase();
        let compact = normalize_token(cleaned);
        self.bundle_ids.contains(&lower)
            || (compact.len() >= 6 && self.installed_app_names.contains(&compact))
    }

    fn insert_system_name(&mut self, name: &str) {
        self.system_names.insert(name.to_ascii_lowercase());
        let compact = normalize_token(name);
        if compact.len() > 2 {
            self.system_names.insert(compact);
        }
    }

    pub fn insert_launchd_label(&mut self, label: &str) {
        let lower = label.trim().to_ascii_lowercase();
        if lower.is_empty() || lower.starts_with('.') {
            return;
        }
        if let Some(rest) = lower.strip_prefix("com.apple.") {
            for segment in rest.split('.').filter(|p| p.len() > 2) {
                if !is_generic_tld_or_token(segment) {
                    self.insert_system_name(segment);
                }
            }
            return;
        }
        self.bundle_ids.insert(lower);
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
        if !self.indexing_system && compact.len() >= 6 {
            self.installed_app_names.insert(compact.clone());
        }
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
            || self.system_names.contains(&lower)
            || self.system_names.contains(&compact)
        {
            return true;
        }

        if compact.len() >= 2
            && (self.app_names.contains(&compact)
                || self.vendor_namespaces.contains(&compact)
                || self.cli_binaries.contains(&compact)
                || self.system_names.contains(&compact))
        {
            return true;
        }

        // Reverse-DNS vendor ownership: any `<tld>.<vendor>.*` entry (including team-ID and
        // `group.` prefixed forms) is owned while that vendor has an installed app. This keeps
        // vendor helpers such as `com.adobe.cc.Install` or `com.microsoft.EdgeUpdater` safe
        // while the vendor's suite is installed. Errs toward keeping, never toward deleting.
        for candidate in bundle_id_candidates(&lower) {
            if let Some(vendor) = reverse_dns_vendor(&candidate) {
                if self.vendor_namespaces.contains(vendor)
                    || self.vendor_namespaces.contains(&normalize_token(vendor))
                {
                    return true;
                }
            }
        }

        // Product-only match for long, specific product segments whose vendor never appears in an
        // installed bundle ID (e.g. Steam launchers: `com.TogeProductions.CoffeeTalk` while
        // `Coffee Talk.app` is installed without a CFBundleIdentifier).
        for candidate in bundle_id_candidates(&lower) {
            if reverse_dns_vendor(&candidate).is_some() {
                for product in candidate.split('.').skip(2) {
                    let product = normalize_token(product);
                    if product.len() >= 8
                        && (self.app_names.contains(&product)
                            || self
                                .installed_app_names
                                .iter()
                                .any(|a| a.starts_with(&product)))
                    {
                        return true;
                    }
                }
            }
        }

        // Free-form names (`Adobe Photoshop 2027 Settings`, `claude-cli-nodejs`): owned when a
        // leading run of words names an installed app, vendor, or CLI binary.
        if reverse_dns_vendor(&lower).is_none() {
            let tokens: Vec<&str> = lower
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|t| !t.is_empty())
                .collect();
            let mut prefix = String::new();
            for token in tokens {
                prefix.push_str(token);
                if prefix.len() < 3 || is_generic_tld_or_token(&prefix) {
                    continue;
                }
                if self.app_names.contains(&prefix)
                    || self.vendor_namespaces.contains(&prefix)
                    || self.cli_binaries.contains(&prefix)
                {
                    return true;
                }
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
    let meta = fs::symlink_metadata(path).map_err(|e| format!("unreadable Info.plist: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("refusing non-regular or symlinked Info.plist".to_string());
    }
    let file = File::open(path).map_err(|e| format!("unreadable Info.plist: {e}"))?;
    let mut raw = Vec::new();
    file.take((MAX_PLIST_BYTES as u64) + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("unreadable Info.plist: {e}"))?;
    if raw.len() > MAX_PLIST_BYTES {
        return Err("Info.plist exceeds 4 MiB limit".to_string());
    }

    let xml = if raw.starts_with(b"bplist00") {
        let output = Command::new("/usr/bin/plutil")
            .args(["-convert", "xml1", "-o", "-", "--"])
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
    let mut dict_depth: usize = 0;
    let mut pos: usize = 0;
    let bytes = xml.as_bytes();

    while pos < bytes.len() {
        let Some(rel_lt) = xml[pos..].find('<') else {
            break;
        };
        let i = pos + rel_lt;
        let rest = &xml[i..];

        // Skip XML comments so commented-out <key>/<dict> tags are ignored.
        if rest.starts_with("<!--") {
            if let Some(end) = rest.find("-->") {
                pos = i + end + 3;
                continue;
            }
            break;
        }
        if rest.starts_with("<dict>") || rest.starts_with("<dict ") {
            if let Some(gt) = rest.find('>') {
                if !rest[..gt].ends_with('/') {
                    dict_depth = dict_depth.saturating_add(1);
                }
                pos = i + gt + 1;
                continue;
            }
            break;
        }
        if rest.starts_with("</dict>") {
            dict_depth = dict_depth.saturating_sub(1);
            pos = i + 7;
            continue;
        }
        if dict_depth == 1 && rest.starts_with("<key>") {
            let after_open = &rest[5..];
            let Some(key_end) = after_open.find("</key>") else {
                break;
            };
            let key = after_open[..key_end].trim();
            let after_key = &after_open[key_end + 6..];

            let target_field = match key {
                "CFBundleIdentifier" => Some(&mut meta.bundle_id),
                "CFBundleName" => Some(&mut meta.bundle_name),
                "CFBundleDisplayName" => Some(&mut meta.display_name),
                "CFBundleExecutable" => Some(&mut meta.executable),
                _ => None,
            };

            if let Some(slot) = target_field {
                if slot.is_none() {
                    if let Some(val) = parse_next_xml_string(after_key) {
                        *slot = Some(val);
                    }
                }
            }
            pos = i + 5 + key_end + 6;
            continue;
        }

        pos = i + 1;
    }

    meta
}

fn parse_next_xml_string(s: &str) -> Option<String> {
    let mut trimmed = s.trim_start();
    while let Some(after_comment) = trimmed.strip_prefix("<!--") {
        let end = after_comment.find("-->")?;
        trimmed = after_comment[end + 3..].trim_start();
    }
    if let Some(rest) = trimmed.strip_prefix("<string>") {
        let end = rest.find("</string>")?;
        return Some(decode_xml_entities(rest[..end].trim()));
    }
    None
}

fn decode_xml_entities(s: &str) -> String {
    // Decode &amp; LAST so &amp;lt; becomes &lt; instead of double-decoding to <.
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

pub fn strip_known_suffixes(name: &str) -> &str {
    let bytes = name.as_bytes();
    for suffix in [
        b".savedstate".as_slice(),
        b".plist",
        b".app",
        b".binarycookies",
    ] {
        if bytes.len() >= suffix.len()
            && bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
        {
            return &name[..bytes.len() - suffix.len()];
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

/// PROCEDURE DIVISION: standard CLI install locations, indexed independently of `$PATH`
/// so unattended launchd runs see the same owners as an interactive shell.
pub fn default_bin_dirs(home: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = [
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/usr/local/go/bin",
        "/usr/local/share/dotnet",
        "/opt/local/bin", // MacPorts
        "/Library/Apple/usr/bin",
        "/System/Cryptexes/App/usr/bin",
        // Apple per-user daemons (e.g. `icloudmailagent`) keep ~/Library state under their binary name.
        "/usr/libexec",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();

    for rel in ["go/bin", ".dotnet/tools", ".npm-global/bin", ".local/bin"] {
        dirs.push(home.join(rel));
    }

    // Every `~/.<tool>/bin` (cargo, bun, deno, opencode, lmstudio, ...)
    if let Ok(entries) = fs::read_dir(home) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_str().is_some_and(|n| n.starts_with('.')) {
                let bin = entry.path().join("bin");
                if bin.is_dir() {
                    dirs.push(bin);
                }
            }
        }
    }

    // Versioned toolchains: every installed Python.framework and nvm Node version
    for (base, suffix) in [
        (PathBuf::from("/Library/Frameworks/Python.framework/Versions"), "bin"),
        (home.join(".nvm/versions/node"), "bin"),
    ] {
        if let Ok(entries) = fs::read_dir(&base) {
            for entry in entries.flatten() {
                let bin = entry.path().join(suffix);
                if bin.is_dir() {
                    dirs.push(bin);
                }
            }
        }
    }

    dirs
}

/// Returns the vendor segment of a reverse-DNS identifier (`com.adobe.cc` -> `adobe`).
/// The first segment must look like a domain suffix (2–4 ASCII letters).
fn reverse_dns_vendor(lower: &str) -> Option<&str> {
    let mut parts = lower.split('.');
    let tld = parts.next()?;
    let vendor = parts.next()?;
    let tld_like = (2..=4).contains(&tld.len()) && tld.chars().all(|c| c.is_ascii_lowercase());
    if tld_like && vendor.len() > 2 && vendor != "apple" && !is_generic_tld_or_token(vendor) {
        Some(vendor)
    } else {
        None
    }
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
    fn installed_vendor_helpers_and_settings_folders_are_owned() {
        let mut idx = OwnerIndex::default();
        // Installed: Photoshop 2027, Edge, Proton Drive, Maya; `claude` CLI on PATH.
        idx.insert_name("Adobe Photoshop 2027");
        idx.insert_bundle_id("com.adobe.Photoshop");
        idx.insert_bundle_id("com.microsoft.edgemac");
        idx.insert_bundle_id("ch.protonmail.drive");
        idx.insert_bundle_id("com.autodesk.Maya");
        idx.cli_binaries.insert("claude".to_string());

        // Vendor helpers of installed suites (regression: flagged in the v0.1.0 audit)
        assert!(idx.has_owner("com.adobe.cc.Install"));
        assert!(idx.has_owner("com.adobe.crashreporter"));
        assert!(idx.has_owner("com.microsoft.EdgeUpdater"));
        assert!(idx.has_owner("2SB5Z68H26.ch.protonmail.protondrive"));
        assert!(idx.has_owner("group.ch.protonmail.protondrive"));
        assert!(idx.has_owner("com.autodesk.adsklicensingagent"));
        // Free-form settings / cache folders
        assert!(idx.has_owner("Adobe Photoshop 2027 Settings"));
        assert!(idx.has_owner("claude-cli-nodejs"));

        // Steam launcher without a bundle ID: product-only match on a specific name
        idx.insert_name("Coffee Talk");
        idx.insert_name("60 Seconds! Reatomized");
        assert!(idx.has_owner("com.TogeProductions.CoffeeTalk.plist"));
        assert!(idx.has_owner("com.Robot-Gentleman.60SecondsReatomized"));
        idx.insert_name("SimCity 4 Deluxe");
        assert!(idx.has_owner("com.aspyr.simcity4.steam.plist"));

        // Uninstalled vendors stay dangling
        assert!(!idx.has_owner("com.docker.docker"));
        assert!(!idx.has_owner("group.com.docker"));
        assert!(!idx.has_owner("Cursor"));
        assert!(!idx.has_owner("cursor-compile-cache"));
        assert!(!idx.has_owner("com.deleted.vaporware"));
    }

    #[test]
    fn vendor_folder_owned_only_by_a_specific_installed_child() {
        let base = std::env::temp_dir().join(format!("tgc_vendor_child_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let toge = base.join("Toge Productions");
        let dead = base.join("Code");
        fs::create_dir_all(toge.join("CoffeeTalk")).unwrap();
        for child in ["Cache", "logs", "User", "Crashpad", "sentry", "autosave", "AddressBook"] {
            fs::create_dir_all(dead.join(child)).unwrap();
        }

        let mut idx = OwnerIndex::default();
        idx.insert_name("Coffee Talk");
        idx.insert_name("Cache");
        idx.insert_bundle_id("com.example.autosave"); // bundle product, not an app name
        idx.cli_binaries.insert("sentry".to_string());
        idx.indexing_system = true;
        idx.insert_name("AddressBook"); // Apple app under /System: not a vendor-folder owner
        idx.indexing_system = false;

        assert!(idx.owns_path(&toge));
        assert!(!idx.owns_path(&dead), "generic children must not shield a dead app folder");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked = base.join("LockedVendor");
            fs::create_dir_all(&locked).unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
            let owned = idx.owns_path(&locked);
            let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o755));
            assert!(
                owned,
                "unreadable vendor folder (PermissionDenied) must err toward keeping"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn default_bin_dirs_cover_user_toolchains_without_path() {
        let home = std::env::temp_dir().join(format!("tgc_bin_dirs_{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        for d in [".cargo/bin", ".opencode/bin", ".nvm/versions/node/v20.0.0/bin", "go/bin"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        fs::create_dir_all(home.join(".config")).unwrap(); // dot-dir without bin: ignored

        let dirs = default_bin_dirs(&home);
        for expected in [
            home.join(".cargo/bin"),
            home.join(".opencode/bin"),
            home.join(".nvm/versions/node/v20.0.0/bin"),
            home.join(".local/bin"),
            home.join("go/bin"),
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/libexec"),
        ] {
            assert!(dirs.contains(&expected), "missing {}", expected.display());
        }
        assert!(!dirs.contains(&home.join(".config/bin")));

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn launchd_labels_own_apple_daemons_and_exact_helpers_only() {
        let mut idx = OwnerIndex::default();
        idx.insert_launchd_label("com.apple.familycircled");
        idx.insert_launchd_label("com.apple.icloudmailagent");
        idx.insert_launchd_label("com.docker.vmnetd");

        assert!(idx.has_owner("familycircled"));
        assert!(idx.has_owner("familycircled.plist"));
        assert!(idx.has_owner("icloudmailagent"));
        assert!(idx.has_owner("com.docker.vmnetd"));
        // A leftover helper daemon must not shield the whole vendor namespace.
        assert!(!idx.has_owner("com.docker.docker"));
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

    #[test]
    fn plist_parser_ignores_nested_dicts_comments_and_avoids_double_unescape() {
        let sample = r#"
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0">
        <dict>
            <!-- <key>CFBundleIdentifier</key><string>com.comment.fake</string> -->
            <key>CFBundleIdentifier</key>
            <string>com.real.App</string>
            <key>CFBundleName</key>
            <string>AT&amp;amp;lt;T</string>
            <key>CFBundleDocumentTypes</key>
            <array>
                <dict>
                    <key>CFBundleIdentifier</key>
                    <string>com.nested.override</string>
                    <key>CFBundleName</key>
                    <string>NestedDocName</string>
                </dict>
            </array>
        </dict>
        </plist>
        "#;
        let meta = extract_plist_keys(sample);
        assert_eq!(meta.bundle_id.as_deref(), Some("com.real.App"));
        assert_eq!(meta.bundle_name.as_deref(), Some("AT&amp;lt;T"));

        // Verify symlinked Info.plist is refused
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let base = std::env::temp_dir().join(format!("tgc_plist_sym_{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir_all(&base).unwrap();
            let real = base.join("real.plist");
            fs::write(&real, sample).unwrap();
            let link = base.join("Info.plist");
            symlink(&real, &link).unwrap();
            assert!(parse_info_plist(&link).is_err());
            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn multibyte_utf8_folders_do_not_panic_and_suffix_strip_is_case_insensitive() {
        let base = std::env::temp_dir().join(format!("tgc_utf8_roots_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);

        // Multi-byte UTF-8 directory names where `len - 4` is not a char boundary:
        // "🦀x" (5 bytes), "ééa" (5 bytes), "日本語" (9 bytes), plus a valid "🦀.app".
        for dir in ["🦀x", "ééa", "日本語", "🦀.app/Contents"] {
            fs::create_dir_all(base.join(dir)).unwrap();
        }

        let mut idx = OwnerIndex::default();
        idx.step_1100_walk_app_dir(&base, 0);
        assert_eq!(idx.app_bundle_count, 1);
        assert!(idx.has_owner("🦀"));

        assert_eq!(strip_known_suffixes("Safari.savedState"), "Safari");
        assert_eq!(strip_known_suffixes("safari.savedstate"), "safari");
        assert_eq!(strip_known_suffixes("Foo.SAVEDSTATE"), "Foo");
        assert_eq!(strip_known_suffixes("Bar.Plist"), "Bar");
        assert_eq!(strip_known_suffixes("Baz.BINARYCOOKIES"), "Baz");

        let _ = fs::remove_dir_all(&base);
    }
}
