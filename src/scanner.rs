//**********************************************************************
//* IDENTIFICATION DIVISION.
//*   PROGRAM-ID.     TGCSCAN.
//*   VERSION.        y2026.1 SV v0.00.1.
//*   REMARKS.        ~/Library WALKER & MACOS SYSTEM SAFELIST FILTER.
//*
//* ENVIRONMENT DIVISION.
//*   INPUT-OUTPUT SECTION.
//*     FILE-CONTROL.
//*       SELECT LIBRARY-ROOT ASSIGN TO ~/Library/*.
//*
//* DATA DIVISION.
//*   WORKING-STORAGE SECTION.
//*     01 WS-SCAN-CATEGORIES  (9 MACOS LIBRARY SUBDIRECTORIES).
//*     01 WS-SCAN-SUMMARY     (DANGLING, OWNED, SAFELISTED, PROTECTED).
//*
//* PROCEDURE DIVISION.
//*   1000-SCAN-LIBRARY.
//*   2000-CHECK-SAFELIST.
//*   3000-COMPUTE-ENTRY-BYTES.
//**********************************************************************

use std::fs;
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
}

#[derive(Default, Debug)]
pub struct ScanSummary {
    pub dangling: Vec<DanglingRef>,
    pub total_inspected: usize,
    pub owned_count: usize,
    pub safelisted_count: usize,
    pub protected_count: usize,
}

pub fn scan_library(home: &Path, owners: &OwnerIndex, ledger: &Ledger) -> ScanSummary {
    let mut summary = ScanSummary::default();
    let library_root = home.join("Library");

    for &category in SCAN_CATEGORIES {
        let cat_dir = library_root.join(category);
        let entries = match fs::read_dir(&cat_dir) {
            Ok(e) => e,
            Err(_) => continue,
        };

        for entry in entries.flatten() {
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };

            // Never follow or delete symlinks in ~/Library.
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

            if owners.has_owner(&name) {
                summary.owned_count += 1;
                continue;
            }

            let size_bytes = entry_size_bytes(&path, 0);
            summary.dangling.push(DanglingRef {
                path,
                category,
                identifier,
                size_bytes,
            });
        }
    }

    summary
        .dangling
        .sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes).then_with(|| a.path.cmp(&b.path)));
    summary
}

/// Built-in macOS & system safelist. Items matching this filter are never
/// flagged as dangling references and never deleted by `tgc`.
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
            // Common developer toolchain caches that are not .app bundles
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

/// Computes total disk bytes for a file or directory without following symlinks.
fn entry_size_bytes(path: &Path, depth: usize) -> u64 {
    const MAX_DEPTH: usize = 16;
    if depth > MAX_DEPTH {
        return 0;
    }

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return 0,
    };

    if meta.file_type().is_symlink() {
        return 0;
    }

    if meta.is_file() {
        return meta.len();
    }

    if meta.is_dir() {
        let mut total = 0u64;
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                total = total.saturating_add(entry_size_bytes(&entry.path(), depth + 1));
            }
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
        assert!(!is_safelisted("com.deleted.vaporware"));
        assert!(!is_safelisted("Vaporware"));
    }
}
