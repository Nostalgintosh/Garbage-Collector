//! ======================================================================
//! IDENTIFICATION DIVISION.
//!   PROGRAM-ID:   TGC-LEDGER
//!   VERSION:      y2026.8 SV v1.0.0-rc.1
//!   REMARKS:      FIXED-WIDTH FLAT-FILE LEDGER (`ledger.dat`),
//!                 IGNORE LIST (`ignore.dat`), AND 30-DAY TTL ENGINE.
//!
//! ENVIRONMENT DIVISION.
//!   INPUT-OUTPUT SECTION.
//!     FILE-CONTROL.
//!       SELECT LEDGER-FILE ASSIGN TO "~/Library/Application Support/tgc/ledger.dat"
//!                          ORGANIZATION IS LINE SEQUENTIAL.
//!       SELECT IGNORE-FILE ASSIGN TO "~/Library/Application Support/tgc/ignore.dat"
//!                          ORGANIZATION IS LINE SEQUENTIAL.
//!
//! DATA DIVISION.
//!   FILE SECTION.
//!     FD LEDGER-FILE.
//!        01 LEDGER-RECORD.
//!           05 STATUS-CODE      PIC X(01).   (* 'Q' = QUARANTINED, 'P' = PROTECTED *)
//!           05 ORPHANED-EPOCH   PIC 9(10).   (* UNIX EPOCH FIRST SEEN DANGLING     *)
//!           05 LAST-SEEN-EPOCH  PIC 9(10).   (* UNIX EPOCH LAST CHECKED            *)
//!           05 SIZE-BYTES       PIC 9(15).   (* FOOTPRINT ON DISK IN BYTES         *)
//!           05 IDENTIFIER       PIC X(64).   (* NORMALIZED BUNDLE ID OR APP NAME   *)
//!           05 TARGET-PATH      PIC X(256).  (* ESCAPED FILESYSTEM PATH            *)
//!   WORKING-STORAGE SECTION.
//!     01 WS-DROP-TTL-SECS       PIC 9(07) VALUE 2592000.
//!
//! PROCEDURE DIVISION.
//!   1000-LOAD-LEDGER-FILE.
//!   2000-SAVE-LEDGER-ATOMIC.
//!   3000-LOAD-IGNORE-FILE.
//!   4000-RECONCILE-RECORDS.
//! ======================================================================

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard read caps to prevent OOM DoS on corrupted or hostile flat files.
const MAX_LEDGER_BYTES: usize = 64 * 1024 * 1024; // 64 MiB
const MAX_IGNORE_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
/// Maximum values representable in fixed-width PIC 9(10) and PIC 9(15) columns.
const MAX_PIC10_EPOCH: u64 = 9_999_999_999;
const MAX_PIC15_BYTES: u64 = 999_999_999_999_999;
static LEDGER_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

// ======================================================================
// DATA DIVISION — WORKING-STORAGE SECTION
// ======================================================================

/// 30-day quarantine TTL in seconds (`PIC 9(07) VALUE 2592000`).
pub const DROP_TTL_SECS: u64 = 2_592_000;

/// Fixed-width `ledger.dat` format header.
const LEDGER_HEADER: &str = "# TGC-LEDGER-DAT V1 FIXED-WIDTH";

/// Status code constants (`PIC X(01)`).
pub const STATUS_QUARANTINED: u8 = b'Q';
pub const STATUS_PROTECTED: u8 = b'P';

/// ENVIRONMENT DIVISION — File Descriptors (`FD`) mapping logical mainframe
/// DD names to concrete macOS filesystem paths.
#[derive(Clone, Debug)]
pub struct FileDescriptors {
    /// `FD LEDGER-FILE` -> `~/Library/Application Support/tgc/ledger.dat`
    pub ledger_file: PathBuf,
    /// `FD AUDIT-FILE`  -> `~/Library/Application Support/tgc/audit.log`
    pub audit_file: PathBuf,
    /// `FD IGNORE-FILE` -> `~/Library/Application Support/tgc/ignore.dat`
    pub ignore_file: PathBuf,
    /// `FD TRASH-DIR`   -> `~/.tgc_trash` (reversible staging area before 7-day purge)
    pub trash_dir: PathBuf,
}

impl FileDescriptors {
    pub fn resolve(home: &Path, cli_ledger: Option<PathBuf>) -> Self {
        Self::resolve_with(
            home,
            cli_ledger,
            std::env::var_os("TGC_DD_LEDGER"),
            std::env::var_os("TGC_DD_AUDIT"),
            std::env::var_os("TGC_DD_IGNORE"),
            std::env::var_os("TGC_DD_TRASH"),
        )
    }

    fn resolve_with(
        home: &Path,
        cli_ledger: Option<PathBuf>,
        ledger_env: Option<std::ffi::OsString>,
        audit_env: Option<std::ffi::OsString>,
        ignore_env: Option<std::ffi::OsString>,
        trash_env: Option<std::ffi::OsString>,
    ) -> Self {
        let base_dir = home.join("Library").join("Application Support").join("tgc");
        let non_empty = |val: Option<std::ffi::OsString>| {
            val.filter(|v| !v.is_empty()).map(PathBuf::from)
        };

        let ledger_file = cli_ledger
            .or_else(|| non_empty(ledger_env))
            .unwrap_or_else(|| base_dir.join("ledger.dat"));

        let audit_file = non_empty(audit_env).unwrap_or_else(|| base_dir.join("audit.log"));
        let ignore_file = non_empty(ignore_env).unwrap_or_else(|| base_dir.join("ignore.dat"));
        let trash_dir = non_empty(trash_env).unwrap_or_else(|| home.join(".tgc_trash"));

        Self {
            ledger_file,
            audit_file,
            ignore_file,
            trash_dir,
        }
    }
}

/// DATA DIVISION (`WORKING-STORAGE`) — Fixed-width record struct with explicit
/// COBOL `PIC` field widths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerRecord {
    pub status: u8,           // PIC X(01) — b'Q' (Quarantined) or b'P' (Protected/'static)
    pub orphaned_epoch: u64,  // PIC 9(10) — First observed dangling (or pinned) epoch
    pub last_seen_epoch: u64, // PIC 9(10) — Most recent check epoch
    pub size_bytes: u64,      // PIC 9(15) — Byte footprint on disk
    pub identifier: String,   // PIC X(64) — Normalized bundle ID or app name
    pub path: PathBuf,        // PIC X(256) — Target filesystem path (or protected target)
}

impl LedgerRecord {
    pub fn new_quarantined(
        path: PathBuf,
        identifier: String,
        orphaned_epoch: u64,
        last_seen_epoch: u64,
        size_bytes: u64,
    ) -> Self {
        Self {
            status: STATUS_QUARANTINED,
            orphaned_epoch,
            last_seen_epoch,
            size_bytes,
            identifier,
            path,
        }
    }

    pub fn new_protected(target: String, added_epoch: u64) -> Self {
        Self {
            status: STATUS_PROTECTED,
            orphaned_epoch: added_epoch,
            last_seen_epoch: added_epoch,
            size_bytes: 0,
            identifier: target.clone(),
            path: PathBuf::from(target),
        }
    }

    pub fn elapsed_secs(&self, now: u64) -> u64 {
        now.saturating_sub(self.orphaned_epoch)
    }

    pub fn remaining_secs(&self, now: u64) -> u64 {
        DROP_TTL_SECS.saturating_sub(self.elapsed_secs(now))
    }

    pub fn is_expired(&self, now: u64) -> bool {
        self.elapsed_secs(now) >= DROP_TTL_SECS
    }

    /// Formats the record using COBOL fixed-width `PIC` columns:
    /// `X(01) 9(10) 9(10) 9(15) X(64) | PATH`
    /// Clamps numeric fields to their fixed PIC column width so a malformed epoch or size
    /// can never shift column offsets and permanently corrupt `ledger.dat`.
    pub fn to_fixed_line(&self) -> String {
        let status_ch = self.status as char;
        let orphaned = self.orphaned_epoch.min(MAX_PIC10_EPOCH);
        let last_seen = self.last_seen_epoch.min(MAX_PIC10_EPOCH);
        let size = self.size_bytes.min(MAX_PIC15_BYTES);
        let id_esc = escape_identifier(&self.identifier);
        let path_esc = escape_field(&self.path.to_string_lossy());
        format!(
            "{status_ch} {orphaned:010} {last_seen:010} {size:015} {id_esc:<64} | {path_esc}"
        )
    }

    /// Strictly parses a fixed-width `LedgerRecord` line; returns an error on
    /// any corruption so callers can emit JCL `RC = 12`.
    pub fn from_fixed_line(line: &str, line_no: usize) -> Result<Self, LedgerError> {
        let (fixed_head, raw_path) = line.split_once(" | ").ok_or_else(|| {
            LedgerError::Corrupted {
                line: line_no,
                detail: "missing ` | ` path delimiter".to_string(),
            }
        })?;

        // Fixed numeric prefix is strictly 40 bytes:
        // [0..1] status (PIC X(01))
        // [1..2] ' '
        // [2..12] orphaned_epoch (PIC 9(10))
        // [12..13] ' '
        // [13..23] last_seen_epoch (PIC 9(10))
        // [23..24] ' '
        // [24..39] size_bytes (PIC 9(15))
        // [39..40] ' '
        // [40..] identifier (PIC X(64), space-padded)
        if fixed_head.len() < 41 {
            return Err(LedgerError::Corrupted {
                line: line_no,
                detail: format!("record too short ({} bytes, expected >= 41)", fixed_head.len()),
            });
        }

        let bytes = fixed_head.as_bytes();
        let status = bytes[0];
        if status != STATUS_QUARANTINED && status != STATUS_PROTECTED {
            return Err(LedgerError::Corrupted {
                line: line_no,
                detail: format!("invalid status byte `{}` (expected Q or P)", status as char),
            });
        }
        if bytes[1] != b' ' || bytes[12] != b' ' || bytes[23] != b' ' || bytes[39] != b' ' {
            return Err(LedgerError::Corrupted {
                line: line_no,
                detail: "misaligned fixed-width PIC columns".to_string(),
            });
        }

        let orphaned_epoch = parse_ascii_u64(&fixed_head[2..12]).ok_or_else(|| {
            LedgerError::Corrupted {
                line: line_no,
                detail: "invalid PIC 9(10) orphaned_epoch".to_string(),
            }
        })?;
        let last_seen_epoch = parse_ascii_u64(&fixed_head[13..23]).ok_or_else(|| {
            LedgerError::Corrupted {
                line: line_no,
                detail: "invalid PIC 9(10) last_seen_epoch".to_string(),
            }
        })?;
        let size_bytes = parse_ascii_u64(&fixed_head[24..39]).ok_or_else(|| {
            LedgerError::Corrupted {
                line: line_no,
                detail: "invalid PIC 9(15) size_bytes".to_string(),
            }
        })?;

        let identifier = unescape_field(fixed_head[40..].trim_end());
        let path_str = unescape_field(raw_path);
        if path_str.is_empty() {
            return Err(LedgerError::Corrupted {
                line: line_no,
                detail: "empty target path".to_string(),
            });
        }

        Ok(Self {
            status,
            orphaned_epoch,
            last_seen_epoch,
            size_bytes,
            identifier,
            path: PathBuf::from(path_str),
        })
    }
}

#[derive(Debug)]
pub enum LedgerError {
    Io(io::Error),
    Corrupted { line: usize, detail: String },
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerError::Io(e) => write!(f, "I/O error: {e}"),
            LedgerError::Corrupted { line, detail } => {
                write!(f, "ledger.dat corruption at line {line}: {detail}")
            }
        }
    }
}

impl From<io::Error> for LedgerError {
    fn from(value: io::Error) -> Self {
        LedgerError::Io(value)
    }
}

#[derive(Default, Debug)]
pub struct ReconcileReport {
    pub newly_quarantined: Vec<LedgerRecord>,
    pub still_quarantined: Vec<LedgerRecord>,
    pub resurrected: Vec<LedgerRecord>,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct ReorgReport {
    pub ghosts_dropped: usize,
    pub duplicates_merged: usize,
    pub active_records: usize,
}

#[derive(Default, Debug)]
pub struct Ledger {
    pub quarantined: BTreeMap<PathBuf, LedgerRecord>,
    pub protected: BTreeMap<String, LedgerRecord>,
    pub external_ignores: BTreeSet<String>,
    pub load_duplicates_merged: usize,
}

// ======================================================================
// PROCEDURE DIVISION
// ======================================================================

impl Ledger {
    /// 1000-LOAD-LEDGER-FILE
    pub fn load(path: &Path) -> Result<Self, LedgerError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(LedgerError::Io(io::Error::new(
                        ErrorKind::InvalidInput,
                        "refusing to read symlinked or non-regular ledger file",
                    )));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(LedgerError::Io(err)),
        }
        let file = File::open(path)?;
        let mut buf = Vec::new();
        file.take((MAX_LEDGER_BYTES as u64) + 1).read_to_end(&mut buf)?;
        if buf.len() > MAX_LEDGER_BYTES {
            return Err(LedgerError::Corrupted {
                line: 1,
                detail: "ledger.dat exceeds 64 MiB safety limit".to_string(),
            });
        }
        let content = String::from_utf8(buf).map_err(|e| LedgerError::Corrupted {
            line: 1,
            detail: format!("ledger.dat is not valid UTF-8: {e}"),
        })?;
        let mut ledger = Self::default();
        let mut saw_header = false;

        for (idx, line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('#') {
                if trimmed == LEDGER_HEADER {
                    saw_header = true;
                }
                continue;
            }

            if !saw_header {
                return Err(LedgerError::Corrupted {
                    line: line_no,
                    detail: "missing or invalid TGC-LEDGER-DAT header".to_string(),
                });
            }

            let record = LedgerRecord::from_fixed_line(line, line_no)?;
            match record.status {
                STATUS_QUARANTINED => {
                    if let Some(existing) = ledger.quarantined.get_mut(&record.path) {
                        // Deduplicate: preserve earliest orphaned_epoch and latest last_seen_epoch
                        existing.orphaned_epoch =
                            existing.orphaned_epoch.min(record.orphaned_epoch);
                        if record.last_seen_epoch >= existing.last_seen_epoch {
                            existing.last_seen_epoch = record.last_seen_epoch;
                            existing.size_bytes = record.size_bytes;
                            existing.identifier = record.identifier;
                        }
                        ledger.load_duplicates_merged += 1;
                    } else {
                        ledger.quarantined.insert(record.path.clone(), record);
                    }
                }
                STATUS_PROTECTED => {
                    ledger.protected.insert(record.identifier.clone(), record);
                }
                _ => {}
            }
        }

        if !content.trim().is_empty() && !saw_header {
            return Err(LedgerError::Corrupted {
                line: 1,
                detail: "ledger.dat does not contain a valid header".to_string(),
            });
        }

        Ok(ledger)
    }

    /// 3000-LOAD-IGNORE-FILE — Loads optional line-oriented patterns from `FD IGNORE-FILE`.
    pub fn load_ignore_file(&mut self, path: &Path) -> io::Result<usize> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        "refusing to read symlinked or non-regular ignore file",
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(err),
        }
        let file = File::open(path)?;
        let mut buf = Vec::new();
        file.take((MAX_IGNORE_BYTES as u64) + 1).read_to_end(&mut buf)?;
        if buf.len() > MAX_IGNORE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ignore.dat exceeds 4 MiB safety limit",
            ));
        }
        let content = String::from_utf8(buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut count = 0usize;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if self.external_ignores.insert(trimmed.to_string()) {
                count += 1;
            }
        }
        Ok(count)
    }

    /// 2000-SAVE-LEDGER-ATOMIC — Refuses symlinked targets, writes to an exclusive unique
    /// sibling temp file (`O_EXCL`), `sync_all()`, and atomically `rename()`.
    pub fn save(&self, path: &Path) -> Result<(), LedgerError> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(LedgerError::Io(io::Error::other(format!(
                    "refusing to overwrite symlinked ledger: {}",
                    path.display()
                ))));
            }
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let pid = std::process::id();
        let mut created = None;
        for _ in 0..64 {
            let seq = LEDGER_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".ledger-{pid}-{seq}.dat.tmp"));
            match OpenOptions::new().write(true).create_new(true).open(&candidate) {
                Ok(file) => {
                    created = Some((candidate, file));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(LedgerError::Io(e)),
            }
        }
        let (tmp_path, mut file) = created.ok_or_else(|| {
            LedgerError::Io(io::Error::other("could not create unique temporary ledger file"))
        })?;

        let write_result = (|| -> io::Result<()> {
            writeln!(file, "{LEDGER_HEADER}")?;
            for record in self.protected.values() {
                writeln!(file, "{}", record.to_fixed_line())?;
            }
            for record in self.quarantined.values() {
                writeln!(file, "{}", record.to_fixed_line())?;
            }
            file.sync_all()
        })();

        drop(file);
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(LedgerError::Io(err));
        }
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(LedgerError::Io(err));
        }
        Ok(())
    }

    pub fn is_protected(&self, path: &Path, identifier: &str, home: &Path) -> bool {
        let path_str = path.to_string_lossy();
        let path_lower = trim_trailing_slashes(&path_str.to_ascii_lowercase()).to_string();
        let canon_path_lower = fs::canonicalize(path)
            .ok()
            .map(|p| trim_trailing_slashes(&p.to_string_lossy().to_ascii_lowercase()).to_string());
        let id_lower = identifier.to_ascii_lowercase();
        let file_name_lower = path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        for target in self.protected.keys().chain(self.external_ignores.iter()) {
            let expanded = expand_tilde(target, home);
            let target_lower = trim_trailing_slashes(&expanded.to_ascii_lowercase()).to_string();
            let canon_target_lower = fs::canonicalize(&expanded)
                .ok()
                .map(|p| trim_trailing_slashes(&p.to_string_lossy().to_ascii_lowercase()).to_string());

            let matches_target = |candidate: &str| {
                let canon_match = canon_path_lower.as_deref().is_some_and(|cp| {
                    Path::new(cp).starts_with(candidate)
                });
                Path::new(&path_lower).starts_with(candidate)
                    || candidate == id_lower
                    || candidate == file_name_lower
                    || id_lower.starts_with(&format!("{candidate}."))
                    || canon_match
            };

            if matches_target(&target_lower)
                || canon_target_lower
                    .as_deref()
                    .is_some_and(matches_target)
            {
                return true;
            }
        }
        false
    }

    pub fn protect(&mut self, target: String, now: u64, home: &Path) -> (bool, usize) {
        let trimmed = target.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return (false, 0);
        }
        let clean = trimmed.to_string();
        let record = LedgerRecord::new_protected(clean.clone(), now);
        let inserted = self.protected.insert(clean, record).is_none();

        let to_remove: Vec<PathBuf> = self
            .quarantined
            .values()
            .filter(|e| self.is_protected(&e.path, &e.identifier, home))
            .map(|e| e.path.clone())
            .collect();
        let removed_count = to_remove.len();
        for p in to_remove {
            self.quarantined.remove(&p);
        }

        (inserted, removed_count)
    }

    pub fn unprotect(&mut self, target: &str) -> bool {
        if self.protected.remove(target).is_some() {
            return true;
        }
        let target_norm = target.trim_end_matches(std::path::is_separator);
        let key_match = self
            .protected
            .keys()
            .find(|k| k.trim_end_matches(std::path::is_separator) == target_norm)
            .cloned();
        if let Some(key) = key_match {
            return self.protected.remove(&key).is_some();
        }
        false
    }

    /// 5000-REORG-LEDGER (VSAM-style dataset reorganization)
    /// 1. Drops ghost entries whose target path no longer exists on disk.
    /// 2. Deduplicates any paths that resolve to the same canonical path (keeping earliest epoch).
    pub fn reorg(&mut self) -> ReorgReport {
        let mut ghosts_dropped = 0usize;
        let mut duplicates_merged = self.load_duplicates_merged;
        self.load_duplicates_merged = 0;

        let mut cleaned: BTreeMap<PathBuf, LedgerRecord> = BTreeMap::new();
        let mut canonical_map: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();

        for (path, record) in std::mem::take(&mut self.quarantined) {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                ghosts_dropped += 1;
                continue;
            };
            if meta.file_type().is_symlink() {
                ghosts_dropped += 1;
                continue;
            }

            let canon_key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if let Some(existing_key) = canonical_map.get(&canon_key) {
                if let Some(existing) = cleaned.get_mut(existing_key) {
                    existing.orphaned_epoch = existing.orphaned_epoch.min(record.orphaned_epoch);
                    if record.last_seen_epoch >= existing.last_seen_epoch {
                        existing.last_seen_epoch = record.last_seen_epoch;
                        existing.size_bytes = record.size_bytes;
                    }
                }
                duplicates_merged += 1;
            } else {
                canonical_map.insert(canon_key, path.clone());
                cleaned.insert(path, record);
            }
        }

        let active_records = cleaned.len();
        self.quarantined = cleaned;

        ReorgReport {
            ghosts_dropped,
            duplicates_merged,
            active_records,
        }
    }

    /// 4000-RECONCILE-RECORDS (test convenience wrapper with no skipped categories)
    #[cfg(test)]
    pub fn reconcile(
        &mut self,
        now: u64,
        dangling: &[(PathBuf, String, u64)],
    ) -> ReconcileReport {
        self.reconcile_preserving(now, dangling, &[])
    }

    /// 4000-RECONCILE-RECORDS (preserving entries inside unreadable `skipped_categories`)
    pub fn reconcile_preserving(
        &mut self,
        now: u64,
        dangling: &[(PathBuf, String, u64)],
        skipped_categories: &[PathBuf],
    ) -> ReconcileReport {
        let mut report = ReconcileReport::default();
        let mut seen_now: BTreeSet<PathBuf> = BTreeSet::new();

        for (path, identifier, size_bytes) in dangling {
            seen_now.insert(path.clone());
            if let Some(existing) = self.quarantined.get_mut(path) {
                existing.last_seen_epoch = now;
                existing.size_bytes = *size_bytes;
                existing.identifier = identifier.clone();
                report.still_quarantined.push(existing.clone());
            } else {
                let record = LedgerRecord::new_quarantined(
                    path.clone(),
                    identifier.clone(),
                    now,
                    now,
                    *size_bytes,
                );
                self.quarantined.insert(path.clone(), record.clone());
                report.newly_quarantined.push(record);
            }
        }

        let gone: Vec<PathBuf> = self
            .quarantined
            .keys()
            .filter(|p| {
                !seen_now.contains(*p)
                    && !skipped_categories.iter().any(|dir| p.starts_with(dir))
            })
            .cloned()
            .collect();

        for p in gone {
            if let Some(record) = self.quarantined.remove(&p) {
                report.resurrected.push(record);
            }
        }

        report
    }
}

pub fn parse_ascii_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn trim_trailing_slashes(s: &str) -> &str {
    let trimmed = s.trim_end_matches(std::path::is_separator);
    if trimmed.is_empty() && !s.is_empty() {
        "/"
    } else {
        trimmed
    }
}

/// Rejects symlinked or non-regular destinations, writes to a unique `O_EXCL`
/// temporary sibling, calls `sync_all()`, and atomically renames over `path`.
pub(crate) fn write_atomic_checked(path: &Path, content: &[u8]) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "refusing to overwrite symlinked or non-regular file",
                ));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "invalid target file name"))?;

    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;

    let write_res = (|| -> io::Result<()> {
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

fn expand_tilde(target: &str, home: &Path) -> String {
    if let Some(rest) = target
        .strip_prefix('~')
        .and_then(|suffix| suffix.strip_prefix(std::path::is_separator))
    {
        home.join(rest).to_string_lossy().into_owned()
    } else if target == "~" {
        home.to_string_lossy().into_owned()
    } else {
        target.to_string()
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

fn escape_identifier(s: &str) -> String {
    let mut out = escape_field(s);
    let mut trailing_spaces = 0usize;
    while out.ends_with(' ') {
        out.pop();
        trailing_spaces += 1;
    }
    for _ in 0..trailing_spaces {
        out.push_str("\\s");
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
                Some('s') => out.push(' '),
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

    #[test]
    fn ttl_math_enforces_30_days() {
        let rec = LedgerRecord::new_quarantined(
            PathBuf::from("/Users/test/Library/Caches/com.example.foo"),
            "com.example.foo".to_string(),
            1_000_000,
            1_000_000,
            4096,
        );
        assert!(!rec.is_expired(1_000_000));
        assert_eq!(DROP_TTL_SECS, 30 * 24 * 3600);
        assert_eq!(rec.remaining_secs(1_000_000), 2_592_000);
        // The old 30-hour mark must no longer expire the record.
        assert!(!rec.is_expired(1_000_000 + 108_000));
        assert!(!rec.is_expired(1_000_000 + 2_591_999));
        assert_eq!(rec.remaining_secs(1_000_000 + 2_591_999), 1);
        assert!(rec.is_expired(1_000_000 + 2_592_000));
        assert_eq!(rec.remaining_secs(1_000_000 + 2_592_000), 0);
    }

    #[test]
    fn fixed_width_record_roundtrips_and_detects_corruption() {
        let rec = LedgerRecord::new_quarantined(
            PathBuf::from("/Users/test/Library/Caches/App | Special"),
            "App | Special".to_string(),
            1_764_718_800,
            1_764_719_900,
            9_876_543,
        );
        let line = rec.to_fixed_line();
        assert!(line.starts_with("Q 1764718800 1764719900 000000009876543 "));
        let parsed = LedgerRecord::from_fixed_line(&line, 2).unwrap();
        assert_eq!(parsed, rec);

        // Corrupt status byte -> LedgerError::Corrupted (maps to RC = 12)
        let bad_line = line.replacen('Q', "Z", 1);
        assert!(matches!(
            LedgerRecord::from_fixed_line(&bad_line, 2),
            Err(LedgerError::Corrupted { line: 2, .. })
        ));
    }

    #[test]
    fn corrupt_ledger_file_returns_corrupted_error() {
        let tmp = std::env::temp_dir().join(format!("tgc_corrupt_{}.dat", std::process::id()));
        fs::write(&tmp, "GARBAGE NOT A VALID LEDGER\n").unwrap();
        let res = Ledger::load(&tmp);
        assert!(matches!(res, Err(LedgerError::Corrupted { .. })));
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn reconcile_preserves_orphaned_epoch_and_resurrects() {
        let mut ledger = Ledger::default();
        let p1 = PathBuf::from("/Users/test/Library/Caches/com.a.one");
        let p2 = PathBuf::from("/Users/test/Library/Caches/com.b.two");

        let r1 = ledger.reconcile(
            1000,
            &[
                (p1.clone(), "com.a.one".into(), 100),
                (p2.clone(), "com.b.two".into(), 200),
            ],
        );
        assert_eq!(r1.newly_quarantined.len(), 2);
        assert!(r1.resurrected.is_empty());

        let r2 = ledger.reconcile(2000, &[(p1.clone(), "com.a.one".into(), 150)]);
        assert!(r2.newly_quarantined.is_empty());
        assert_eq!(r2.still_quarantined.len(), 1);
        assert_eq!(r2.still_quarantined[0].orphaned_epoch, 1000);
        assert_eq!(r2.still_quarantined[0].last_seen_epoch, 2000);
        assert_eq!(r2.still_quarantined[0].size_bytes, 150);
        assert_eq!(r2.resurrected.len(), 1);
        assert_eq!(r2.resurrected[0].path, p2);
    }

    #[test]
    fn roundtrip_save_load_and_ignore_file() {
        let pid = std::process::id();
        let ledger_tmp = std::env::temp_dir().join(format!("tgc_ledger_test_{pid}.dat"));
        let ignore_tmp = std::env::temp_dir().join(format!("tgc_ignore_test_{pid}.dat"));
        fs::write(&ignore_tmp, "# Ignore comment\ncom.vendor.ignored\n").unwrap();

        let mut ledger = Ledger::default();
        let home = PathBuf::from("/Users/test");
        ledger.protect("com.keep.me".into(), 500, &home);
        ledger.reconcile(
            1000,
            &[(
                PathBuf::from("/Users/test/Library/Caches/App With\tTab"),
                "App With\tTab".into(),
                1234,
            )],
        );
        ledger.save(&ledger_tmp).unwrap();

        let mut loaded = Ledger::load(&ledger_tmp).unwrap();
        assert_eq!(loaded.load_ignore_file(&ignore_tmp).unwrap(), 1);
        assert!(loaded.is_protected(
            Path::new("/Users/test/Library/Caches/com.vendor.ignored"),
            "com.vendor.ignored",
            &home
        ));
        assert_eq!(loaded.protected.len(), 1);
        assert_eq!(loaded.quarantined.len(), 1);
        let q = loaded.quarantined.values().next().unwrap();
        assert_eq!(q.identifier, "App With\tTab");
        assert_eq!(q.size_bytes, 1234);

        let _ = fs::remove_file(&ledger_tmp);
        let _ = fs::remove_file(&ignore_tmp);
    }

    #[test]
    fn reorg_drops_ghosts_and_deduplicates_keeping_earliest_epoch() {
        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("tgc_reorg_test_{pid}"));
        let _ = fs::remove_dir_all(&base);
        let live_path = base.join("Library/Caches/com.live.orphan");
        let ghost_path = base.join("Library/Caches/com.already.deleted");
        fs::create_dir_all(&live_path).unwrap();

        let ledger_tmp = base.join("ledger.dat");
        let rec_early = LedgerRecord::new_quarantined(
            live_path.clone(),
            "com.live.orphan".into(),
            1_000_000,
            1_000_500,
            512,
        );
        let rec_late_dup = LedgerRecord::new_quarantined(
            live_path.clone(),
            "com.live.orphan".into(),
            1_050_000,
            1_060_000,
            1024,
        );
        let rec_ghost = LedgerRecord::new_quarantined(
            ghost_path,
            "com.already.deleted".into(),
            1_000_000,
            1_000_000,
            256,
        );

        let raw = format!(
            "{LEDGER_HEADER}\n{}\n{}\n{}\n",
            rec_late_dup.to_fixed_line(),
            rec_early.to_fixed_line(),
            rec_ghost.to_fixed_line(),
        );
        fs::write(&ledger_tmp, raw).unwrap();

        let mut loaded = Ledger::load(&ledger_tmp).unwrap();
        let report = loaded.reorg();

        assert_eq!(report.ghosts_dropped, 1);
        assert_eq!(report.duplicates_merged, 1);
        assert_eq!(report.active_records, 1);
        let kept = loaded.quarantined.get(&live_path).unwrap();
        assert_eq!(kept.orphaned_epoch, 1_000_000, "must preserve earliest orphaned_epoch");
        assert_eq!(kept.last_seen_epoch, 1_060_000);
        assert_eq!(kept.size_bytes, 1024);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn protect_with_trailing_slash_matches_directory_and_children() {
        let mut ledger = Ledger::default();
        #[cfg(windows)]
        let home = PathBuf::from(r"C:\Users\test");
        #[cfg(not(windows))]
        let home = PathBuf::from("/Users/test");
        let dir = home.join("Library/Application Support/SomeTool");
        let child = dir.join("settings.json");

        ledger.reconcile(1000, &[(dir.clone(), "SomeTool".into(), 512)]);
        let (inserted, removed) =
            ledger.protect("~/Library/Application Support/SomeTool/".into(), 2000, &home);

        assert!(inserted);
        assert_eq!(
            removed, 1,
            "trailing-slash protect rule must evict matching quarantined directory"
        );
        assert!(
            ledger.is_protected(&dir, "SomeTool", &home),
            "trailing-slash protect rule must match directory without trailing slash"
        );
        assert!(
            ledger.is_protected(&child, "settings.json", &home),
            "trailing-slash protect rule must match child paths"
        );
    }

    #[test]
    fn ledger_rejects_empty_protect_clamps_overflowing_fields_and_blocks_symlink_save() {
        let pid = std::process::id();
        let base = std::env::temp_dir().join(format!("tgc_ledger_bh2_{pid}"));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        // 1. Empty or control-char protect targets must be ignored rather than bricking ledger.dat
        let mut ledger = Ledger::default();
        assert_eq!(ledger.protect("".into(), 1000, &base), (false, 0));
        assert_eq!(ledger.protect("   ".into(), 1000, &base), (false, 0));
        assert_eq!(ledger.protect("bad\nline".into(), 1000, &base), (false, 0));
        assert!(ledger.protected.is_empty());

        // 2. Oversized epoch / size_bytes must clamp to PIC column widths and still round-trip cleanly
        let huge = LedgerRecord::new_quarantined(
            base.join("Library/Caches/com.huge.app"),
            "com.huge.app".into(),
            u64::MAX,
            u64::MAX,
            u64::MAX,
        );
        let line = huge.to_fixed_line();
        let parsed = LedgerRecord::from_fixed_line(&line, 2).unwrap();
        assert_eq!(parsed.orphaned_epoch, MAX_PIC10_EPOCH);
        assert_eq!(parsed.size_bytes, MAX_PIC15_BYTES);

        // 3. Ledger::save must refuse to overwrite a symlinked ledger path
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let victim = base.join("victim.txt");
            fs::write(&victim, "keep-me").unwrap();
            let link = base.join("ledger.dat");
            symlink(&victim, &link).unwrap();
            assert!(ledger.save(&link).is_err());
            assert_eq!(fs::read_to_string(&victim).unwrap(), "keep-me");
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_dangling_symlink_and_reorg_drops_symlink_entries() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("tgc_ledger_symlinks_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        // 1. Dangling symlink at ledger.dat must fail Ledger::load (not return empty Ok)
        let dangling_ledger = base.join("ledger.dat");
        symlink(base.join("does_not_exist.dat"), &dangling_ledger).unwrap();
        assert!(Ledger::load(&dangling_ledger).is_err());

        // 2. Symlink in quarantined map sorting before real dir must NOT hijack canonical entry
        let real_dir = base.join("Library/Caches/z_real_dir");
        let link_dir = base.join("Library/Caches/a_symlink_dir");
        fs::create_dir_all(&real_dir).unwrap();
        symlink(&real_dir, &link_dir).unwrap();

        let mut ledger = Ledger::default();
        ledger.reconcile(
            1000,
            &[
                (link_dir.clone(), "a_symlink_dir".into(), 100),
                (real_dir.clone(), "z_real_dir".into(), 200),
            ],
        );
        let report = ledger.reorg();
        assert_eq!(report.ghosts_dropped, 1);
        assert_eq!(report.active_records, 1);
        assert!(ledger.quarantined.contains_key(&real_dir));
        assert!(!ledger.quarantined.contains_key(&link_dir));

        // 3. Empty TGC_DD_* env vars fall back to default paths under $HOME instead of CWD
        let fds = FileDescriptors::resolve_with(
            &base,
            None,
            Some("".into()),
            Some("".into()),
            Some("".into()),
            Some("".into()),
        );
        assert_eq!(
            fds.ledger_file,
            base.join("Library/Application Support/tgc/ledger.dat")
        );
        assert_eq!(fds.trash_dir, base.join(".tgc_trash"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn trailing_space_identifier_roundtrips_and_skipped_categories_preserve_ttl() {
        // 1. Trailing spaces in protected/quarantined identifiers survive fixed-width padding
        let rec = LedgerRecord::new_protected("App With Trailing Space  ".to_string(), 1_764_718_800);
        let line = rec.to_fixed_line();
        let parsed = LedgerRecord::from_fixed_line(&line, 2).unwrap();
        assert_eq!(parsed.identifier, "App With Trailing Space  ");
        assert_eq!(parsed, rec);

        // Literal `\s` remains distinct from escaped trailing space
        let lit = LedgerRecord::new_protected(r"App\sLiteral".to_string(), 1_764_718_800);
        let lit_parsed = LedgerRecord::from_fixed_line(&lit.to_fixed_line(), 3).unwrap();
        assert_eq!(lit_parsed.identifier, r"App\sLiteral");

        // 2. Unreadable skipped_categories preserve existing quarantine TTLs instead of resurrecting
        let mut ledger = Ledger::default();
        let caches_dir = PathBuf::from("/Users/test/Library/Caches");
        let containers_dir = PathBuf::from("/Users/test/Library/Containers");
        let p_cache = caches_dir.join("com.old.cache");
        let p_container = containers_dir.join("com.old.container");

        ledger.reconcile(
            1000,
            &[
                (p_cache.clone(), "com.old.cache".into(), 100),
                (p_container.clone(), "com.old.container".into(), 200),
            ],
        );

        // Simulate Containers returning PermissionDenied while Caches was readable & p_cache resurrected
        let rep = ledger.reconcile_preserving(2000, &[], &[containers_dir]);
        assert_eq!(rep.resurrected.len(), 1);
        assert_eq!(rep.resurrected[0].path, p_cache);
        assert!(
            ledger.quarantined.contains_key(&p_container),
            "quarantined item under unreadable category must retain its 30-day TTL"
        );
        assert_eq!(ledger.quarantined[&p_container].orphaned_epoch, 1000);
    }

    #[test]
    fn rejects_plus_prefixed_pic9_and_unprotects_trailing_slash() {
        let plus_line = format!(
            "Q +000001000 0000001000 000000000000128 {:<64} | /Users/test/Library/Caches/foo",
            "foo"
        );
        assert!(matches!(
            LedgerRecord::from_fixed_line(&plus_line, 2),
            Err(LedgerError::Corrupted { line: 2, .. })
        ));

        let mut ledger = Ledger::default();
        let home = PathBuf::from("/Users/test");
        ledger.protect("~/Library/Caches/com.example.foo/".into(), 1000, &home);
        assert!(ledger.unprotect("~/Library/Caches/com.example.foo"));
        assert!(ledger.protected.is_empty());
    }
}
