//**********************************************************************
//* IDENTIFICATION DIVISION.
//*   PROGRAM-ID.     TGCLEDGR.
//*   VERSION.        y2026.1 SV v0.00.1.
//*   REMARKS.        FLAT-FILE QUARANTINE LEDGER & 30-HOUR TTL ENGINE.
//*
//* ENVIRONMENT DIVISION.
//*   INPUT-OUTPUT SECTION.
//*     FILE-CONTROL.
//*       SELECT LEDGER-FILE ASSIGN TO ~/Library/Application Support/tgc/ledger.tsv
//*                          ORGANIZATION IS LINE SEQUENTIAL.
//*
//* DATA DIVISION.
//*   FILE SECTION.
//*     FD LEDGER-FILE.
//*        01 REC-QUARANTINE  (Q | FIRST-SEEN | LAST-SEEN | BYTES | ID | PATH).
//*        01 REC-PROTECTED   (P | ADDED-AT   | TARGET).
//*   WORKING-STORAGE SECTION.
//*     01 WS-DROP-TTL-SECS  PIC 9(6) VALUE 108000.
//*
//* PROCEDURE DIVISION.
//*   1000-LOAD-LEDGER.
//*   2000-SAVE-LEDGER-ATOMIC.
//*   3000-RECONCILE-ENTRIES.
//*   4000-EVALUATE-TTL.
//**********************************************************************

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// 30-hour quarantine TTL in seconds (30 * 60 * 60).
pub const DROP_TTL_SECS: u64 = 108_000;

const LEDGER_HEADER: &str = "# tgc-ledger v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineEntry {
    pub path: PathBuf,
    pub identifier: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub size_bytes: u64,
}

impl QuarantineEntry {
    pub fn elapsed_secs(&self, now: u64) -> u64 {
        now.saturating_sub(self.first_seen)
    }

    pub fn remaining_secs(&self, now: u64) -> u64 {
        DROP_TTL_SECS.saturating_sub(self.elapsed_secs(now))
    }

    pub fn is_expired(&self, now: u64) -> bool {
        self.elapsed_secs(now) >= DROP_TTL_SECS
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedEntry {
    pub target: String,
    pub added_at: u64,
}

#[derive(Default, Debug)]
pub struct ReconcileReport {
    pub newly_quarantined: Vec<QuarantineEntry>,
    pub still_quarantined: Vec<QuarantineEntry>,
    pub resurrected: Vec<QuarantineEntry>,
}

#[derive(Default, Debug)]
pub struct Ledger {
    pub quarantined: BTreeMap<PathBuf, QuarantineEntry>,
    pub protected: BTreeMap<String, ProtectedEntry>,
}

impl Ledger {
    pub fn default_path(home: &Path) -> PathBuf {
        home.join("Library")
            .join("Application Support")
            .join("tgc")
            .join("ledger.tsv")
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let content = fs::read_to_string(path)?;
        let mut ledger = Self::default();

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.first().copied() {
                Some("Q") if parts.len() == 6 => {
                    let first_seen = parts[1].parse::<u64>().unwrap_or(0);
                    let last_seen = parts[2].parse::<u64>().unwrap_or(first_seen);
                    let size_bytes = parts[3].parse::<u64>().unwrap_or(0);
                    let identifier = unescape_field(parts[4]);
                    let entry_path = PathBuf::from(unescape_field(parts[5]));
                    ledger.quarantined.insert(
                        entry_path.clone(),
                        QuarantineEntry {
                            path: entry_path,
                            identifier,
                            first_seen,
                            last_seen,
                            size_bytes,
                        },
                    );
                }
                Some("P") if parts.len() == 3 => {
                    let added_at = parts[1].parse::<u64>().unwrap_or(0);
                    let target = unescape_field(parts[2]);
                    ledger
                        .protected
                        .insert(target.clone(), ProtectedEntry { target, added_at });
                }
                _ => {
                    // Ignore malformed/future lines gracefully.
                }
            }
        }

        Ok(ledger)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let tmp_path = path.with_extension("tsv.tmp");
        let mut file = File::create(&tmp_path)?;
        writeln!(file, "{LEDGER_HEADER}")?;

        for entry in self.protected.values() {
            writeln!(
                file,
                "P\t{}\t{}",
                entry.added_at,
                escape_field(&entry.target)
            )?;
        }

        for entry in self.quarantined.values() {
            writeln!(
                file,
                "Q\t{}\t{}\t{}\t{}\t{}",
                entry.first_seen,
                entry.last_seen,
                entry.size_bytes,
                escape_field(&entry.identifier),
                escape_field(&entry.path.to_string_lossy()),
            )?;
        }

        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    pub fn is_protected(&self, path: &Path, identifier: &str, home: &Path) -> bool {
        let path_str = path.to_string_lossy();
        let path_lower = path_str.to_ascii_lowercase();
        let id_lower = identifier.to_ascii_lowercase();
        let file_name_lower = path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();

        for target in self.protected.keys() {
            let expanded = expand_tilde(target, home);
            let target_lower = expanded.to_ascii_lowercase();
            if target_lower == path_lower
                || target_lower == id_lower
                || target_lower == file_name_lower
                || path_lower.starts_with(&format!("{target_lower}/"))
                || id_lower.starts_with(&format!("{target_lower}."))
            {
                return true;
            }
        }
        false
    }

    pub fn protect(&mut self, target: String, now: u64, home: &Path) -> (bool, usize) {
        let inserted = self
            .protected
            .insert(
                target.clone(),
                ProtectedEntry {
                    target: target.clone(),
                    added_at: now,
                },
            )
            .is_none();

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
        self.protected.remove(target).is_some()
    }

    pub fn reconcile(
        &mut self,
        now: u64,
        dangling: &[(PathBuf, String, u64)],
    ) -> ReconcileReport {
        let mut report = ReconcileReport::default();
        let mut seen_now: BTreeSet<PathBuf> = BTreeSet::new();

        for (path, identifier, size_bytes) in dangling {
            seen_now.insert(path.clone());
            if let Some(existing) = self.quarantined.get_mut(path) {
                existing.last_seen = now;
                existing.size_bytes = *size_bytes;
                existing.identifier = identifier.clone();
                report.still_quarantined.push(existing.clone());
            } else {
                let entry = QuarantineEntry {
                    path: path.clone(),
                    identifier: identifier.clone(),
                    first_seen: now,
                    last_seen: now,
                    size_bytes: *size_bytes,
                };
                self.quarantined.insert(path.clone(), entry.clone());
                report.newly_quarantined.push(entry);
            }
        }

        let gone: Vec<PathBuf> = self
            .quarantined
            .keys()
            .filter(|p| !seen_now.contains(*p))
            .cloned()
            .collect();

        for p in gone {
            if let Some(entry) = self.quarantined.remove(&p) {
                report.resurrected.push(entry);
            }
        }

        report
    }
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn expand_tilde(target: &str, home: &Path) -> String {
    if let Some(rest) = target.strip_prefix("~/") {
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
    fn ttl_math_enforces_30_hours() {
        let entry = QuarantineEntry {
            path: PathBuf::from("/Users/test/Library/Caches/com.example.foo"),
            identifier: "com.example.foo".to_string(),
            first_seen: 1_000_000,
            last_seen: 1_000_000,
            size_bytes: 4096,
        };
        assert!(!entry.is_expired(1_000_000));
        assert_eq!(entry.remaining_secs(1_000_000), 108_000);
        assert!(!entry.is_expired(1_000_000 + 107_999));
        assert_eq!(entry.remaining_secs(1_000_000 + 107_999), 1);
        assert!(entry.is_expired(1_000_000 + 108_000));
        assert_eq!(entry.remaining_secs(1_000_000 + 108_000), 0);
    }

    #[test]
    fn reconcile_preserves_first_seen_and_resurrects() {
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

        // Second check: p1 still dangling, p2 regained an owner
        let r2 = ledger.reconcile(2000, &[(p1.clone(), "com.a.one".into(), 150)]);
        assert!(r2.newly_quarantined.is_empty());
        assert_eq!(r2.still_quarantined.len(), 1);
        assert_eq!(r2.still_quarantined[0].first_seen, 1000);
        assert_eq!(r2.still_quarantined[0].last_seen, 2000);
        assert_eq!(r2.still_quarantined[0].size_bytes, 150);
        assert_eq!(r2.resurrected.len(), 1);
        assert_eq!(r2.resurrected[0].path, p2);
    }

    #[test]
    fn roundtrip_save_and_load() {
        let tmp = std::env::temp_dir().join(format!("tgc_ledger_test_{}.tsv", std::process::id()));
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
        ledger.save(&tmp).unwrap();

        let loaded = Ledger::load(&tmp).unwrap();
        assert_eq!(loaded.protected.len(), 1);
        assert_eq!(loaded.quarantined.len(), 1);
        let q = loaded.quarantined.values().next().unwrap();
        assert_eq!(q.identifier, "App With\tTab");
        assert_eq!(q.size_bytes, 1234);

        let _ = fs::remove_file(&tmp);
    }
}
