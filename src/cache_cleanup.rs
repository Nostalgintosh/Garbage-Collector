//! Opt-in, per-file cleanup. Saved previews are the only input to aged-cache apply.
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Metadata};
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::diag::{format_bytes, Printer};
use crate::guard;
use crate::jcl::{RC_OK, RC_PARTIAL_ERR, RC_SEVERE_ERR};
use crate::ledger::Ledger;
use crate::recovery::{private_new_file, regular_file};
use crate::scanner::is_safelisted;
use crate::sweeper::{archive_and_drop, has_open_handles, log_audit, SweepOptions};
use crate::JobState;

const AGE_SECS: u64 = 365 * 24 * 60 * 60;
const PLAN_HEADER: &str = "TGC-AGED-CACHE-PLAN V1";
const MAX_PLAN_BYTES: u64 = 64 * 1024 * 1024;

struct Candidate {
    snapshot: String,
    size: u64,
}

struct CacheRoot {
    home: PathBuf,
    path: PathBuf,
    device: u64,
    user: u32,
}

impl CacheRoot {
    fn open(home: &Path) -> io::Result<Self> {
        let home = fs::canonicalize(home)?;
        let meta = fs::symlink_metadata(&home)?;
        let device = meta.dev();
        // This call takes no arguments and returns the effective user ID.
        extern "C" {
            fn geteuid() -> u32;
        }
        let user = unsafe { geteuid() };
        let path = home.join("Library/Caches");
        for dir in [home.join("Library"), path.clone()] {
            check_dir(&dir, device, user)?;
        }
        Ok(Self {
            home,
            path,
            device,
            user,
        })
    }

    // Recheck all ancestors, protection rules, permissions, filesystem and file age independently
    // of what a saved plan says. The fingerprint binds it to this file and its directory chain.
    fn candidate(&self, relative: &Path, ledger: &Ledger, now: u64) -> io::Result<Candidate> {
        let mut path = self.path.clone();
        let mut identities = Vec::new();
        for dir in [self.home.join("Library"), self.path.clone()] {
            let meta = check_dir(&dir, self.device, self.user)?;
            identities.push(meta.ino().to_string());
        }

        let mut parts = relative.components().peekable();
        if parts.peek().is_none() {
            return Err(io::Error::other("missing cache-relative file name"));
        }
        while let Some(Component::Normal(name)) = parts.peek().copied() {
            parts.next();
            let name = name
                .to_str()
                .filter(|name| !name.chars().any(char::is_control))
                .ok_or_else(|| io::Error::other("path cannot be displayed losslessly"))?;
            path.push(name);
            if is_safelisted(name) || ledger.is_protected(&path, name, &self.home) {
                return Err(io::Error::other(
                    "protected by the safelist, ledger or ignore file",
                ));
            }
            if parts.peek().is_none() {
                let parent = path
                    .parent()
                    .ok_or_else(|| io::Error::other("missing parent"))?;
                let parent_meta = check_dir(parent, self.device, self.user)?;
                if parent_meta.mode() & 0o300 != 0o300 {
                    return Err(io::Error::other(
                        "parent directory is not writable and searchable",
                    ));
                }
                let meta = regular_file(&path)?.metadata()?;
                if !meta.is_file()
                    || meta.dev() != self.device
                    || meta.uid() != self.user
                    || meta.nlink() != 1
                    || meta.mode() & 0o400 == 0
                {
                    return Err(io::Error::other(
                        "file ownership, links, filesystem or permissions are unsuitable",
                    ));
                }
                if fs::canonicalize(&path)? != path {
                    return Err(io::Error::other(
                        "path no longer resolves inside the reviewed cache tree",
                    ));
                }
                if meta.mtime() <= 0
                    || now.checked_sub(meta.mtime() as u64).is_none_or(|age| {
                        age < AGE_SECS || age == AGE_SECS && meta.mtime_nsec() > 0
                    })
                {
                    return Err(io::Error::other(
                        "file was modified within the last 365 days",
                    ));
                }
                let snapshot = format!(
                    "{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",
                    meta.dev(),
                    meta.ino(),
                    meta.size(),
                    meta.mode(),
                    meta.uid(),
                    meta.mtime(),
                    meta.mtime_nsec(),
                    meta.ctime(),
                    meta.ctime_nsec(),
                    identities.join(","),
                );
                return Ok(Candidate {
                    snapshot,
                    size: meta.size(),
                });
            }
            identities.push(check_dir(&path, self.device, self.user)?.ino().to_string());
        }
        Err(io::Error::other("invalid cache-relative path"))
    }
}

fn check_dir(path: &Path, device: u64, user: u32) -> io::Result<Metadata> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.dev() != device || meta.uid() != user || meta.mode() & 0o100 == 0 {
        return Err(io::Error::other(
            "cache directory is linked, crosses a filesystem boundary, or is inaccessible",
        ));
    }
    Ok(meta)
}

fn scan(
    root: &CacheRoot,
    ledger: &Ledger,
    now: u64,
) -> (BTreeMap<PathBuf, Candidate>, Vec<(PathBuf, String)>) {
    let mut selected = BTreeMap::new();
    let mut issues = Vec::new();
    let mut pending = vec![root.path.clone()];
    while let Some(dir) = pending.pop() {
        if check_dir(&dir, root.device, root.user).is_err()
            || fs::canonicalize(&dir).ok().as_ref() != Some(&dir)
        {
            issues.push((
                dir,
                "cache directory changed or cannot be read safely".to_owned(),
            ));
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => {
                issues.push((dir, err.to_string()));
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => {
                    issues.push((dir.clone(), err.to_string()));
                    continue;
                }
            };
            let path = entry.path();
            let name = entry.file_name();
            let Some(name) = name
                .to_str()
                .filter(|name| !name.chars().any(char::is_control))
            else {
                continue;
            };
            let typ = match entry.file_type() {
                Ok(typ) => typ,
                Err(err) => {
                    issues.push((path, err.to_string()));
                    continue;
                }
            };
            if typ.is_dir() && !is_safelisted(name) && !ledger.is_protected(&path, name, &root.home)
            {
                if check_dir(&path, root.device, root.user).is_ok() {
                    pending.push(path);
                } else {
                    issues.push((
                        path,
                        "cache directory crosses a filesystem boundary or is inaccessible".into(),
                    ));
                }
            } else if typ.is_file() {
                let relative = path
                    .strip_prefix(&root.path)
                    .expect("directory entry under the cache root");
                if let Ok(candidate) = root.candidate(relative, ledger, now) {
                    if has_open_handles(&path) {
                        issues.push((
                            path,
                            "open file or lsof could not confirm it is closed".into(),
                        ));
                    } else {
                        selected.insert(relative.to_owned(), candidate);
                    }
                }
            }
        }
    }
    (selected, issues)
}

fn read_plan(plan: &Path) -> io::Result<BTreeMap<PathBuf, String>> {
    let mut raw = String::new();
    regular_file(plan)?
        .take(MAX_PLAN_BYTES + 1)
        .read_to_string(&mut raw)?;
    let mut lines = raw.lines();
    let complete = lines.next_back() == Some("TGC-PLAN-END");
    if !complete
        || raw.len() as u64 > MAX_PLAN_BYTES
        || !raw.ends_with('\n')
        || lines.next() != Some(PLAN_HEADER)
    {
        return Err(io::Error::other("invalid or incomplete aged-cache plan"));
    }
    let mut items = BTreeMap::new();
    for line in lines {
        let Some((snapshot, rel)) = line.split_once('\t') else {
            return Err(io::Error::other("invalid aged-cache plan entry"));
        };
        let path = PathBuf::from(rel);
        if snapshot.is_empty()
            || !snapshot
                .bytes()
                .all(|byte| byte.is_ascii_digit() || b"-:,".contains(&byte))
            || rel.is_empty()
            || rel.chars().any(char::is_control)
            || !path
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
            || items.insert(path, snapshot.to_owned()).is_some()
        {
            return Err(io::Error::other(
                "invalid or duplicate aged-cache plan entry",
            ));
        }
    }
    Ok(items)
}

fn save_plan(plan: &Path, candidates: &BTreeMap<PathBuf, Candidate>) -> io::Result<()> {
    // A final marker distinguishes a complete plan from an interrupted write ending at a row.
    let mut text = format!("{PLAN_HEADER}\n");
    for (path, candidate) in candidates {
        text.push_str(&format!("{}\t{}\n", candidate.snapshot, path.display()));
    }
    text.push_str("TGC-PLAN-END\n");
    if text.len() as u64 > MAX_PLAN_BYTES {
        return Err(io::Error::other("reviewed cache plan is too large"));
    }
    let mut file = private_new_file(plan)?;
    if let Err(error) = file
        .write_all(text.as_bytes())
        .and_then(|_| file.sync_all())
    {
        let _ = fs::remove_file(plan);
        return Err(error);
    }
    Ok(())
}

pub fn run(
    state: &mut JobState,
    opts: &SweepOptions,
    plan: Option<&Path>,
    printer: &Printer,
) -> u8 {
    if crate::step_0000_load_ledger(state, printer) != RC_OK {
        return RC_SEVERE_ERR;
    }
    let root = match CacheRoot::open(&state.home) {
        Ok(root) => root,
        Err(error) if error.kind() == io::ErrorKind::NotFound && !opts.execute => {
            println!("No ~/Library/Caches directory found.");
            if let Some(plan) = plan {
                if let Err(err) = save_plan(plan, &BTreeMap::new()) {
                    eprintln!("Could not save the cache plan: {err}");
                    return RC_SEVERE_ERR;
                }
            }
            return RC_OK;
        }
        Err(error) => {
            eprintln!("Could not open the macOS cache directory: {error}");
            return RC_SEVERE_ERR;
        }
    };

    if !opts.execute {
        let (items, issues) = scan(&root, &state.ledger, state.now);
        let bytes = items
            .values()
            .fold(0u64, |total, item| total.saturating_add(item.size));
        for (path, item) in &items {
            println!(
                "Would archive ~/Library/Caches/{} ({}) — last modified at least 365 days ago.",
                path.display(),
                format_bytes(item.size)
            );
        }
        for (path, why) in issues {
            eprintln!("Skipped {path:?}: {why}");
        }
        println!(
            "{} eligible cache file(s), {} logical bytes.",
            items.len(),
            bytes
        );
        if let Err(rc) = guard::check_sweep_totals(items.len(), bytes, opts.force) {
            return rc;
        }
        if let Some(plan) = plan {
            if let Err(err) = save_plan(plan, &items) {
                eprintln!("Could not save the cache plan: {err}");
                return RC_SEVERE_ERR;
            }
            println!("Saved the reviewed paths to {plan:?}.");
        }
        return RC_OK;
    }

    let Some(plan) = plan else {
        return RC_SEVERE_ERR;
    };
    let items = match read_plan(plan) {
        Ok(items) => items,
        Err(err) => {
            eprintln!("Could not load the reviewed cache plan: {err}");
            return RC_SEVERE_ERR;
        }
    };
    let mut bytes = 0u64;
    let mut ready = BTreeSet::new();
    let mut rc = RC_OK;
    for (relative, reviewed) in &items {
        let path = root.path.join(relative);
        match root.candidate(relative, &state.ledger, state.now) {
            Ok(candidate) if candidate.snapshot == *reviewed && !has_open_handles(&path) => {
                bytes = bytes.saturating_add(candidate.size);
                ready.insert(relative);
            }
            _ => {
                eprintln!(
                    "Skipped {path:?}: changed, protected, inaccessible or open since preview."
                );
                rc = RC_PARTIAL_ERR;
            }
        }
    }
    if let Err(rc) = guard::check_sweep_totals(ready.len(), bytes, opts.force) {
        return rc;
    }
    for relative in ready {
        let path = root.path.join(relative);
        let reviewed = &items[relative];
        let result = archive_and_drop(
            &path,
            &state.fds.trash_dir,
            &root.home,
            state.now,
            opts.require_backup,
            opts.rclone_remote.as_deref(),
            || {
                if has_open_handles(&path)
                    || root.candidate(relative, &state.ledger, state.now)?.snapshot != *reviewed
                {
                    return Err(io::Error::other(
                        "file changed or opened during archival; preview again",
                    ));
                }
                Ok(())
            },
        );
        match result {
            Ok((id, bytes)) => {
                println!("Archived ~/Library/Caches/{} as {id}.", relative.display());
                log_audit(
                    &state.fds.audit_file,
                    state.now,
                    true,
                    "ARCHIVED",
                    bytes,
                    &path,
                    &id,
                );
            }
            Err(code) if code == RC_SEVERE_ERR => return code,
            Err(code) => rc = rc.max(code),
        }
    }
    rc
}
