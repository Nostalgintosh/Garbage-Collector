//! Long listing for the interactive Library Check, built from the normal check job.

use std::collections::BTreeMap;
use std::ffi::{c_char, c_int, c_long, CStr};
use std::fmt::Write as _;
use std::mem::MaybeUninit;
use std::os::unix::fs::MetadataExt;
use std::ptr;

use super::{
    append_identifier_total, append_listing, escape_controls, load_job_state, totals_by_identifier,
    ListingRow, Report, ReportBody, Style,
};
use crate::{
    diag::{format_bytes, format_duration, Printer},
    jcl::RC_SEVERE_ERR,
    reconcile_check, run_check_job, JobState,
};

pub(super) fn load() -> Report {
    let mut state = match load_job_state() {
        Ok(state) => state,
        Err(report) => return report,
    };
    let printer = Printer::capture_diagnostics();
    let rc = run_check_job(&mut state, false, false, &printer, reconcile_check);
    let diagnostics = printer.captured_diagnostics();
    let body = if rc == RC_SEVERE_ERR {
        ReportBody::with_diagnostics(&format!("Library check stopped.\n{diagnostics}"))
    } else {
        format_listing(&state, &diagnostics)
    };
    Report::from_rc(rc, body)
}

fn format_listing(state: &JobState, diagnostics: &str) -> ReportBody {
    let scan = &state.scan;
    let mut eligible = 0;
    let mut total_bytes: u64 = 0;
    for finding in &scan.dangling {
        total_bytes = total_bytes.saturating_add(finding.size_bytes);
        if state
            .ledger
            .quarantined
            .get(&finding.path)
            .is_some_and(|record| record.is_expired(state.now))
        {
            eligible += 1;
        }
    }
    let mut text = ReportBody::with_diagnostics(diagnostics);
    let _ = writeln!(
        text,
        "SYSPRINT  Library check (dry run)\n\
         {} roots  |  {} entries inspected\n\
         {} owned  |  {} safelisted  |  {} protected\n\
         {} findings  |  {} newly observed  |  {eligible} eligible",
        state.owners.total_roots(),
        scan.total_inspected,
        scan.owned_count,
        scan.safelisted_count,
        scan.protected_count,
        scan.dangling.len(),
        state.reconcile.newly_quarantined.len(),
    );
    text.styled(
        &format!(
            "{total_bytes} estimated bytes ({}) including directory contents",
            format_bytes(total_bytes)
        ),
        Style::Estimate,
    );
    let _ = writeln!(text);
    if scan.dangling.is_empty() {
        let _ = writeln!(text, "\nNo dangling references.");
        return text;
    }
    let _ = writeln!(
        text,
        "ENTRY B is the metadata size. EST. B includes directory contents."
    );
    let totals = totals_by_identifier(
        scan.dangling
            .iter()
            .map(|entry| (entry.identifier.as_str(), entry.size_bytes)),
    );
    let mut rows = Vec::with_capacity(scan.dangling.len());
    let mut users = BTreeMap::new();
    let mut groups = BTreeMap::new();
    for finding in &scan.dangling {
        let meta = &finding.metadata;
        let record = state.ledger.quarantined.get(&finding.path);
        let owner = users
            .entry(meta.uid())
            .or_insert_with(|| user_name(meta.uid()));
        let group = groups
            .entry(meta.gid())
            .or_insert_with(|| group_name(meta.gid()));
        let is_expired = record.is_some_and(|r| r.is_expired(state.now));
        let gate = match record {
            Some(r) if r.is_expired(state.now) => String::from("Eligible for trash staging"),
            Some(r) => format!(
                "Grace period: {} remaining",
                format_duration(r.remaining_secs(state.now))
            ),
            None => String::from("Newly observed (not yet in ledger)"),
        };
        let mut detail = format!(
            "TGC: {}  |  No active owner found  |  {gate}",
            escape_controls(&finding.identifier),
        );
        let id_total = totals
            .get(finding.identifier.as_str())
            .copied()
            .unwrap_or((1, finding.size_bytes));
        append_identifier_total(&mut detail, id_total);
        rows.push(ListingRow {
            fields: [
                mode_string(meta.mode()),
                meta.nlink().to_string(),
                owner.clone(),
                group.clone(),
                meta.size().to_string(),
                finding.size_bytes.to_string(),
                local_time(meta.mtime()),
                escape_controls(&finding.path.to_string_lossy()),
            ],
            detail: Some(detail),
            attention: is_expired,
        });
    }
    append_listing(
        &mut text,
        [
            "MODE",
            "LINKS",
            "OWNER",
            "GROUP",
            "ENTRY B",
            "EST. B",
            "MODIFIED (LOCAL)",
            "PATH",
        ],
        [
            Style::Text,
            Style::Secondary,
            Style::Secondary,
            Style::Secondary,
            Style::Secondary,
            Style::Estimate,
            Style::Secondary,
            Style::Text,
        ],
        &rows,
    );
    text
}

fn mode_string(mode: u32) -> String {
    let entry_type = match mode & 0o170000 {
        0o100000 => '-',
        0o040000 => 'd',
        0o120000 => 'l',
        0o010000 => 'p',
        0o140000 => 's',
        0o020000 => 'c',
        0o060000 => 'b',
        _ => '?',
    };
    let mut text = String::with_capacity(10);
    text.push(entry_type);
    for (shift, special, exec_mark, no_exec_mark) in [
        (6, 0o4000, 's', 'S'),
        (3, 0o2000, 's', 'S'),
        (0, 0o1000, 't', 'T'),
    ] {
        text.push(if mode & (4 << shift) != 0 { 'r' } else { '-' });
        text.push(if mode & (2 << shift) != 0 { 'w' } else { '-' });
        text.push(match (mode & special != 0, mode & (1 << shift) != 0) {
            (true, true) => exec_mark,
            (true, false) => no_exec_mark,
            (false, true) => 'x',
            (false, false) => '-',
        });
    }
    text
}

// macOS SDK layouts from pwd.h, grp.h, and _time.h. The account lookups use
// caller-owned buffers, so missing or oversized records can fall back to IDs.
#[repr(C)]
struct Passwd {
    name: *const c_char,
    password: *const c_char,
    uid: u32,
    gid: u32,
    change: c_long,
    class: *const c_char,
    gecos: *const c_char,
    dir: *const c_char,
    shell: *const c_char,
    expire: c_long,
}

#[repr(C)]
struct Group {
    name: *const c_char,
    password: *const c_char,
    gid: u32,
    members: *const *const c_char,
}

#[repr(C)]
struct Tm {
    sec: c_int,
    min: c_int,
    hour: c_int,
    mday: c_int,
    mon: c_int,
    year: c_int,
    wday: c_int,
    yday: c_int,
    isdst: c_int,
    gmtoff: c_long,
    zone: *const c_char,
}

extern "C" {
    fn getpwuid_r(
        uid: u32,
        record: *mut Passwd,
        buf: *mut c_char,
        len: usize,
        result: *mut *mut Passwd,
    ) -> c_int;
    fn getgrgid_r(
        gid: u32,
        record: *mut Group,
        buf: *mut c_char,
        len: usize,
        result: *mut *mut Group,
    ) -> c_int;
    fn localtime_r(time: *const c_long, tm: *mut Tm) -> *mut Tm;
    fn strftime(buf: *mut c_char, len: usize, fmt: *const c_char, tm: *const Tm) -> usize;
}

fn user_name(uid: u32) -> String {
    let mut record = MaybeUninit::uninit();
    let mut result = ptr::null_mut();
    let mut buf = [0; 4096];
    // A successful lookup supplies a null-terminated name inside the live buffer.
    unsafe {
        if getpwuid_r(
            uid,
            record.as_mut_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        ) == 0
            && !result.is_null()
            && !(*result).name.is_null()
        {
            return escape_controls(&CStr::from_ptr((*result).name).to_string_lossy());
        }
    }
    uid.to_string()
}

fn group_name(gid: u32) -> String {
    let mut record = MaybeUninit::uninit();
    let mut result = ptr::null_mut();
    let mut buf = [0; 4096];
    // A successful lookup supplies a null-terminated name inside the live buffer.
    unsafe {
        if getgrgid_r(
            gid,
            record.as_mut_ptr(),
            buf.as_mut_ptr(),
            buf.len(),
            &mut result,
        ) == 0
            && !result.is_null()
            && !(*result).name.is_null()
        {
            return escape_controls(&CStr::from_ptr((*result).name).to_string_lossy());
        }
    }
    gid.to_string()
}

pub(super) fn local_time(epoch: c_long) -> String {
    let mut date = MaybeUninit::uninit();
    let mut buf = [0; 40];
    // Only use the output structures after the corresponding C call succeeds.
    unsafe {
        let date = localtime_r(&epoch, date.as_mut_ptr());
        if !date.is_null()
            && strftime(
                buf.as_mut_ptr(),
                buf.len(),
                c"%Y-%m-%d %H:%M:%S".as_ptr(),
                date,
            ) > 0
        {
            return CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned();
        }
    }
    String::from("?")
}

#[cfg(test)]
mod tests {
    use super::mode_string;

    #[test]
    fn long_listing_modes_include_entry_type_and_special_permissions() {
        assert_eq!(mode_string(0o100640), "-rw-r-----");
        assert_eq!(mode_string(0o041755), "drwxr-xr-t");
        assert_eq!(mode_string(0o106750), "-rwsr-s---");
        assert_eq!(mode_string(0o104640), "-rwSr-----");
        assert_eq!(mode_string(0o010600), "prw-------");
    }
}
