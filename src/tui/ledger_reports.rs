//! Read-only listings for the ledger and its protection rules.

use std::fmt::Write as _;

use super::{
    append_identifier_total, append_listing, escape_controls, library_report::local_time,
    load_job_state, totals_by_identifier, ListingRow, Report, ReportBody, Style,
};
use crate::{
    diag::{format_bytes, format_duration, Printer},
    jcl::{RC_OK, RC_SEVERE_ERR, RC_WARNING},
    step_0000_load_ledger, JobState,
};

pub(super) fn status() -> Report {
    load_report(format_status)
}

pub(super) fn protected() -> Report {
    load_report(format_protected)
}

fn load_report(format_report: fn(&JobState, &mut ReportBody) -> u8) -> Report {
    let mut state = match load_job_state() {
        Ok(state) => state,
        Err(report) => return report,
    };
    let printer = Printer::capture_diagnostics();
    let load_rc = step_0000_load_ledger(&mut state, &printer);
    let mut body = ReportBody::with_diagnostics(&printer.captured_diagnostics());
    let rc = if load_rc == RC_SEVERE_ERR {
        load_rc
    } else {
        load_rc.max(format_report(&state, &mut body))
    };
    Report::from_rc(rc, body)
}

fn format_epoch(epoch: u64) -> String {
    i64::try_from(epoch).map(local_time).unwrap_or_else(|_| String::from("?"))
}

fn format_status(state: &JobState, text: &mut ReportBody) -> u8 {
    let mut entries: Vec<_> = state.ledger.quarantined.values().collect();
    entries.sort_by_key(|entry| (std::cmp::Reverse(entry.size_bytes), &entry.path));
    let mut tracked_bytes = 0u64;
    let mut ready_bytes = 0u64;
    let mut ready = 0;
    let mut rows = Vec::with_capacity(entries.len());
    let totals = totals_by_identifier(
        entries
            .iter()
            .map(|entry| (entry.identifier.as_str(), entry.size_bytes)),
    );
    for entry in entries {
        tracked_bytes = tracked_bytes.saturating_add(entry.size_bytes);
        let is_ready = entry.is_expired(state.now);
        if is_ready {
            ready += 1;
            ready_bytes = ready_bytes.saturating_add(entry.size_bytes);
        }
        let mut detail = format!(
            "ID: {}  |  First seen: {}  |  Last seen: {}",
            escape_controls(&entry.identifier),
            format_epoch(entry.orphaned_epoch),
            format_epoch(entry.last_seen_epoch),
        );
        let id_total = totals
            .get(entry.identifier.as_str())
            .copied()
            .unwrap_or((1, entry.size_bytes));
        append_identifier_total(&mut detail, id_total);
        rows.push(ListingRow {
            fields: [
                if is_ready {
                    "Q READY".into()
                } else {
                    "Q WAIT".into()
                },
                entry.size_bytes.to_string(),
                format_duration(entry.remaining_secs(state.now)),
                escape_controls(&entry.path.to_string_lossy()),
            ],
            detail: Some(detail),
            attention: is_ready,
        });
    }
    let tracked = rows.len();
    let _ = writeln!(
        text,
        "{tracked} tracked  |  {ready} ready  |  {} in grace period",
        tracked - ready
    );
    text.styled(
        &format!(
            "{tracked_bytes} estimated bytes tracked ({})",
            format_bytes(tracked_bytes)
        ),
        Style::Estimate,
    );
    let _ = writeln!(text);
    text.styled(
        &format!(
            "{ready_bytes} estimated bytes ready ({})",
            format_bytes(ready_bytes)
        ),
        Style::Estimate,
    );
    let _ = writeln!(
        text,
        "\nLedger: {}\nTrash: {}",
        escape_controls(&state.fds.ledger_file.to_string_lossy()),
        escape_controls(&state.fds.trash_dir.to_string_lossy()),
    );
    if rows.is_empty() {
        let _ = writeln!(text, "\nQuarantine ledger is empty.");
        return RC_OK;
    }
    append_listing(
        text,
        ["STATE", "SAVED EST. B", "TTL LEFT", "PATH"],
        [Style::Text, Style::Estimate, Style::Secondary, Style::Text],
        &rows,
    );
    RC_WARNING
}

fn format_protected(state: &JobState, text: &mut ReportBody) -> u8 {
    let pins = &state.ledger.protected;
    let ignores = &state.ledger.external_ignores;
    let _ = writeln!(
        text,
        "{} ledger pins  |  {} ignore-file rules\nLedger: {}\nIgnore: {}",
        pins.len(),
        ignores.len(),
        escape_controls(&state.fds.ledger_file.to_string_lossy()),
        escape_controls(&state.fds.ignore_file.to_string_lossy()),
    );
    let rows: Vec<_> = pins
        .values()
        .map(|pin| {
            rule(
                "Ledger pin",
                &pin.identifier,
                format_epoch(pin.orphaned_epoch),
            )
        })
        .chain(
            ignores
                .iter()
                .map(|target| rule("Ignore file", target, "—".into())),
        )
        .collect();
    if rows.is_empty() {
        let _ = writeln!(text, "\nNo user-defined protection rules.");
    } else {
        let _ = writeln!(
            text,
            "Bytes are unavailable for protection rules. The scanner skips protected entries."
        );
        append_listing(
            text,
            ["SOURCE", "SCOPE", "PINNED (LOCAL)", "EST. B", "TARGET"],
            [
                Style::Text,
                Style::Secondary,
                Style::Secondary,
                Style::Secondary,
                Style::Text,
            ],
            &rows,
        );
    }
    RC_OK
}

fn rule(source: &str, target: &str, added: String) -> ListingRow<5> {
    let scope = if target.starts_with('/') || target.starts_with("~/") || target == "~" {
        "Path/tree"
    } else {
        "Name/ID"
    };
    ListingRow {
        fields: [
            source.into(),
            scope.into(),
            added,
            "n/a".into(),
            escape_controls(target),
        ],
        detail: None,
        attention: false,
    }
}
