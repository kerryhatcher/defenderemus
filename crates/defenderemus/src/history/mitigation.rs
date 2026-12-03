use super::{StoredFinding, findings, header};
use clap::ValueEnum;
use rusqlite::Connection;
use serde::Serialize;
use std::io::{self, Write};

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Kind {
    Review,
    UpdateAvailable,
    LegacyProtocol,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::UpdateAvailable => "update_available",
            Self::LegacyProtocol => "legacy_protocol",
        }
    }
}

#[derive(Serialize)]
struct FindingList {
    audit_id: i64,
    findings: Vec<StoredFinding>,
}

fn list(db: &Connection, audit_id: Option<i64>, kind: Option<Kind>) -> io::Result<FindingList> {
    let audit_id = header(db, audit_id)?.audit_id;
    let mut findings = findings(db, audit_id).map_err(io::Error::other)?;
    if let Some(kind) = kind {
        findings.retain(|finding| finding.kind == kind.as_str());
    }
    Ok(FindingList { audit_id, findings })
}

pub(crate) fn print_list(
    db: &Connection,
    audit_id: Option<i64>,
    kind: Option<Kind>,
    json: bool,
    output: &mut impl Write,
) -> io::Result<()> {
    let list = list(db, audit_id, kind)?;
    if json {
        return crate::write_json(output, &list);
    }
    writeln!(
        output,
        "Audit {}: {} findings",
        list.audit_id,
        list.findings.len()
    )?;
    for finding in list.findings {
        writeln!(
            output,
            "{} ({}) — {}\n  Mitigation: {}",
            finding.id.escape_debug(),
            finding.kind.escape_debug(),
            finding.evidence.escape_debug(),
            finding.mitigation.escape_debug(),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Kind, compare, list};
    use crate::history::fixture;

    #[test]
    fn lists_saved_mitigations_filtered_by_kind() -> Result<(), Box<dyn std::error::Error>> {
        let db = fixture()?;
        let list_result = list(&db, None, Some(Kind::Review))?;
        assert_eq!(list_result.audit_id, 2);
        assert_eq!(
            list_result
                .findings
                .first()
                .map(|finding| finding.mitigation.as_str()),
            Some("review the evidence"),
        );
        assert_eq!(
            list(&db, None, Some(Kind::UpdateAvailable))?.findings.len(),
            0
        );
        Ok(())
    }
    #[test]
    fn separates_new_changed_and_unobserved_findings() -> Result<(), Box<dyn std::error::Error>> {
        let db = fixture()?;
        db.execute_batch(
            "INSERT INTO findings VALUES
                (1, 'review:test', 'review', 1, 'test', 'old evidence', 'review the evidence'),
                (1, 'review:prior', 'review', 1, 'test', 'was present', 'review the evidence'),
                (2, 'review:new', 'review', 1, 'test', 'new evidence', 'review the evidence');
             INSERT INTO checks (audit_id, name, status, detail)
                VALUES (2, 'test', 'unavailable', 'collector failed');",
        )?;
        let diff = compare(&db, 1, 2)?;
        assert_eq!(
            diff.new.first().map(|finding| finding.id.as_str()),
            Some("review:new")
        );
        assert_eq!(
            diff.changed
                .first()
                .map(|change| change.before.evidence.as_str()),
            Some("old evidence")
        );
        assert_eq!(
            diff.not_observed.first().map(|finding| finding.id.as_str()),
            Some("review:prior")
        );
        assert_eq!(
            diff.coverage_gaps
                .first()
                .map(|check| check.status.as_str()),
            Some("unavailable")
        );
        Ok(())
    }
}

#[derive(Serialize)]
struct FindingChange {
    before: StoredFinding,
    after: StoredFinding,
}

#[derive(Serialize)]
struct FindingDiff {
    from_audit_id: i64,
    to_audit_id: i64,
    new: Vec<StoredFinding>,
    changed: Vec<FindingChange>,
    not_observed: Vec<StoredFinding>,
    coverage_gaps: Vec<super::StoredCheck>,
}

fn compare(db: &Connection, from: i64, to: i64) -> io::Result<FindingDiff> {
    super::ensure_same_host(db, from, to)?;
    let mut earlier = findings(db, from)
        .map_err(io::Error::other)?
        .into_iter()
        .map(|finding| (finding.id.clone(), finding))
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut diff = FindingDiff {
        from_audit_id: from,
        to_audit_id: to,
        new: Vec::new(),
        changed: Vec::new(),
        not_observed: Vec::new(),
        coverage_gaps: super::checks(db, to)
            .map_err(io::Error::other)?
            .into_iter()
            .filter(|check| check.status != "completed")
            .collect(),
    };
    for after in findings(db, to).map_err(io::Error::other)? {
        match earlier.remove(&after.id) {
            None => diff.new.push(after),
            Some(before) if before != after => diff.changed.push(FindingChange { before, after }),
            Some(_) => {}
        }
    }
    diff.not_observed = earlier.into_values().collect();
    Ok(diff)
}

pub(crate) fn print_diff(
    db: &Connection,
    from: i64,
    to: i64,
    json: bool,
    output: &mut impl Write,
) -> io::Result<()> {
    let diff = compare(db, from, to)?;
    if json {
        return crate::write_json(output, &diff);
    }
    writeln!(output, "Audit {from} → {to}")?;
    for finding in diff.new {
        writeln!(
            output,
            "New {}: {}",
            finding.id.escape_debug(),
            finding.evidence.escape_debug()
        )?;
    }
    for FindingChange { before, after } in diff.changed {
        writeln!(
            output,
            "Changed {}:\n  Before: {}\n  After: {}",
            after.id.escape_debug(),
            before.evidence.escape_debug(),
            after.evidence.escape_debug()
        )?;
    }
    for finding in diff.not_observed {
        writeln!(output, "Not observed: {}", finding.id.escape_debug())?;
    }
    for check in diff.coverage_gaps {
        writeln!(
            output,
            "Coverage {} ({}): {}",
            check.name.escape_debug(),
            check.status.escape_debug(),
            check.detail.escape_debug()
        )?;
    }
    Ok(())
}
