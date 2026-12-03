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
    use super::{Kind, list};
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
}
