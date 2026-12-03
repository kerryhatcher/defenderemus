use super::header;
use clap::ValueEnum;
use rusqlite::{Connection, TransactionBehavior, params};
use std::{
    io::{self, Write},
    path::Path,
    time::SystemTime,
};

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum Status {
    Open,
    InProgress,
    Resolved,
    AcceptedRisk,
}

impl Status {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InProgress => "in_progress",
            Self::Resolved => "resolved",
            Self::AcceptedRisk => "accepted_risk",
        }
    }
}

fn record(
    db: &mut Connection,
    audit_id: Option<i64>,
    finding_id: &str,
    status: Status,
    note: &str,
) -> io::Result<i64> {
    let note = note.trim();
    if note.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a triage note is required",
        ));
    }
    let timestamp = SystemTime::UNIX_EPOCH
        .elapsed()
        .map_err(io::Error::other)?
        .as_secs();
    let timestamp = i64::try_from(timestamp).map_err(io::Error::other)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(io::Error::other)?;
    let audit = header(&tx, audit_id)?;
    if audit.hostname.as_deref().is_none_or(str::is_empty) {
        return Err(io::Error::other(
            "the audit has no hostname for tracking triage decisions",
        ));
    }
    crate::storage::migrate(&tx)?;
    let inserted = tx.execute(
        "INSERT INTO triage_events (audit_id, finding_id, recorded_at_unix_seconds, status, note)
         SELECT audit_id, finding_id, ?3, ?4, ?5
         FROM findings WHERE audit_id = ?1 AND finding_id = ?2",
        params![audit.audit_id, finding_id, timestamp, status.as_str(), note],
    ).map_err(io::Error::other)?;
    if inserted == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "finding {finding_id:?} was not recorded in audit {}",
                audit.audit_id
            ),
        ));
    }
    let id = tx.last_insert_rowid();
    tx.commit().map_err(io::Error::other)?;
    Ok(id)
}

pub(crate) fn print_record(
    path: &Path,
    audit_id: Option<i64>,
    finding_id: &str,
    status: Status,
    note: &str,
    output: &mut impl Write,
) -> io::Result<()> {
    let mut db = crate::storage::open_writer(path)
        .map_err(|error| io::Error::other(format!("could not open {}: {error}", path.display())))?;
    let id = record(&mut db, audit_id, finding_id, status, note)?;
    writeln!(output, "Recorded triage event {id} ({})", status.as_str())
}

#[cfg(test)]
mod tests {
    use super::{Status, record};
    use crate::history::fixture;

    #[test]
    fn appends_triage_events_for_recorded_findings_only() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut db = fixture()?;
        db.pragma_update(None, "foreign_keys", true)?;
        assert!(record(&mut db, Some(1), "review:test", Status::Resolved, "checked").is_err());
        assert_eq!(
            db.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))?,
            1
        );
        assert_eq!(
            record(
                &mut db,
                None,
                "review:test",
                Status::InProgress,
                " assigned "
            )?,
            1
        );
        assert_eq!(
            record(&mut db, None, "review:test", Status::Resolved, "verified")?,
            2
        );
        assert!(record(&mut db, None, "review:test", Status::Open, "  ").is_err());
        let rows = db
            .prepare("SELECT status, note FROM triage_events ORDER BY id")?
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(
            rows,
            [
                ("in_progress".to_owned(), "assigned".to_owned()),
                ("resolved".to_owned(), "verified".to_owned())
            ]
        );
        Ok(())
    }
}
