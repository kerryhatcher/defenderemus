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
    use super::{Status, events, record};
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
    #[test]
    fn triage_history_keeps_hosts_separate_and_returns_latest_decision()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut db = fixture()?;
        assert!(events(&db, None, None, true)?.is_empty());
        record(
            &mut db,
            Some(2),
            "review:test",
            Status::InProgress,
            "assigned",
        )?;
        record(
            &mut db,
            Some(2),
            "review:test",
            Status::Resolved,
            "verified",
        )?;
        db.execute_batch(
            "INSERT INTO audits VALUES (3, 1, 100, 'other-host', 'linux');
             INSERT INTO findings VALUES
                (3, 'review:test', 'review', 1, 'test', 'also present', 'review');",
        )?;
        record(
            &mut db,
            Some(3),
            "review:test",
            Status::AcceptedRisk,
            "different host",
        )?;

        let latest = events(&db, Some(2), Some("review:test"), true)?;
        assert_eq!(latest.len(), 1);
        assert_eq!(
            latest.first().map(|event| event.status.as_str()),
            Some("resolved")
        );
        assert_eq!(events(&db, Some(2), None, false)?.len(), 2);
        let other = events(&db, None, None, false)?;
        assert_eq!(
            other.first().map(|event| event.note.as_str()),
            Some("different host")
        );
        Ok(())
    }
}

#[derive(serde::Serialize)]
struct Event {
    id: i64,
    audit_id: i64,
    finding_id: String,
    recorded_at_unix_seconds: i64,
    status: String,
    note: String,
}

fn events(
    db: &Connection,
    audit_id: Option<i64>,
    finding_id: Option<&str>,
    latest_only: bool,
) -> io::Result<Vec<Event>> {
    let audit = header(db, audit_id)?;
    let hostname = audit
        .hostname
        .as_deref()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            io::Error::other("the audit has no hostname for looking up triage decisions")
        })?;
    let version: u32 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(io::Error::other)?;
    if version < 3 {
        return Ok(Vec::new());
    }
    let mut select = db
        .prepare(
            "SELECT t.id, t.audit_id, t.finding_id, t.recorded_at_unix_seconds, t.status, t.note
         FROM triage_events t JOIN audits a ON a.id = t.audit_id
         WHERE a.hostname = ?1 AND a.os = ?2 AND (?3 IS NULL OR t.finding_id = ?3)
         ORDER BY t.id DESC",
        )
        .map_err(io::Error::other)?;
    let rows = select
        .query_map(params![hostname, audit.os, finding_id], |row| {
            Ok(Event {
                id: row.get(0)?,
                audit_id: row.get(1)?,
                finding_id: row.get(2)?,
                recorded_at_unix_seconds: row.get(3)?,
                status: row.get(4)?,
                note: row.get(5)?,
            })
        })
        .map_err(io::Error::other)?;
    let mut events = rows
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(io::Error::other)?;
    if latest_only {
        let mut seen = std::collections::BTreeSet::new();
        events.retain(|event| seen.insert(event.finding_id.clone()));
    }
    Ok(events)
}

pub(crate) fn print_history(
    db: &Connection,
    audit_id: Option<i64>,
    finding_id: Option<&str>,
    latest_only: bool,
    json: bool,
    output: &mut impl Write,
) -> io::Result<()> {
    let events = events(db, audit_id, finding_id, latest_only)?;
    if json {
        return crate::write_json(output, &events);
    }
    if events.is_empty() {
        return writeln!(output, "No matching triage decisions.");
    }
    writeln!(output, "EVENT  AUDIT  UNIX TIME  FINDING  STATUS  NOTE")?;
    for event in events {
        writeln!(
            output,
            "{}  {}  {}  {}  {}  {}",
            event.id,
            event.audit_id,
            event.recorded_at_unix_seconds,
            event.finding_id.escape_debug(),
            event.status.escape_debug(),
            event.note.escape_debug(),
        )?;
    }
    Ok(())
}
