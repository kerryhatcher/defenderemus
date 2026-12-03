use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use std::{io, path::Path, time::Duration};

pub(super) fn open(path: &Path) -> io::Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| io::Error::other(format!("could not open {}: {error}", path.display())))?;
    db.busy_timeout(Duration::from_secs(10))
        .map_err(io::Error::other)?;
    let version = db
        .pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))
        .map_err(io::Error::other)?;
    if !matches!(version, 1 | 2) {
        return Err(io::Error::other(format!(
            "unsupported database schema version {version}"
        )));
    }
    Ok(db)
}

#[derive(Debug, Serialize)]
pub(super) struct AuditSummary {
    pub(super) id: i64,
    pub(super) scanned_at_unix_seconds: i64,
    pub(super) hostname: Option<String>,
    pub(super) finding_count: i64,
}

pub(super) fn list(db: &Connection, limit: u32) -> rusqlite::Result<Vec<AuditSummary>> {
    let mut select = db.prepare(
        "SELECT a.id, a.scanned_at_unix_seconds, a.hostname,
                (SELECT count(*) FROM findings WHERE audit_id = a.id)
         FROM audits a ORDER BY a.id DESC LIMIT ?1",
    )?;
    select
        .query_map([limit], |row| {
            Ok(AuditSummary {
                id: row.get(0)?,
                scanned_at_unix_seconds: row.get(1)?,
                hostname: row.get(2)?,
                finding_count: row.get(3)?,
            })
        })?
        .collect()
}

#[cfg(test)]
pub(super) fn fixture() -> rusqlite::Result<Connection> {
    let db = Connection::open_in_memory()?;
    db.execute_batch(crate::storage::SCHEMA_V1)?;
    db.execute_batch(
        "INSERT INTO audits (id, report_schema_version, scanned_at_unix_seconds, hostname, os)
             VALUES (1, 1, 100, 'host', 'linux'), (2, 1, 100, 'host', 'linux');
         INSERT INTO findings (audit_id, finding_id, kind, advisory_step, asset, evidence, mitigation)
             VALUES (2, 'review:test', 'review', 1, 'test', 'present', 'review the evidence');",
    )?;
    Ok(db)
}

#[cfg(test)]
mod tests {
    use super::{fixture, list};

    #[test]
    fn lists_newest_audits_with_finding_count() -> rusqlite::Result<()> {
        let db = fixture()?;
        let entries = list(&db, 1)?;
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries.first().map(|entry| (entry.id, entry.finding_count)),
            Some((2, 1))
        );
        Ok(())
    }
}
