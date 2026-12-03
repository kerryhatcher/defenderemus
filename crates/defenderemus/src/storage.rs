use defenderemus_core::{CheckStatus, FindingKind, Report};
use rusqlite::{Connection, TransactionBehavior, params};
use std::{error::Error, fs, io, path::Path, time::Duration};

const SCHEMA: &str = "
CREATE TABLE audits (
    id INTEGER PRIMARY KEY,
    report_schema_version INTEGER NOT NULL,
    scanned_at_unix_seconds INTEGER NOT NULL,
    hostname TEXT,
    os TEXT NOT NULL
);
CREATE TABLE findings (
    audit_id INTEGER NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    advisory_step INTEGER NOT NULL,
    asset TEXT NOT NULL,
    evidence TEXT NOT NULL,
    mitigation TEXT NOT NULL,
    PRIMARY KEY (audit_id, finding_id)
);
CREATE INDEX findings_by_id ON findings (finding_id, audit_id);
CREATE TABLE checks (
    id INTEGER PRIMARY KEY,
    audit_id INTEGER NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    status TEXT NOT NULL,
    detail TEXT NOT NULL
);
CREATE INDEX checks_by_audit ON checks (audit_id);
PRAGMA user_version = 1;
";

fn prepare_database_path(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let mut directory = fs::DirBuilder::new();
    directory.recursive(true);
    let mut file = fs::OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        directory.mode(0o700);
        file.mode(0o600);
    }
    if let Some(parent) = parent {
        directory.create(parent)?;
    }
    match file.open(path) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

pub(super) fn save_audit(path: &Path, report: &Report) -> Result<i64, Box<dyn Error>> {
    let scanned_at = i64::try_from(report.scanned_at_unix_seconds)?;
    prepare_database_path(path)?;
    let mut db = Connection::open(path)?;
    db.busy_timeout(Duration::from_secs(10))?;
    db.pragma_update(None, "foreign_keys", true)?;

    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    match tx.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))? {
        0 => tx.execute_batch(SCHEMA)?,
        1 => {}
        version => {
            return Err(
                io::Error::other(format!("unsupported database schema version {version}")).into(),
            );
        }
    }

    tx.execute(
        "INSERT INTO audits (report_schema_version, scanned_at_unix_seconds, hostname, os)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            report.schema_version,
            scanned_at,
            report.hostname,
            report.os
        ],
    )?;
    let audit_id = tx.last_insert_rowid();
    {
        let mut insert = tx.prepare(
            "INSERT INTO findings (audit_id, finding_id, kind, advisory_step, asset, evidence, mitigation)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for finding in &report.findings {
            let kind = match finding.kind {
                FindingKind::Review => "review",
                FindingKind::UpdateAvailable => "update_available",
                FindingKind::LegacyProtocol => "legacy_protocol",
            };
            insert.execute(params![
                audit_id,
                finding.id,
                kind,
                finding.advisory_step,
                finding.asset,
                finding.evidence,
                finding.mitigation,
            ])?;
        }
    }
    {
        let mut insert = tx.prepare(
            "INSERT INTO checks (audit_id, name, status, detail) VALUES (?1, ?2, ?3, ?4)",
        )?;
        for check in &report.checks {
            let status = match check.status {
                CheckStatus::Completed => "completed",
                CheckStatus::Unavailable => "unavailable",
                CheckStatus::Inconclusive => "inconclusive",
                CheckStatus::Skipped => "skipped",
            };
            insert.execute(params![audit_id, check.name, status, check.detail])?;
        }
    }
    tx.commit()?;
    Ok(audit_id)
}
