pub(super) mod mitigation;
pub(super) mod packages;
pub(super) mod triage;
pub(super) mod verify;

use defenderemus_core::InstalledPackage;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use std::{
    io::{self, Write},
    path::Path,
    time::Duration,
};

pub(super) fn open(path: &Path) -> io::Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|error| io::Error::other(format!("could not open {}: {error}", path.display())))?;
    db.busy_timeout(Duration::from_secs(10))
        .map_err(io::Error::other)?;
    let version = db
        .pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))
        .map_err(io::Error::other)?;
    if !(1..=crate::storage::CURRENT_SCHEMA).contains(&version) {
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

pub(super) fn print_list(
    db: &Connection,
    limit: u32,
    json: bool,
    output: &mut impl Write,
) -> io::Result<()> {
    let audits = list(db, limit).map_err(io::Error::other)?;
    if json {
        return crate::write_json(output, &audits);
    }
    writeln!(output, "AUDIT  UNIX TIME   HOST  FINDINGS")?;
    for audit in audits {
        writeln!(
            output,
            "{}  {}  {}  {}",
            audit.id,
            audit.scanned_at_unix_seconds,
            audit
                .hostname
                .as_deref()
                .unwrap_or("unknown")
                .escape_debug(),
            audit.finding_count,
        )?;
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub(super) struct AuditHeader {
    pub(super) audit_id: i64,
    schema_version: u32,
    scanned_at_unix_seconds: i64,
    pub(super) hostname: Option<String>,
    pub(super) os: String,
}

pub(super) fn header(db: &Connection, id: Option<i64>) -> io::Result<AuditHeader> {
    db.query_row(
        "SELECT id, report_schema_version, scanned_at_unix_seconds, hostname, os
         FROM audits WHERE id = COALESCE(?1, (SELECT max(id) FROM audits))",
        [id],
        |row| {
            Ok(AuditHeader {
                audit_id: row.get(0)?,
                schema_version: row.get(1)?,
                scanned_at_unix_seconds: row.get(2)?,
                hostname: row.get(3)?,
                os: row.get(4)?,
            })
        },
    )
    .optional()
    .map_err(io::Error::other)?
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            id.map_or_else(
                || "no stored audits".to_owned(),
                |id| format!("audit {id} does not exist"),
            ),
        )
    })
}

pub(super) fn ensure_same_host(db: &Connection, from: i64, to: i64) -> io::Result<()> {
    if from >= to {
        return Err(io::Error::other(
            "the first audit must be older than the second",
        ));
    }
    let from = header(db, Some(from))?;
    let to = header(db, Some(to))?;
    if from.hostname.is_none() || from.hostname != to.hostname || from.os != to.os {
        return Err(io::Error::other(
            "audits must have the same recorded hostname and OS",
        ));
    }
    Ok(())
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(super) struct StoredFinding {
    pub(super) id: String,
    pub(super) kind: String,
    pub(super) advisory_step: u8,
    pub(super) asset: String,
    pub(super) evidence: String,
    pub(super) mitigation: String,
}

pub(super) fn findings(db: &Connection, id: i64) -> rusqlite::Result<Vec<StoredFinding>> {
    db.prepare(
        "SELECT finding_id, kind, advisory_step, asset, evidence, mitigation
         FROM findings WHERE audit_id = ?1 ORDER BY finding_id",
    )?
    .query_map([id], |row| {
        Ok(StoredFinding {
            id: row.get(0)?,
            kind: row.get(1)?,
            advisory_step: row.get(2)?,
            asset: row.get(3)?,
            evidence: row.get(4)?,
            mitigation: row.get(5)?,
        })
    })?
    .collect()
}

#[derive(Debug, Serialize)]
pub(super) struct StoredCheck {
    pub(super) name: String,
    pub(super) status: String,
    pub(super) detail: String,
}

pub(super) fn checks(db: &Connection, id: i64) -> rusqlite::Result<Vec<StoredCheck>> {
    db.prepare("SELECT name, status, detail FROM checks WHERE audit_id = ?1 ORDER BY id")?
        .query_map([id], |row| {
            Ok(StoredCheck {
                name: row.get(0)?,
                status: row.get(1)?,
                detail: row.get(2)?,
            })
        })?
        .collect()
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub(super) struct InventoryScope {
    distro_id: String,
    distro_version: Option<String>,
    package_manager: String,
}

#[derive(Debug, Serialize)]
pub(super) struct StoredInventory {
    #[serde(flatten)]
    pub(super) scope: InventoryScope,
    pub(super) packages: Vec<InstalledPackage>,
}

pub(super) fn inventory(db: &Connection, id: i64) -> rusqlite::Result<Option<StoredInventory>> {
    let version: u32 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version < 2 {
        return Ok(None);
    }
    let scope = db.query_row(
        "SELECT distro_id, distro_version, package_manager FROM package_inventories WHERE audit_id = ?1",
        [id],
        |row| Ok(InventoryScope {
            distro_id: row.get(0)?,
            distro_version: row.get(1)?,
            package_manager: row.get(2)?,
        }),
    ).optional()?;
    let Some(scope) = scope else { return Ok(None) };
    let packages = db
        .prepare(
            "SELECT name, version, architecture FROM installed_packages WHERE audit_id = ?1
         ORDER BY name, version, architecture",
        )?
        .query_map([id], |row| {
            Ok(InstalledPackage {
                name: row.get(0)?,
                version: row.get(1)?,
                architecture: row.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Some(StoredInventory { scope, packages }))
}

#[derive(Debug, Serialize)]
pub(super) struct AuditDetail {
    #[serde(flatten)]
    header: AuditHeader,
    findings: Vec<StoredFinding>,
    checks: Vec<StoredCheck>,
    package_inventory: Option<StoredInventory>,
}

pub(super) fn show(db: &Connection, id: Option<i64>) -> io::Result<AuditDetail> {
    let header = header(db, id)?;
    let id = header.audit_id;
    Ok(AuditDetail {
        header,
        findings: findings(db, id).map_err(io::Error::other)?,
        checks: checks(db, id).map_err(io::Error::other)?,
        package_inventory: inventory(db, id).map_err(io::Error::other)?,
    })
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
    use super::{fixture, list, show};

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
    #[test]
    fn exports_old_audit_with_findings_and_no_inventory() -> Result<(), Box<dyn std::error::Error>>
    {
        let db = fixture()?;
        let value = serde_json::to_value(show(&db, None)?)?;
        assert_eq!(value["audit_id"], 2);
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["findings"][0]["id"], "review:test");
        assert!(value["package_inventory"].is_null());
        assert_eq!(
            show(&db, Some(99)).err().map(|error| error.kind()),
            Some(std::io::ErrorKind::NotFound)
        );
        Ok(())
    }
}
