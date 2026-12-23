use defenderemus_core::{
    CheckStatus, FindingKind, InventoryReport, PackageInventory,
    exploitability::{AssessmentReport, ReferenceKind, import::ExternalValidation},
    lan::Scan,
};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use std::{error::Error, fs, io, path::Path, time::Duration};

pub(super) const SCHEMA_V1: &str = "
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

pub(super) const MIGRATION_V2: &str = "
CREATE TABLE package_inventories (
    audit_id INTEGER PRIMARY KEY REFERENCES audits(id) ON DELETE CASCADE,
    distro_id TEXT NOT NULL,
    distro_version TEXT,
    package_manager TEXT NOT NULL
);
CREATE TABLE installed_packages (
    audit_id INTEGER NOT NULL REFERENCES package_inventories(audit_id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    architecture TEXT NOT NULL,
    PRIMARY KEY (audit_id, name, architecture, version)
);
CREATE INDEX installed_packages_by_name ON installed_packages (name, audit_id);
PRAGMA user_version = 2;
";

const MIGRATION_V3: &str = "
CREATE TABLE triage_events (
    id INTEGER PRIMARY KEY,
    audit_id INTEGER NOT NULL,
    finding_id TEXT NOT NULL,
    recorded_at_unix_seconds INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'resolved', 'accepted_risk')),
    note TEXT NOT NULL,
    FOREIGN KEY (audit_id, finding_id) REFERENCES findings(audit_id, finding_id)
);
CREATE INDEX triage_events_by_finding ON triage_events (finding_id, id);
PRAGMA user_version = 3;
";

const MIGRATION_V4: &str = "
CREATE TABLE lan_scans (
    id INTEGER PRIMARY KEY,
    scanned_at_unix_seconds INTEGER NOT NULL,
    method TEXT NOT NULL,
    interface TEXT NOT NULL,
    subnet TEXT NOT NULL,
    report_json TEXT NOT NULL CHECK (json_valid(report_json))
);
PRAGMA user_version = 4;
";

const MIGRATION_V5: &str = "
CREATE TABLE investigation_reports (
    id INTEGER PRIMARY KEY,
    collected_at_unix_seconds INTEGER NOT NULL,
    kind TEXT NOT NULL,
    report_json TEXT NOT NULL CHECK (json_valid(report_json))
);
PRAGMA user_version = 5;
";

const MIGRATION_V7: &str = "
CREATE TABLE exploitability_scans (
    id INTEGER PRIMARY KEY,
    generated_at_unix_seconds INTEGER NOT NULL,
    profile TEXT NOT NULL,
    interface TEXT NOT NULL,
    subnet TEXT NOT NULL,
    rule_pack_id TEXT NOT NULL,
    rule_pack_version TEXT NOT NULL,
    rule_pack_digest_sha256 TEXT NOT NULL,
    report_json TEXT NOT NULL CHECK (json_valid(report_json))
);
CREATE TABLE exploitability_findings (
    scan_id INTEGER NOT NULL REFERENCES exploitability_scans(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    assessment TEXT NOT NULL,
    confidence_basis TEXT NOT NULL,
    confidence_score INTEGER NOT NULL,
    vulnerability_state TEXT NOT NULL,
    reachability TEXT NOT NULL,
    exploit_availability TEXT NOT NULL,
    cve TEXT,
    title TEXT NOT NULL,
    PRIMARY KEY (scan_id, finding_id)
);
CREATE INDEX exploitability_findings_by_assessment
    ON exploitability_findings (assessment, scan_id);
CREATE INDEX exploitability_findings_by_host
    ON exploitability_findings (host, scan_id);
CREATE INDEX exploitability_findings_by_rule
    ON exploitability_findings (rule_id, scan_id);
CREATE TABLE exploitability_triage_events (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL,
    finding_id TEXT NOT NULL,
    recorded_at_unix_seconds INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open', 'in_progress', 'resolved', 'accepted_risk')),
    note TEXT NOT NULL,
    FOREIGN KEY (scan_id, finding_id)
        REFERENCES exploitability_findings(scan_id, finding_id) ON DELETE CASCADE
);
CREATE INDEX exploitability_triage_by_finding
    ON exploitability_triage_events (scan_id, finding_id, id);
CREATE TABLE exploitability_validations (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL,
    finding_id TEXT NOT NULL,
    imported_at_unix_seconds INTEGER NOT NULL,
    source TEXT NOT NULL,
    reference TEXT,
    confirmed INTEGER NOT NULL CHECK (confirmed IN (0, 1)),
    evidence TEXT NOT NULL,
    FOREIGN KEY (scan_id, finding_id)
        REFERENCES exploitability_findings(scan_id, finding_id) ON DELETE CASCADE
);
PRAGMA user_version = 7;
";

mod search;

pub(super) const CURRENT_SCHEMA: u32 = 7;

pub(super) fn migrate(tx: &rusqlite::Transaction<'_>) -> io::Result<()> {
    let version: u32 = tx
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(io::Error::other)?;
    if version > CURRENT_SCHEMA {
        return Err(io::Error::other(format!(
            "unsupported database schema version {version}"
        )));
    }
    for migration in [
        SCHEMA_V1,
        MIGRATION_V2,
        MIGRATION_V3,
        MIGRATION_V4,
        MIGRATION_V5,
    ]
    .into_iter()
    .skip(version as usize)
    {
        tx.execute_batch(migration).map_err(io::Error::other)?;
    }
    if version < 6 {
        search::migrate(tx).map_err(io::Error::other)?;
    }
    if version < 7 {
        tx.execute_batch(MIGRATION_V7).map_err(io::Error::other)?;
        search::migrate_exploitability(tx).map_err(io::Error::other)?;
    }
    Ok(())
}

pub(super) fn open_writer(path: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.busy_timeout(Duration::from_secs(10))?;
    db.pragma_update(None, "foreign_keys", true)?;
    Ok(db)
}

pub(super) fn initialize(path: &Path) -> io::Result<()> {
    prepare_database_path(path)?;
    let mut db = open_writer(path).map_err(io::Error::other)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(io::Error::other)?;
    migrate(&tx)?;
    tx.commit().map_err(io::Error::other)
}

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

pub(super) fn save_audit(path: &Path, audit: &InventoryReport) -> Result<i64, Box<dyn Error>> {
    prepare_database_path(path)?;
    let mut db = open_writer(path)?;

    store_audit(&mut db, audit)
}

pub(super) fn save_lan_scan(path: &Path, scan: &Scan) -> io::Result<i64> {
    save_lan_report(
        path,
        scan.scanned_at_unix_seconds,
        scan.method,
        &scan.interface,
        &scan.subnet,
        scan,
    )
}

pub(super) fn save_lan_report(
    path: &Path,
    scanned_at: u64,
    method: &str,
    interface: &str,
    subnet: &str,
    report: &impl serde::Serialize,
) -> io::Result<i64> {
    prepare_database_path(path)?;
    let mut db = open_writer(path).map_err(io::Error::other)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(io::Error::other)?;
    migrate(&tx)?;
    let timestamp = i64::try_from(scanned_at).map_err(io::Error::other)?;
    let report_json = serde_json::to_string(report)?;
    tx.execute(
        "INSERT INTO lan_scans (scanned_at_unix_seconds, method, interface, subnet, report_json)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![timestamp, method, interface, subnet, report_json],
    )
    .map_err(io::Error::other)?;
    let id = tx.last_insert_rowid();
    tx.commit().map_err(io::Error::other)?;
    Ok(id)
}

pub(super) fn save_exploitability_scan(path: &Path, report: &AssessmentReport) -> io::Result<i64> {
    let report_json = serde_json::to_string(report)?;
    prepare_database_path(path)?;
    let mut db = open_writer(path).map_err(io::Error::other)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(io::Error::other)?;
    migrate(&tx)?;
    let scan_id = insert_exploitability(&tx, report, &report_json).map_err(io::Error::other)?;
    tx.commit().map_err(io::Error::other)?;
    Ok(scan_id)
}

pub(super) fn save_exploitability_triage(
    path: &Path,
    scan_id: i64,
    finding_id: &str,
    status: &str,
    note: &str,
    recorded_at_unix_seconds: u64,
) -> io::Result<i64> {
    let note = note.trim();
    if note.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a triage note is required",
        ));
    }
    let timestamp = i64::try_from(recorded_at_unix_seconds).map_err(io::Error::other)?;
    prepare_database_path(path)?;
    let mut db = open_writer(path).map_err(io::Error::other)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(io::Error::other)?;
    migrate(&tx)?;
    let inserted = tx
        .execute(
            "INSERT INTO exploitability_triage_events
             (scan_id, finding_id, recorded_at_unix_seconds, status, note)
             SELECT scan_id, finding_id, ?3, ?4, ?5
             FROM exploitability_findings WHERE scan_id = ?1 AND finding_id = ?2",
            params![scan_id, finding_id, timestamp, status, note],
        )
        .map_err(io::Error::other)?;
    if inserted == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("finding {finding_id:?} was not recorded in scan {scan_id}"),
        ));
    }
    let id = tx.last_insert_rowid();
    tx.commit().map_err(io::Error::other)?;
    Ok(id)
}

pub(super) fn save_exploitability_validation(
    path: &Path,
    validation: &ExternalValidation,
    imported_at_unix_seconds: u64,
) -> io::Result<i64> {
    let timestamp = i64::try_from(imported_at_unix_seconds).map_err(io::Error::other)?;
    prepare_database_path(path)?;
    let mut db = open_writer(path).map_err(io::Error::other)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(io::Error::other)?;
    migrate(&tx)?;
    let inserted = tx
        .execute(
            "INSERT INTO exploitability_validations
             (scan_id, finding_id, imported_at_unix_seconds, source, reference, confirmed, evidence)
             SELECT scan_id, finding_id, ?3, ?4, ?5, ?6, ?7
             FROM exploitability_findings WHERE scan_id = ?1 AND finding_id = ?2",
            params![
                validation.scan_id,
                validation.finding_id,
                timestamp,
                validation.source,
                validation.reference,
                validation.confirmed,
                validation.evidence,
            ],
        )
        .map_err(io::Error::other)?;
    if inserted == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "finding {:?} was not recorded in scan {}",
                validation.finding_id, validation.scan_id
            ),
        ));
    }
    let id = tx.last_insert_rowid();
    tx.commit().map_err(io::Error::other)?;
    Ok(id)
}

fn insert_exploitability(
    tx: &rusqlite::Transaction<'_>,
    report: &AssessmentReport,
    report_json: &str,
) -> rusqlite::Result<i64> {
    let timestamp = i64::try_from(report.generated_at_unix_seconds).unwrap_or(i64::MAX);
    tx.execute(
        "INSERT INTO exploitability_scans
         (generated_at_unix_seconds, profile, interface, subnet,
          rule_pack_id, rule_pack_version, rule_pack_digest_sha256, report_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            timestamp,
            report.profile.as_str(),
            report.interface,
            report.subnet,
            report.rule_pack.id,
            report.rule_pack.version,
            report.rule_pack.digest_sha256,
            report_json,
        ],
    )?;
    let scan_id = tx.last_insert_rowid();
    let mut insert = tx.prepare(
        "INSERT INTO exploitability_findings
         (scan_id, finding_id, host, port, rule_id, assessment,
          confidence_basis, confidence_score, vulnerability_state,
          reachability, exploit_availability, cve, title)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )?;
    for host in &report.hosts {
        for finding in &host.findings {
            let cves = finding
                .references
                .iter()
                .filter(|reference| reference.kind == ReferenceKind::Cve)
                .map(|reference| reference.id.as_str())
                .collect::<Vec<_>>()
                .join(",");
            insert.execute(params![
                scan_id,
                finding.id,
                finding.host.to_string(),
                i64::from(finding.port),
                finding.rule_id,
                finding.assessment.as_str(),
                finding.confidence_basis.as_str(),
                i64::from(finding.confidence_score),
                finding.vulnerability_state.as_str(),
                finding.reachability.as_str(),
                finding.exploit_availability.as_str(),
                (!cves.is_empty()).then_some(cves),
                finding.title,
            ])?;
        }
    }
    Ok(scan_id)
}

pub(super) fn save_investigation(
    path: &Path,
    collected_at: u64,
    kind: &str,
    report: &impl serde::Serialize,
) -> io::Result<i64> {
    let timestamp = i64::try_from(collected_at).map_err(io::Error::other)?;
    let report_json = serde_json::to_string(report)?;
    prepare_database_path(path)?;
    let mut db = open_writer(path).map_err(io::Error::other)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(io::Error::other)?;
    migrate(&tx)?;
    tx.execute(
        "INSERT INTO investigation_reports (collected_at_unix_seconds, kind, report_json)
         VALUES (?1, ?2, ?3)",
        params![timestamp, kind, report_json],
    )
    .map_err(io::Error::other)?;
    let id = tx.last_insert_rowid();
    tx.commit().map_err(io::Error::other)?;
    Ok(id)
}

fn store_audit(db: &mut Connection, audit: &InventoryReport) -> Result<i64, Box<dyn Error>> {
    let report = &audit.report;
    let scanned_at = i64::try_from(report.scanned_at_unix_seconds)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    migrate(&tx)?;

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
    if let Some(inventory) = &audit.package_inventory {
        insert_inventory(&tx, audit_id, inventory)?;
    }
    tx.commit()?;
    Ok(audit_id)
}

fn insert_inventory(
    db: &Connection,
    audit_id: i64,
    inventory: &PackageInventory,
) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO package_inventories (audit_id, distro_id, distro_version, package_manager)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            audit_id,
            inventory.distro_id,
            inventory.distro_version,
            inventory.package_manager
        ],
    )?;
    let mut insert = db.prepare(
        "INSERT INTO installed_packages (audit_id, name, version, architecture)
         VALUES (?1, ?2, ?3, ?4)",
    )?;
    for package in &inventory.packages {
        insert.execute(params![
            audit_id,
            package.name,
            package.version,
            package.architecture
        ])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        MIGRATION_V2, MIGRATION_V3, MIGRATION_V4, MIGRATION_V5, SCHEMA_V1, insert_exploitability,
        migrate, store_audit,
    };
    use defenderemus_core::{
        InstalledPackage, InventoryReport, PackageInventory, Report,
        exploitability::{
            AssessmentInput, Coverage, Limits, ProbeResponse, Profile, RuleProbe, assess,
            builtin_rule_pack,
        },
    };
    use rusqlite::Connection;
    use std::net::Ipv4Addr;

    #[test]
    fn migrates_existing_audits_and_preserves_multiple_package_versions()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut db = Connection::open_in_memory()?;
        db.pragma_update(None, "foreign_keys", true)?;
        db.execute_batch(SCHEMA_V1)?;
        db.execute(
            "INSERT INTO audits (id, report_schema_version, scanned_at_unix_seconds, os)
             VALUES (1, 1, 100, 'linux')",
            [],
        )?;
        let mut audit = InventoryReport {
            report: Report {
                schema_version: 2,
                scanned_at_unix_seconds: 200,
                hostname: None,
                os: "linux",
                findings: vec![],
                checks: vec![],
            },
            package_inventory: Some(PackageInventory {
                distro_id: "fedora".to_owned(),
                distro_version: Some("45".to_owned()),
                package_manager: "rpm",
                packages: ["6.18.1-1.fc45", "6.18.2-1.fc45"]
                    .into_iter()
                    .map(|version| InstalledPackage {
                        name: "kernel".to_owned(),
                        version: version.to_owned(),
                        architecture: "x86_64".to_owned(),
                    })
                    .collect(),
            }),
        };

        let new_id = store_audit(&mut db, &audit)?;
        assert_eq!(new_id, 2);
        assert_eq!(
            db.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))?,
            super::CURRENT_SCHEMA
        );
        let versions = db
            .prepare("SELECT version FROM installed_packages WHERE audit_id = ?1 ORDER BY version")?
            .query_map([new_id], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(versions, ["6.18.1-1.fc45", "6.18.2-1.fc45"]);
        let old_version = db.query_row(
            "SELECT report_schema_version FROM audits WHERE id = 1",
            [],
            |row| row.get::<_, u32>(0),
        )?;
        assert_eq!(old_version, 1);

        // An unavailable inventory still has an audit row and no inventory row.
        audit.package_inventory = None;
        let unavailable_id = store_audit(&mut db, &audit)?;
        let snapshots: u32 = db.query_row(
            "SELECT count(*) FROM package_inventories WHERE audit_id IN (1, ?1)",
            [unavailable_id],
            |row| row.get(0),
        )?;
        assert_eq!(snapshots, 0);
        Ok(())
    }

    #[test]
    fn migrates_v6_to_v7_and_indexes_exploitability_findings()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut db = Connection::open_in_memory()?;
        db.pragma_update(None, "foreign_keys", true)?;
        db.execute_batch(SCHEMA_V1)?;
        db.execute_batch(
            "INSERT INTO audits (id, report_schema_version, scanned_at_unix_seconds, hostname, os)
             VALUES (1, 1, 100, 'legacy-host', 'linux');",
        )?;
        db.execute_batch(MIGRATION_V2)?;
        db.execute_batch(MIGRATION_V3)?;
        db.execute_batch(MIGRATION_V4)?;
        db.execute_batch(MIGRATION_V5)?;
        let tx = db.transaction()?;
        super::search::migrate(&tx)?;
        tx.commit()?;
        assert_eq!(
            db.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))?,
            6
        );

        let tx = db.transaction()?;
        migrate(&tx)?;
        tx.commit()?;
        assert_eq!(
            db.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))?,
            super::CURRENT_SCHEMA
        );
        let legacy: String =
            db.query_row("SELECT hostname FROM audits WHERE id = 1", [], |row| {
                row.get(0)
            })?;
        assert_eq!(legacy, "legacy-host");

        let pack = builtin_rule_pack().map_err(std::io::Error::other)?;
        let target = Ipv4Addr::new(192, 0, 2, 10);
        let report = assess(
            &pack,
            AssessmentInput {
                interface: "eth0".to_owned(),
                subnet: "192.0.2.0/24".to_owned(),
                profile: Profile::Safe,
                targets: vec![target],
                ports: vec![80],
                observations: vec![],
                probes: vec![RuleProbe {
                    rule_id: "git-config-exposed".to_owned(),
                    host: target,
                    port: 80,
                    response: ProbeResponse {
                        status: Some(200),
                        body: "[core]\nrepositoryformatversion = 0".to_owned(),
                        ..ProbeResponse::default()
                    },
                }],
                known_reachable_hosts: vec![],
                coverage: Coverage::default(),
                generated_at_unix_seconds: 200,
                limits: Limits::default(),
            },
        )
        .map_err(std::io::Error::other)?;
        assert_eq!(report.summary.needs_validation, 1);
        let report_json = serde_json::to_string(&report)?;
        let tx = db.transaction()?;
        let scan_id = insert_exploitability(&tx, &report, &report_json)?;
        tx.commit()?;

        let finding_count: u32 = db.query_row(
            "SELECT count(*) FROM exploitability_findings WHERE scan_id = ?1",
            [scan_id],
            |row| row.get(0),
        )?;
        assert_eq!(finding_count, 1);
        let fts_hits: u32 = db.query_row(
            "SELECT count(*) FROM search_documents WHERE category IN ('exploitability', 'exploitability_finding')",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(fts_hits, 2);
        let matched: u32 = db.query_row(
            "SELECT count(*) FROM report_fts WHERE report_fts MATCH 'git'",
            [],
            |row| row.get(0),
        )?;
        assert!(matched >= 1);

        db.execute("DELETE FROM exploitability_scans WHERE id = ?1", [scan_id])?;
        let remaining: u32 = db.query_row(
            "SELECT count(*) FROM search_documents WHERE category IN ('exploitability', 'exploitability_finding')",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(remaining, 0);
        db.execute(
            "INSERT INTO report_fts(report_fts, rank) VALUES ('integrity-check', 1)",
            [],
        )?;
        Ok(())
    }
}
