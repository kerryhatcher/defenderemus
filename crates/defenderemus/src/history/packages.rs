use super::{StoredInventory, checks, header, inventory};
use rusqlite::Connection;
use serde::Serialize;
use std::io::{self, Write};

#[derive(Serialize)]
struct PackageList {
    audit_id: i64,
    inventory_status: Option<String>,
    #[serde(flatten)]
    inventory: StoredInventory,
}

fn load(db: &Connection, audit_id: Option<i64>, prefix: Option<&str>) -> io::Result<PackageList> {
    let audit_id = header(db, audit_id)?.audit_id;
    let mut inventory = inventory(db, audit_id)
        .map_err(io::Error::other)?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("audit {audit_id} has no package snapshot"),
            )
        })?;
    let inventory_status = checks(db, audit_id)
        .map_err(io::Error::other)?
        .into_iter()
        .find(|check| check.name == "installed_package_inventory")
        .map(|check| check.status);
    if let Some(prefix) = prefix {
        inventory
            .packages
            .retain(|package| package.name.starts_with(prefix));
    }
    Ok(PackageList {
        audit_id,
        inventory_status,
        inventory,
    })
}

pub(crate) fn print_list(
    db: &Connection,
    audit_id: Option<i64>,
    prefix: Option<&str>,
    json: bool,
    output: &mut impl Write,
) -> io::Result<()> {
    let list = load(db, audit_id, prefix)?;
    if json {
        return crate::write_json(output, &list);
    }

    writeln!(
        output,
        "Audit {} package inventory ({}):",
        list.audit_id,
        list.inventory_status
            .as_deref()
            .unwrap_or("unknown")
            .escape_debug(),
    )?;
    writeln!(output, "NAME\tVERSION\tARCHITECTURE")?;
    for package in list.inventory.packages {
        writeln!(
            output,
            "{}\t{}\t{}",
            package.name.escape_debug(),
            package.version.escape_debug(),
            package.architecture.escape_debug()
        )?;
    }
    Ok(())
}

#[cfg(test)]
pub(in crate::history) fn fixture() -> rusqlite::Result<Connection> {
    let db = super::fixture()?;
    db.execute_batch(crate::storage::MIGRATION_V2)?;
    db.execute_batch(
        "INSERT INTO package_inventories VALUES (2, 'fedora', '45', 'rpm');
         INSERT INTO installed_packages VALUES
            (2, 'openssl', '1:3.5-1', 'x86_64'),
            (2, 'openssl-libs', '1:3.5-1', 'i686'),
            (2, 'bash', '5.3-1', 'x86_64');
         INSERT INTO checks (audit_id, name, status, detail) VALUES
            (2, 'installed_package_inventory', 'completed', 'fixture');",
    )?;
    Ok(db)
}

#[cfg(test)]
mod tests {
    use super::{compare, export_csv, fixture, load, write_csv_row};

    #[test]
    fn filters_packages_and_preserves_audit_and_coverage() -> Result<(), Box<dyn std::error::Error>>
    {
        let db = fixture()?;
        let list = load(&db, None, Some("openssl"))?;
        assert_eq!(list.audit_id, 2);
        assert_eq!(list.inventory_status.as_deref(), Some("completed"));
        assert_eq!(
            list.inventory
                .packages
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            ["openssl", "openssl-libs"]
        );
        assert!(load(&db, Some(1), None).is_err());
        Ok(())
    }
    #[test]
    fn compares_real_version_sets_and_refuses_partial_inventories()
    -> Result<(), Box<dyn std::error::Error>> {
        let db = fixture()?;
        db.execute_batch(
            "INSERT INTO package_inventories VALUES (1, 'fedora', '45', 'rpm');
             INSERT INTO installed_packages VALUES
                (1, 'openssl', '1:3.4-1', 'x86_64'),
                (1, 'openssl', '1:3.5-1', 'x86_64'),
                (1, 'removed', '1.0', 'noarch'),
                (1, 'bash', '5.3-1', 'x86_64');
             INSERT INTO checks (audit_id, name, status, detail) VALUES
                (1, 'installed_package_inventory', 'completed', 'fixture');",
        )?;
        let diff = serde_json::to_value(compare(&db, 1, 2)?)?;
        let changes = diff["changes"].as_array().ok_or("changes missing")?;
        assert_eq!(changes.len(), 3);
        assert_eq!(
            diff["changes"][0]["before"],
            serde_json::json!(["1:3.4-1", "1:3.5-1"])
        );
        assert_eq!(diff["changes"][0]["after"], serde_json::json!(["1:3.5-1"]));
        assert!(compare(&db, 2, 1).is_err());
        db.execute(
            "UPDATE checks SET status = 'inconclusive' WHERE audit_id = 1",
            [],
        )?;
        assert!(compare(&db, 1, 2).is_err());
        Ok(())
    }
    #[test]
    fn csv_preserves_filter_provenance_and_quoted_fields() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut output = Vec::new();
        write_csv_row(&mut output, ["a,b", "a\"b", "a\nb"])?;
        assert_eq!(
            String::from_utf8(output)?,
            "\"a,b\",\"a\"\"b\",\"a\nb\"\r\n"
        );

        let db = fixture()?;
        let mut output = Vec::new();
        export_csv(&db, Some(2), Some("openssl"), &mut output)?;
        let output = String::from_utf8(output)?;
        assert_eq!(output.lines().count(), 3);
        assert!(output.contains(
            "\"2\",\"completed\",\"fedora\",\"45\",\"rpm\",\"openssl\",\"1:3.5-1\",\"x86_64\""
        ));
        Ok(())
    }
}

#[derive(Serialize)]
struct PackageDiff {
    from_audit_id: i64,
    to_audit_id: i64,
    changes: Vec<PackageChange>,
}

#[derive(Serialize)]
struct PackageChange {
    name: String,
    architecture: String,
    before: std::collections::BTreeSet<String>,
    after: std::collections::BTreeSet<String>,
}

fn compare(db: &Connection, from_id: i64, to_id: i64) -> io::Result<PackageDiff> {
    use std::collections::BTreeMap;

    super::ensure_same_host(db, from_id, to_id)?;
    let before = load(db, Some(from_id), None)?;
    let after = load(db, Some(to_id), None)?;
    if before.inventory_status.as_deref() != Some("completed")
        || after.inventory_status.as_deref() != Some("completed")
    {
        return Err(io::Error::other(
            "both package inventories must be complete to compare them",
        ));
    }
    if before.inventory.scope != after.inventory.scope {
        return Err(io::Error::other(
            "audits have different package inventory scopes",
        ));
    }

    let mut by_identity = BTreeMap::<_, PackageChange>::new();
    for (packages, newer) in [
        (before.inventory.packages, false),
        (after.inventory.packages, true),
    ] {
        for package in packages {
            let change = by_identity
                .entry((package.name.clone(), package.architecture.clone()))
                .or_insert_with(|| PackageChange {
                    name: package.name,
                    architecture: package.architecture,
                    before: std::collections::BTreeSet::new(),
                    after: std::collections::BTreeSet::new(),
                });
            if newer {
                change.after.insert(package.version);
            } else {
                change.before.insert(package.version);
            }
        }
    }
    Ok(PackageDiff {
        from_audit_id: from_id,
        to_audit_id: to_id,
        changes: by_identity
            .into_values()
            .filter(|change| change.before != change.after)
            .collect(),
    })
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
    let format_versions = |versions: std::collections::BTreeSet<String>| {
        if versions.is_empty() {
            return "(absent)".to_owned();
        }
        versions
            .into_iter()
            .map(|version| version.escape_debug().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    };
    writeln!(
        output,
        "Audit {from} → {to}: {} package changes",
        diff.changes.len()
    )?;
    for change in diff.changes {
        writeln!(
            output,
            "{} [{}]: {} → {}",
            change.name.escape_debug(),
            change.architecture.escape_debug(),
            format_versions(change.before),
            format_versions(change.after),
        )?;
    }
    Ok(())
}

pub(crate) fn export_csv(
    db: &Connection,
    audit_id: Option<i64>,
    prefix: Option<&str>,
    output: &mut impl Write,
) -> io::Result<()> {
    let list = load(db, audit_id, prefix)?;
    let audit_id = list.audit_id.to_string();
    let status = list.inventory_status.as_deref().unwrap_or("unknown");
    let scope = list.inventory.scope;
    write!(
        output,
        "audit_id,inventory_status,distro_id,distro_version,package_manager,name,version,architecture\r\n"
    )?;
    for package in list.inventory.packages {
        write_csv_row(
            output,
            [
                &audit_id,
                status,
                &scope.distro_id,
                scope.distro_version.as_deref().unwrap_or(""),
                &scope.package_manager,
                &package.name,
                &package.version,
                &package.architecture,
            ],
        )?;
    }
    Ok(())
}

fn write_csv_row(
    output: &mut impl Write,
    fields: impl IntoIterator<Item = impl AsRef<str>>,
) -> io::Result<()> {
    for (index, field) in fields.into_iter().enumerate() {
        if index > 0 {
            write!(output, ",")?;
        }
        write!(output, "\"{}\"", field.as_ref().replace('"', "\"\""))?;
    }
    write!(output, "\r\n")
}
