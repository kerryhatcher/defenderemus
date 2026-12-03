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
    use super::{fixture, load};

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
}
