use rusqlite::Connection;
use serde::Serialize;
use std::io::{self, Write};

#[derive(Serialize)]
struct Verification {
    schema_version: u32,
    ok: bool,
    problems: Vec<String>,
}

fn verify(db: &Connection) -> rusqlite::Result<Verification> {
    let schema_version = db.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))?;
    let mut problems = Vec::new();
    for row in db
        .prepare("PRAGMA integrity_check")?
        .query_map([], |row| row.get::<_, String>(0))?
    {
        let result = row?;
        if result != "ok" {
            problems.push(result);
        }
    }
    for row in db
        .prepare("PRAGMA foreign_key_check")?
        .query_map([], |row| {
            let table: String = row.get(0)?;
            let row_id: Option<i64> = row.get(1)?;
            let parent: String = row.get(2)?;
            let identity =
                row_id.map_or_else(|| "unknown row".to_owned(), |id| format!("row {id}"));
            Ok(format!(
                "{table} {identity}: missing referenced record in {parent}"
            ))
        })?
    {
        problems.push(row?);
    }
    let mut contains_table = db.prepare(
        "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
    )?;
    for (since, table) in [
        (1, "audits"),
        (1, "findings"),
        (1, "checks"),
        (2, "package_inventories"),
        (2, "installed_packages"),
        (3, "triage_events"),
        (4, "lan_scans"),
        (5, "investigation_reports"),
        (6, "search_documents"),
        (6, "report_fts"),
        (7, "exploitability_scans"),
        (7, "exploitability_findings"),
        (7, "exploitability_triage_events"),
        (7, "exploitability_validations"),
    ] {
        if schema_version >= since
            && !contains_table.query_row([table], |row| row.get::<_, bool>(0))?
        {
            problems.push(format!(
                "schema claims version {schema_version} but table {table} is missing"
            ));
        }
    }
    Ok(Verification {
        schema_version,
        ok: problems.is_empty(),
        problems,
    })
}

pub(crate) fn print(db: &Connection, json: bool, output: &mut impl Write) -> io::Result<()> {
    let result = verify(db).map_err(io::Error::other)?;
    if json {
        crate::write_json(output, &result)?;
    } else if result.ok {
        writeln!(
            output,
            "Audit database passed verification (schema {}).",
            result.schema_version
        )?;
    } else {
        for problem in &result.problems {
            writeln!(output, "{}", problem.escape_debug())?;
        }
    }
    if result.ok {
        Ok(())
    } else {
        Err(io::Error::other("audit database verification failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::{print, verify};
    use crate::history::fixture;

    #[test]
    fn detects_missing_tables_and_broken_references() -> Result<(), Box<dyn std::error::Error>> {
        let db = fixture()?;
        assert!(verify(&db)?.ok);
        db.execute_batch(
            "PRAGMA foreign_keys = OFF;
             PRAGMA user_version = 2;
             INSERT INTO checks (audit_id, name, status, detail)
                 VALUES (999, 'test', 'completed', 'orphan');",
        )?;
        let mut output = Vec::new();
        assert!(print(&db, true, &mut output).is_err());
        let result: serde_json::Value = serde_json::from_slice(&output)?;
        assert_eq!(result["ok"], false);
        let output = String::from_utf8(output)?;
        assert!(output.contains("missing referenced record in audits"));
        assert!(output.contains("table installed_packages is missing"));
        Ok(())
    }

    #[test]
    fn verifies_schema_seven_after_migration() -> Result<(), Box<dyn std::error::Error>> {
        let mut db = fixture()?;
        db.pragma_update(None, "foreign_keys", true)?;
        let tx = db.transaction()?;
        crate::storage::migrate(&tx)?;
        tx.commit()?;
        let mut output = Vec::new();
        print(&db, true, &mut output)?;
        let result: serde_json::Value = serde_json::from_slice(&output)?;
        assert_eq!(result["schema_version"], 7);
        assert_eq!(result["ok"], true);
        Ok(())
    }
}
