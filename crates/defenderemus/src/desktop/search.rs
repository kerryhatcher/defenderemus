use crate::history;
use rusqlite::{Connection, named_params};
use std::{
    io::{self, Write},
    path::Path,
};

/// Search criteria. Ordinary terms are quoted before being passed to FTS5.
#[derive(Clone, Default)]
pub struct Query {
    pub text: String,
    pub category: String,
    pub report_id: Option<i64>,
    pub advanced: bool,
    pub newest_first: bool,
    pub offset: i64,
}

#[derive(Debug)]
pub struct Document {
    pub id: i64,
    pub category: String,
    pub report_id: i64,
    pub title: String,
    pub summary: String,
    pub date: String,
}

pub struct Page {
    pub documents: Vec<Document>,
    pub total: i64,
}

pub struct Summary {
    pub counts: Vec<(String, i64)>,
    pub check_outcomes: Vec<(String, i64)>,
    pub recent_audits: Vec<Trend>,
    pub kubernetes_outcomes: Vec<(String, i64)>,
}

pub struct Trend {
    pub audit_id: i64,
    pub date: String,
    pub hostname: String,
    pub findings: i64,
    pub gaps: i64,
}

const PAGE_SIZE: i64 = 100;

struct Filter<'a> {
    query: &'a Query,
    expression: Option<String>,
}

impl<'a> Filter<'a> {
    fn new(query: &'a Query) -> Self {
        let text = query.text.trim();
        let expression = if text.is_empty() {
            None
        } else if query.advanced {
            Some(text.to_owned())
        } else {
            Some(
                text.split_whitespace()
                    .map(|term| format!("\"{}\"", term.replace('"', "\"\"")))
                    .collect::<Vec<_>>()
                    .join(" "),
            )
        };
        Self { query, expression }
    }

    fn sql(&self, select: &str, order: &str) -> String {
        let source = if self.expression.is_some() {
            "report_fts JOIN search_documents AS d ON d.id = report_fts.rowid"
        } else {
            "search_documents AS d"
        };
        format!(
            "SELECT {select} FROM {source}
             WHERE (:category = '' OR d.category = :category)
             AND (:report IS NULL OR (d.category IN ('audit','finding','check','package','triage') AND d.report_id = :report))
             {} {order}",
            if self.expression.is_some() { "AND report_fts MATCH :expression" } else { "AND :expression IS NULL" },
        )
    }

    fn order(&self) -> &'static str {
        if self.expression.is_some() && !self.query.newest_first {
            "ORDER BY bm25(report_fts, 8, 3, 1), d.recorded_at DESC, d.id DESC"
        } else {
            "ORDER BY d.recorded_at DESC, d.id DESC"
        }
    }
}

const FIELDS: &str =
    "d.id, d.category, d.report_id, d.title, d.summary, datetime(d.recorded_at, 'unixepoch')";

fn row_document(row: &rusqlite::Row<'_>) -> rusqlite::Result<Document> {
    Ok(Document {
        id: row.get(0)?,
        category: row.get(1)?,
        report_id: row.get(2)?,
        title: row.get(3)?,
        summary: row.get(4)?,
        date: row.get::<_, Option<String>>(5)?.unwrap_or_default(),
    })
}

/// Return the current page and total count for a full-text or filtered query.
///
/// # Errors
/// Returns an error when SQL or an advanced FTS5 expression is invalid.
pub fn search(path: &Path, query: &Query) -> io::Result<Page> {
    let db = history::open(path)?;
    search_db(&db, query).map_err(io::Error::other)
}

fn search_db(db: &Connection, query: &Query) -> rusqlite::Result<Page> {
    let filter = Filter::new(query);
    let tx = db.unchecked_transaction()?;
    let parameters = named_params! {
        ":category": query.category,
        ":report": query.report_id,
        ":expression": filter.expression,
    };
    let total = tx.query_row(&filter.sql("count(*)", ""), parameters, |row| row.get(0))?;
    let documents = tx
        .prepare(&filter.sql(
            FIELDS,
            &format!("{} LIMIT {PAGE_SIZE} OFFSET :offset", filter.order()),
        ))?
        .query_map(
            named_params! {
                ":category": query.category,
                ":report": query.report_id,
                ":expression": filter.expression,
                ":offset": query.offset.max(0),
            },
            row_document,
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    tx.commit()?;
    Ok(Page { documents, total })
}

/// Load the complete JSON for a selected search result.
///
/// # Errors
/// Returns an error if the result no longer exists or cannot be read.
pub fn document(path: &Path, id: i64) -> io::Result<String> {
    let db = history::open(path)?;
    let (category, report_id, payload): (String, i64, String) = db
        .query_row(
            "SELECT category, report_id, payload FROM search_documents WHERE id = ?1",
            [id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(io::Error::other)?;
    if category == "audit" {
        return serde_json::to_string_pretty(&history::show(&db, Some(report_id))?)
            .map_err(io::Error::other);
    }
    let value: serde_json::Value = serde_json::from_str(&payload)?;
    serde_json::to_string_pretty(&value).map_err(io::Error::other)
}

/// Get aggregate check outcomes, record counts, and recent host audit trends.
///
/// # Errors
/// Returns an error when the database cannot be queried.
pub fn summary(path: &Path) -> io::Result<Summary> {
    let db = history::open(path)?;
    let groups = |sql| -> rusqlite::Result<Vec<(String, i64)>> {
        db.prepare(sql)?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect()
    };
    let counts = groups("SELECT category, count(*) FROM search_documents GROUP BY category")
        .map_err(io::Error::other)?;
    let check_outcomes =
        groups("SELECT status, count(*) FROM checks GROUP BY status").map_err(io::Error::other)?;
    let kubernetes_outcomes = groups(
        "SELECT category || ':' || COALESCE(json_extract(payload, '$.status'), json_extract(payload, '$.encryption')), count(*)
         FROM search_documents
         WHERE category IN ('k8s_image','k8s_software','k8s_exposure')
           AND report_id = (SELECT max(id) FROM investigation_reports WHERE kind = 'kubernetes')
           AND COALESCE(json_extract(payload, '$.status'), json_extract(payload, '$.encryption')) IS NOT NULL
         GROUP BY 1",
    ).map_err(io::Error::other)?;
    let recent_audits = db.prepare(
        "SELECT a.id, datetime(a.scanned_at_unix_seconds, 'unixepoch'), COALESCE(a.hostname, 'Unknown'),
           (SELECT count(*) FROM findings WHERE audit_id = a.id),
           (SELECT count(*) FROM checks WHERE audit_id = a.id AND status <> 'completed')
         FROM audits a ORDER BY a.scanned_at_unix_seconds DESC, a.id DESC LIMIT 20",
    ).map_err(io::Error::other)?.query_map([], |row| {
        Ok(Trend { audit_id: row.get(0)?, date: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
            hostname: row.get(2)?, findings: row.get(3)?, gaps: row.get(4)? })
    }).map_err(io::Error::other)?.collect::<rusqlite::Result<Vec<_>>>().map_err(io::Error::other)?;
    Ok(Summary {
        counts,
        check_outcomes,
        recent_audits,
        kubernetes_outcomes,
    })
}

/// Export all results matching the filter as CSV to a new file.
///
/// # Errors
/// Returns an error if the query fails or the destination cannot be created or written.
pub fn export_csv(path: &Path, query: &Query, destination: &Path) -> io::Result<()> {
    let db = history::open(path)?;
    let filter = Filter::new(query);
    let mut statement = db
        .prepare(&filter.sql(FIELDS, filter.order()))
        .map_err(io::Error::other)?;
    let mut rows = statement
        .query_map(
            named_params! {
                ":category": query.category,
                ":report": query.report_id,
                ":expression": filter.expression,
            },
            row_document,
        )
        .map_err(io::Error::other)?;
    // Evaluate the first row before creating the file, so bad FTS syntax produces no export.
    let mut row = rows.next().transpose().map_err(io::Error::other)?;
    let mut output = io::BufWriter::new(super::new_export(destination)?);
    writeln!(output, "category,report_id,title,summary,recorded_at_utc")?;
    while let Some(item) = row {
        writeln!(
            output,
            "{},{},{},{},{}",
            item.category,
            item.report_id,
            csv_cell(&item.title),
            csv_cell(&item.summary),
            csv_cell(&item.date)
        )?;
        row = rows.next().transpose().map_err(io::Error::other)?;
    }
    output.flush()
}

fn csv_cell(value: &str) -> String {
    let prefix = if value
        .trim_start_matches([' ', '\t', '\r', '\n'])
        .starts_with(['=', '+', '-', '@'])
        || value.starts_with(['\t', '\r', '\n'])
    {
        "'"
    } else {
        ""
    };
    format!("\"{prefix}{}\"", value.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::{Query, search_db};
    use crate::{history, storage};
    use rusqlite::params;

    #[test]
    fn backfills_legacy_records_and_keeps_the_index_in_sync()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut db = history::fixture()?;
        db.pragma_update(None, "foreign_keys", true)?;
        let tx = db.transaction()?;
        storage::migrate(&tx)?;
        tx.commit()?;
        let query = |text: &str| Query {
            text: text.into(),
            ..Query::default()
        };
        assert_eq!(search_db(&db, &query("present"))?.total, 1);
        assert_eq!(
            search_db(
                &db,
                &Query {
                    report_id: Some(1),
                    ..query("present")
                }
            )?
            .total,
            0
        );
        db.execute(
            "UPDATE findings SET evidence = 'encrypted evidence' WHERE audit_id = 2",
            [],
        )?;
        assert_eq!(search_db(&db, &query("present"))?.total, 0);
        assert_eq!(search_db(&db, &query("encrypted evidence"))?.total, 1);
        db.execute("DELETE FROM audits WHERE id = 2", [])?;
        assert_eq!(search_db(&db, &query("encrypted"))?.total, 0);
        db.execute("INSERT INTO investigation_reports (collected_at_unix_seconds,kind,report_json) VALUES (200,'kubernetes',?1)", params![
            r#"{"contexts":[{"name":"lab","images":[{"reference":"nginx:1.0","status":"update_available","latest_tag":"1.1"}],"exposures":[{"name":"web","encryption":"tls_configured"}]}]}"#
        ])?;
        let image = search_db(
            &db,
            &Query {
                category: "k8s_image".into(),
                advanced: true,
                ..query("ngin* AND update")
            },
        )?;
        assert_eq!(image.total, 1);
        assert_eq!(image.documents[0].title, "nginx:1.0");
        assert_eq!(
            search_db(
                &db,
                &Query {
                    category: "k8s_exposure".into(),
                    ..query("tls")
                }
            )?
            .total,
            1
        );
        db.execute("DELETE FROM investigation_reports", [])?;
        assert_eq!(search_db(&db, &query("nginx"))?.total, 0);
        db.execute(
            "INSERT INTO report_fts(report_fts, rank) VALUES ('integrity-check', 1)",
            [],
        )?;
        Ok(())
    }
}
