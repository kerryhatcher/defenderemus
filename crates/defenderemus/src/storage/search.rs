use rusqlite::Transaction;

const SCHEMA: &str = "
CREATE TABLE search_documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL,
    source_key TEXT NOT NULL,
    report_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    payload TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    UNIQUE (category, source_key)
);
CREATE INDEX search_documents_by_filter ON search_documents(category, recorded_at DESC, id DESC);
CREATE INDEX search_documents_by_date ON search_documents(recorded_at DESC, id DESC);
CREATE INDEX search_documents_by_report ON search_documents(category, report_id);
CREATE VIRTUAL TABLE report_fts USING fts5(
    title, summary, payload, content='search_documents', content_rowid='id'
);
CREATE TRIGGER search_document_insert AFTER INSERT ON search_documents BEGIN
    INSERT INTO report_fts(rowid, title, summary, payload)
    VALUES (new.id, new.title, new.summary, new.payload);
END;
CREATE TRIGGER search_document_delete AFTER DELETE ON search_documents BEGIN
    INSERT INTO report_fts(report_fts, rowid, title, summary, payload)
    VALUES ('delete', old.id, old.title, old.summary, old.payload);
END;
";

struct Source {
    table: &'static str,
    category: &'static str,
    key: &'static str,
    report: &'static str,
    title: &'static str,
    summary: &'static str,
    payload: &'static str,
    time: &'static str,
}

const AUDIT_TIME: &str = "(SELECT scanned_at_unix_seconds FROM audits WHERE id = $row.audit_id)";
const SOURCES: &[Source] = &[
    Source {
        table: "audits",
        category: "audit",
        key: "$row.id",
        report: "$row.id",
        title: "COALESCE($row.hostname, 'Unknown host')",
        summary: "$row.os || ' localhost audit'",
        payload: "json_object('hostname', $row.hostname, 'os', $row.os)",
        time: "$row.scanned_at_unix_seconds",
    },
    Source {
        table: "findings",
        category: "finding",
        key: "json_array($row.audit_id, $row.finding_id)",
        report: "$row.audit_id",
        title: "$row.asset",
        summary: "$row.kind || ' · ' || $row.evidence",
        payload: "json_object('finding_id',$row.finding_id,'kind',$row.kind,'asset',$row.asset,
                     'advisory_step',$row.advisory_step,'evidence',$row.evidence,'mitigation',$row.mitigation)",
        time: AUDIT_TIME,
    },
    Source {
        table: "checks",
        category: "check",
        key: "$row.id",
        report: "$row.audit_id",
        title: "$row.name",
        summary: "$row.status || ' · ' || $row.detail",
        payload: "json_object('name',$row.name,'status',$row.status,'detail',$row.detail)",
        time: AUDIT_TIME,
    },
    Source {
        table: "installed_packages",
        category: "package",
        key: "json_array($row.audit_id, $row.name, $row.version, $row.architecture)",
        report: "$row.audit_id",
        title: "$row.name",
        summary: "$row.version || ' · ' || $row.architecture",
        payload: "json_object('name',$row.name,'version',$row.version,'architecture',$row.architecture)",
        time: AUDIT_TIME,
    },
    Source {
        table: "triage_events",
        category: "triage",
        key: "$row.id",
        report: "$row.audit_id",
        title: "$row.finding_id",
        summary: "$row.status || ' · ' || $row.note",
        payload: "json_object('finding_id',$row.finding_id,'status',$row.status,'note',$row.note)",
        time: "$row.recorded_at_unix_seconds",
    },
    Source {
        table: "lan_scans",
        category: "lan",
        key: "$row.id",
        report: "$row.id",
        title: "$row.method",
        summary: "$row.interface || ' · ' || $row.subnet",
        payload: "$row.report_json",
        time: "$row.scanned_at_unix_seconds",
    },
    Source {
        table: "investigation_reports",
        category: "investigation",
        key: "$row.id",
        report: "$row.id",
        title: "$row.kind",
        summary: "'Saved ' || $row.kind || ' report'",
        payload: "$row.report_json",
        time: "$row.collected_at_unix_seconds",
    },
];

pub(super) fn migrate(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute_batch(SCHEMA)?;
    for source in SOURCES {
        add_source(tx, source)?;
    }
    kubernetes_documents(tx)?;
    tx.pragma_update(None, "user_version", 6)
}

fn add_source(tx: &Transaction<'_>, source: &Source) -> rusqlite::Result<()> {
    let Source {
        table,
        category,
        key,
        report,
        title,
        summary,
        payload,
        time,
    } = source;
    let select = format!(
        "SELECT '{category}', CAST({key} AS TEXT), {report}, {title}, {summary}, {payload}, {time}"
    );
    let insert = "INSERT INTO search_documents(category, source_key, report_id, title, summary, payload, recorded_at)";
    let backfill = select.replace("$row", "source");
    let values = select.replace("$row", "new");
    let old_key = key.replace("$row", "old");
    let delete = format!(
        "DELETE FROM search_documents WHERE category = '{category}' AND source_key = CAST({old_key} AS TEXT);"
    );
    tx.execute_batch(&format!(
        "{insert} {backfill} FROM {table} AS source;
         CREATE TRIGGER {table}_search_insert AFTER INSERT ON {table} BEGIN
             {insert} {values};
         END;
         CREATE TRIGGER {table}_search_delete AFTER DELETE ON {table} BEGIN
             {delete}
         END;
         CREATE TRIGGER {table}_search_update AFTER UPDATE ON {table} BEGIN
             {delete}
             {insert} {values};
         END;"
    ))
}

pub(super) fn migrate_exploitability(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    let scan_time =
        "(SELECT generated_at_unix_seconds FROM exploitability_scans WHERE id = $row.scan_id)";
    let sources = [
        Source {
            table: "exploitability_scans",
            category: "exploitability",
            key: "$row.id",
            report: "$row.id",
            title: "$row.rule_pack_id || ' ' || $row.rule_pack_version",
            summary: "$row.profile || ' · ' || $row.interface || ' · ' || $row.subnet",
            payload: "$row.report_json",
            time: "$row.generated_at_unix_seconds",
        },
        Source {
            table: "exploitability_findings",
            category: "exploitability_finding",
            key: "json_array($row.scan_id, $row.finding_id)",
            report: "$row.scan_id",
            title: "$row.title",
            summary: "$row.assessment || ' · ' || $row.host || ':' || $row.port || ' · ' || $row.rule_id",
            payload: "json_object('finding_id',$row.finding_id,'host',$row.host,'port',$row.port,
                         'rule_id',$row.rule_id,'assessment',$row.assessment,
                         'confidence_basis',$row.confidence_basis,'confidence_score',$row.confidence_score,
                         'vulnerability_state',$row.vulnerability_state,'reachability',$row.reachability,
                         'exploit_availability',$row.exploit_availability,'cve',$row.cve,'title',$row.title)",
            time: scan_time,
        },
    ];
    for source in &sources {
        add_source(tx, source)?;
    }
    Ok(())
}

fn kubernetes_documents(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    // Each child is a searchable document pointing to its parent scan report.
    let sections = [
        (
            "k8s_software",
            "software",
            "$.component",
            "$.status",
            "$.version",
        ),
        (
            "k8s_image",
            "images",
            "$.reference",
            "$.status",
            "$.latest_tag",
        ),
        (
            "k8s_exposure",
            "exposures",
            "$.name",
            "$.encryption",
            "$.evidence",
        ),
    ];
    for (category, section, title, status, detail) in sections {
        let insert = format!(
            "INSERT INTO search_documents(category, source_key, report_id, title, summary, payload, recorded_at)
             SELECT '{category}', json_array(source.id, context.key, item.key), source.id,
                    json_extract(item.value, '{title}'),
                    json_extract(context.value, '$.name') || ' · ' ||
                    replace(COALESCE(json_extract(item.value, '{status}'), ''), '_', ' ') ||
                    COALESCE(' · ' || json_extract(item.value, '{detail}'), ''),
                    json_set(item.value, '$.context', json_extract(context.value, '$.name')),
                    source.collected_at_unix_seconds
             FROM investigation_reports AS source
                  JOIN json_each(source.report_json, '$.contexts') AS context
                  JOIN json_each(context.value, '$.{section}') AS item
             WHERE source.kind = 'kubernetes' AND json_type(item.value, '{title}') = 'text'
               AND json_type(context.value, '$.name') = 'text'"
        );
        let delete = format!(
            "DELETE FROM search_documents WHERE category = '{category}' AND report_id = old.id;"
        );
        let saved = format!("{insert} AND source.id = new.id;");
        tx.execute_batch(&format!(
            "{insert};
             CREATE TRIGGER {category}_insert AFTER INSERT ON investigation_reports BEGIN
                 {saved}
             END;
             CREATE TRIGGER {category}_delete AFTER DELETE ON investigation_reports BEGIN
                 {delete}
             END;
             CREATE TRIGGER {category}_update AFTER UPDATE ON investigation_reports BEGIN
                 {delete}
                 {saved}
             END;"
        ))?;
    }
    Ok(())
}
