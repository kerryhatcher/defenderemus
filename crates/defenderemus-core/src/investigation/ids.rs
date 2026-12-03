//! Import alert metadata from an existing Suricata EVE JSON log.

use super::{now, read_log};
use serde::{Deserialize, Serialize};
use std::{io, net::IpAddr, path::Path};

#[derive(Debug, Serialize)]
pub struct Review {
    pub collected_at_unix_seconds: u64,
    pub log: String,
    pub target: IpAddr,
    pub source_filter: Option<IpAddr>,
    pub records_read: usize,
    pub unparsed_records: usize,
    pub alerts: Vec<Alert>,
}

#[derive(Debug, Serialize)]
pub struct Alert {
    pub timestamp: String,
    pub source: IpAddr,
    pub target_port: Option<u16>,
    pub flow_id: Option<u64>,
    pub signature_id: u32,
    pub signature: String,
    pub severity: Option<u8>,
    pub action: Option<String>,
}

#[derive(Deserialize)]
struct Record {
    event_type: String,
    timestamp: Option<String>,
    src_ip: Option<IpAddr>,
    dest_ip: Option<IpAddr>,
    dest_port: Option<u16>,
    flow_id: Option<u64>,
    alert: Option<RuleMatch>,
}

#[derive(Deserialize)]
struct RuleMatch {
    signature_id: u32,
    signature: String,
    severity: Option<u8>,
    action: Option<String>,
}

/// Read alert metadata for traffic addressed to an explicitly selected IP.
///
/// # Errors
/// Returns an error for unreadable or oversized logs and clock errors.
pub fn review(path: &Path, target: IpAddr, source: Option<IpAddr>) -> io::Result<Review> {
    let mut report = Review {
        collected_at_unix_seconds: now()?,
        log: path.display().to_string(),
        target: target.to_canonical(),
        source_filter: source.map(|ip| ip.to_canonical()),
        records_read: 0,
        unparsed_records: 0,
        alerts: Vec::new(),
    };
    extract_alerts(&read_log(path)?, &mut report);
    Ok(report)
}

fn extract_alerts(log: &str, report: &mut Review) {
    for line in log.lines().filter(|line| !line.trim().is_empty()) {
        report.records_read += 1;
        let Ok(record) = serde_json::from_str::<Record>(line) else {
            report.unparsed_records += 1;
            continue;
        };
        if record.event_type != "alert" {
            continue;
        }
        let (Some(source), Some(destination), Some(timestamp), Some(alert)) = (
            record.src_ip,
            record.dest_ip,
            record.timestamp,
            record.alert,
        ) else {
            report.unparsed_records += 1;
            continue;
        };
        let source = source.to_canonical();
        if destination.to_canonical() != report.target
            || report.source_filter.is_some_and(|ip| ip != source)
        {
            continue;
        }
        report.alerts.push(Alert {
            timestamp,
            source,
            target_port: record.dest_port,
            flow_id: record.flow_id,
            signature_id: alert.signature_id,
            signature: alert.signature,
            severity: alert.severity,
            action: alert.action,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_only_selected_inbound_alert_metadata() {
        let mut report = Review {
            collected_at_unix_seconds: 0,
            log: "eve.json".into(),
            target: "192.0.2.2".parse().unwrap(),
            source_filter: Some("192.0.2.1".parse().unwrap()),
            records_read: 0,
            unparsed_records: 0,
            alerts: Vec::new(),
        };
        extract_alerts(
            concat!(
                "{\"event_type\":\"flow\"}\n",
                "broken\n",
                "{\"event_type\":\"alert\",\"timestamp\":\"2026-12-03T08:00:31-0500\",\"src_ip\":\"192.0.2.1\",\"dest_ip\":\"192.0.2.2\",\"dest_port\":22,\"flow_id\":42,\"payload\":\"private\",\"alert\":{\"signature_id\":100,\"signature\":\"Example alert\"}}\n",
                "{\"event_type\":\"alert\",\"timestamp\":\"2026-12-03T08:00:34-0500\",\"src_ip\":\"192.0.2.2\",\"dest_ip\":\"192.0.2.1\",\"alert\":{\"signature_id\":100,\"signature\":\"Example alert\"}}\n",
            ),
            &mut report,
        );
        assert_eq!(report.records_read, 4);
        assert_eq!(report.unparsed_records, 1);
        assert_eq!(report.alerts.len(), 1);
        assert_eq!(report.alerts[0].flow_id, Some(42));
        assert!(!serde_json::to_string(&report).unwrap().contains("private"));
    }
}
