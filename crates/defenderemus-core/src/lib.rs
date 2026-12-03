//! Read-only localhost audits and structured mitigation findings.

mod linux;

use serde::Serialize;
use std::{collections::BTreeSet, io, net::SocketAddr, num::NonZeroU16, time::SystemTime};

/// Results from one localhost post-quantum readiness audit.
#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub scanned_at_unix_seconds: u64,
    pub hostname: Option<String>,
    pub os: &'static str,
    pub findings: Vec<Finding>,
    pub checks: Vec<Check>,
}

/// A mitigation item keyed by check and affected asset.
#[derive(Debug, Serialize)]
pub struct Finding {
    pub id: String,
    pub kind: FindingKind,
    pub advisory_step: u8,
    pub asset: String,
    pub evidence: String,
    pub mitigation: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    Review,
    UpdateAvailable,
    LegacyProtocol,
}

/// The outcome of a collector, including gaps in coverage.
#[derive(Debug, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Completed,
    Unavailable,
    Inconclusive,
    Skipped,
}

impl Report {
    fn check(&mut self, name: &'static str, status: CheckStatus, detail: impl Into<String>) {
        self.checks.push(Check {
            name,
            status,
            detail: detail.into(),
        });
    }
}

/// Audit the current Linux host against actions 1, 2, and 5 of NSA PP-26-4956.
/// Probes the supplied TLS ports and SSH port 22 on both loopback addresses.
///
/// # Errors
///
/// Returns an error if the host is unsupported or the system clock precedes the Unix epoch.
pub fn audit_localhost(tls_ports: &[NonZeroU16]) -> io::Result<Report> {
    const SSH_PORT: NonZeroU16 = match NonZeroU16::new(22) {
        Some(port) => port,
        None => unreachable!(),
    };
    audit_localhost_with_ssh(tls_ports, &[SSH_PORT])
}

/// Audit explicit TLS and SSH ports on both IPv4 and IPv6 loopback.
///
/// # Errors
///
/// Returns an error if the host is unsupported or the system clock precedes the Unix epoch.
pub fn audit_localhost_with_ssh(
    tls_ports: &[NonZeroU16],
    ssh_ports: &[NonZeroU16],
) -> io::Result<Report> {
    if !cfg!(target_os = "linux") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "localhost audits currently require Linux",
        ));
    }

    let mut report = Report {
        schema_version: 1,
        scanned_at_unix_seconds: SystemTime::UNIX_EPOCH
            .elapsed()
            .map_err(io::Error::other)?
            .as_secs(),
        hostname: std::fs::read_to_string("/proc/sys/kernel/hostname")
            .ok()
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty()),
        os: std::env::consts::OS,
        findings: Vec::new(),
        checks: Vec::new(),
    };
    linux::inventory_listeners(&mut report);
    linux::check_updates(&mut report);
    if tls_ports.is_empty() {
        report.check(
            "loopback_tls",
            CheckStatus::Skipped,
            "No TLS ports specified for loopback negotiation checks.",
        );
    }
    if ssh_ports.is_empty() {
        report.check(
            "loopback_ssh",
            CheckStatus::Skipped,
            "No SSH ports specified.",
        );
    }
    for endpoint in loopback_endpoints(ssh_ports) {
        linux::check_ssh(&mut report, endpoint);
    }
    for endpoint in loopback_endpoints(tls_ports) {
        linux::check_tls(&mut report, endpoint);
    }
    report
        .findings
        .sort_unstable_by(|left, right| left.id.cmp(&right.id));
    Ok(report)
}

fn loopback_endpoints(ports: &[NonZeroU16]) -> impl Iterator<Item = SocketAddr> {
    ports
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .flat_map(|port| {
            [
                SocketAddr::from(([127, 0, 0, 1], port.get())),
                SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port.get())),
            ]
        })
}
