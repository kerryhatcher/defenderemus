//! Targeted cryptographic configuration checks for a directly connected endpoint.

mod tls;
pub use tls::ProbeResult;

use super::Lan;
use crate::{CheckStatus, linux::ssh};
use serde::Serialize;
use std::{collections::BTreeSet, io, net::SocketAddrV4, time::SystemTime};

/// Application protocol expected on the selected TCP endpoint.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tls,
    Ssh,
}

impl Protocol {
    /// Collection method used in audit storage.
    #[must_use]
    pub const fn method(self) -> &'static str {
        match self {
            Self::Tls => "crypto_tls",
            Self::Ssh => "crypto_ssh",
        }
    }
}

/// Evidence and selected PP-26-4956 policy observations from one endpoint.
#[derive(Debug, Serialize)]
pub struct CryptoReport {
    pub scanned_at_unix_seconds: u64,
    pub interface: String,
    pub subnet: String,
    pub endpoint: SocketAddrV4,
    pub protocol: Protocol,
    pub advisory: &'static str,
    pub server_name: Option<String>,
    pub status: CheckStatus,
    pub notes: Vec<String>,
    pub ssh_offer: Option<SshOffer>,
    pub tls_probes: Vec<ProbeResult>,
    pub findings: Vec<PolicyFinding>,
}

#[derive(Debug, Serialize)]
pub struct SshOffer {
    pub remote_version: Option<String>,
    pub proposals: std::collections::BTreeMap<&'static str, Vec<String>>,
}

#[derive(Debug, Serialize)]
pub struct PolicyFinding {
    pub rule: &'static str,
    pub advisory_action: u8,
    pub evidence: String,
    pub mitigation: &'static str,
}

/// Verify SSH offers or selected TLS handshakes on one on-link IPv4 endpoint.
///
/// # Errors
///
/// Returns an error for off-link destinations, invalid server names, missing
/// probe executables, or clock errors.
pub fn audit(
    lan: &Lan,
    endpoint: SocketAddrV4,
    protocol: Protocol,
    server_name: Option<&str>,
) -> io::Result<CryptoReport> {
    if endpoint.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "select a nonzero TCP port",
        ));
    }
    if server_name
        .is_some_and(|name| !matches!(protocol, Protocol::Tls) || !valid_server_name(name))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--server-name requires TLS and a DNS hostname",
        ));
    }
    lan.check_peer_route(*endpoint.ip())?;
    let mut report = CryptoReport {
        scanned_at_unix_seconds: SystemTime::UNIX_EPOCH
            .elapsed()
            .map_err(io::Error::other)?
            .as_secs(),
        interface: lan.interface.clone(),
        subnet: lan.cidr(),
        endpoint,
        protocol,
        advisory: "NSA PP-26-4956",
        server_name: server_name.map(str::to_owned),
        status: CheckStatus::Inconclusive,
        notes: Vec::new(),
        ssh_offer: None,
        tls_probes: Vec::new(),
        findings: Vec::new(),
    };
    match protocol {
        Protocol::Ssh => check_ssh(lan, &mut report)?,
        Protocol::Tls => tls::check(lan, &mut report)?,
    }
    Ok(report)
}

pub(crate) fn valid_server_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn check_ssh(lan: &Lan, report: &mut CryptoReport) -> io::Result<()> {
    let output = ssh::inspect(report.endpoint.into(), Some(lan.source))?;
    if matches!(output.status.code(), Some(126 | 127)) {
        return Err(io::Error::other("could not start the OpenSSH client"));
    }
    let log = String::from_utf8_lossy(&output.stderr);
    let remote_version = ssh::server_version(&log).map(str::to_owned);
    let Some(offer) = ssh::server_offer(&log) else {
        report.ssh_offer = remote_version.map(|version| SshOffer {
            remote_version: Some(version),
            proposals: std::collections::BTreeMap::new(),
        });
        report
            .notes
            .push("No complete SSH server proposal was observed.".to_owned());
        return Ok(());
    };
    report.ssh_offer = Some(SshOffer {
        remote_version,
        proposals: ssh::OFFER_FIELDS
            .into_iter()
            .zip(offer)
            .map(|(field, values)| (field, values.split(',').map(str::to_owned).collect()))
            .collect(),
    });
    report.status = CheckStatus::Completed;
    report.notes.push("The server proposal was collected before user authentication. SSH host-key sizes and trust were not verified.".to_owned());
    assess_ssh(offer, &mut report.findings);
    Ok(())
}

fn assess_ssh(offer: [&str; 6], findings: &mut Vec<PolicyFinding>) {
    let [kex, keys, client_ciphers, server_ciphers, ..] = offer;
    let legacy = ssh::legacy_algorithms(kex, keys);
    if !legacy.is_empty() {
        findings.push(PolicyFinding {
            rule: "ssh-legacy-key-exchange-or-signature",
            advisory_action: 1,
            evidence: format!("Legacy key exchange or signature offered: {}", legacy.join(", ")),
            mitigation: "Review SSH policy and remove deprecated key exchange and signature options after compatibility testing.",
        });
    }
    let eddsa: Vec<_> = keys
        .split(',')
        .filter(|key| key.contains("ed25519") && !key.contains("mldsa"))
        .collect();
    if !eddsa.is_empty() {
        findings.push(PolicyFinding {
            rule: "ssh-eddsa-host-keys",
            advisory_action: 1,
            evidence: format!("The offer includes EdDSA host-key algorithms listed for review in the advisory: {}", eddsa.join(", ")),
            mitigation: "Review the allowed host signatures against the system's applicable cryptographic policy.",
        });
    }
    let outside: BTreeSet<_> = client_ciphers
        .split(',')
        .chain(server_ciphers.split(','))
        .filter(|cipher| !cipher.starts_with("aes256-"))
        .collect();
    if !outside.is_empty() {
        findings.push(PolicyFinding {
            rule: "ssh-offered-cipher-outside-aes256",
            advisory_action: 1,
            evidence: format!(
                "Ciphers offered outside the appendix's AES-256 baseline: {}",
                outside.into_iter().collect::<Vec<_>>().join(", ")
            ),
            mitigation: "Review the SSH encryption policy where the CNSA baseline applies.",
        });
    }
    let other_curves: Vec<_> = kex
        .split(',')
        .filter(|name| {
            name.starts_with("curve25519")
                || name.starts_with("curve448")
                || *name == "ecdh-sha2-nistp256"
        })
        .collect();
    if !other_curves.is_empty() {
        findings.push(PolicyFinding {
            rule: "ssh-classical-curve-outside-advisory-examples",
            advisory_action: 1,
            evidence: format!(
                "Classical ECDH offers beyond the advisory's P-384/P-521 examples: {}",
                other_curves.join(", ")
            ),
            mitigation: "Confirm the allowed classical fallback groups for this system.",
        });
    }
    if !kex
        .split(',')
        .any(|name| matches!(name, "mlkem1024nistp384-sha384" | "mlkem1024-sha384"))
    {
        findings.push(PolicyFinding {
            rule: "ssh-mlkem1024-not-observed",
            advisory_action: 5,
            evidence: "No recognized ML-KEM-1024 key exchange was offered. Other hybrid schemes can still be present.".to_owned(),
            mitigation: "Review the available SSH updates and the post-quantum profile required for the service.",
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{assess_ssh, valid_server_name};

    #[test]
    fn validates_sni_and_marks_only_relevant_ssh_evidence() {
        assert!(valid_server_name("local.example"));
        assert!(!valid_server_name("-connect"));
        assert!(!valid_server_name("a.example/"));
        let mut findings = Vec::new();
        assess_ssh(
            [
                "mlkem1024nistp384-sha384,curve25519-sha256",
                "ssh-ed25519,rsa-sha2-512",
                "aes256-ctr",
                "aes128-ctr",
                "hmac-sha2-512",
                "hmac-sha2-512",
            ],
            &mut findings,
        );
        assert_eq!(findings.len(), 3);
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule == "ssh-offered-cipher-outside-aes256")
        );
        assert!(
            findings
                .iter()
                .all(|finding| finding.rule != "ssh-mlkem1024-not-observed")
        );
    }
}
