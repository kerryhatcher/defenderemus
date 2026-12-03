use super::{CryptoReport, PolicyFinding};
use crate::{CheckStatus, lan::Lan, linux::run};
use serde::Serialize;
use std::{collections::BTreeSet, io};

#[derive(Debug, Serialize)]
pub struct ProbeResult {
    pub label: &'static str,
    pub requested_version: &'static str,
    pub status: &'static str,
    pub cipher: Option<String>,
    pub key_exchange: Option<String>,
}

#[derive(Clone, Copy)]
struct Probe {
    label: &'static str,
    version: &'static str,
    flag: &'static str,
    offer: Option<(&'static str, &'static str)>,
}

const BASELINE: &[Probe] = &[
    Probe {
        label: "TLS 1.3 default",
        version: "TLSv1.3",
        flag: "-tls1_3",
        offer: None,
    },
    Probe {
        label: "TLS 1.2 default",
        version: "TLSv1.2",
        flag: "-tls1_2",
        offer: None,
    },
    Probe {
        label: "TLS 1.1 default",
        version: "TLSv1.1",
        flag: "-tls1_1",
        offer: None,
    },
    Probe {
        label: "TLS 1.0 default",
        version: "TLSv1",
        flag: "-tls1",
        offer: None,
    },
];

const TLS13: &[(&str, &str, &str)] = &[
    (
        "TLS 1.3 AES-256-GCM",
        "-ciphersuites",
        "TLS_AES_256_GCM_SHA384",
    ),
    (
        "TLS 1.3 AES-128-GCM",
        "-ciphersuites",
        "TLS_AES_128_GCM_SHA256",
    ),
    (
        "TLS 1.3 ChaCha20",
        "-ciphersuites",
        "TLS_CHACHA20_POLY1305_SHA256",
    ),
    ("TLS 1.3 P-384", "-groups", "P-384"),
    (
        "TLS 1.3 P-384 + ML-KEM-1024",
        "-groups",
        "SecP384r1MLKEM1024",
    ),
    ("TLS 1.3 ML-KEM-1024", "-groups", "MLKEM1024"),
    ("TLS 1.3 X25519 + ML-KEM-768", "-groups", "X25519MLKEM768"),
];

const TLS12: &[(&str, &str, &str)] = &[
    (
        "TLS 1.2 AES-256-GCM",
        "-cipher",
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384:AES256-GCM-SHA384",
    ),
    (
        "TLS 1.2 AES-128-GCM",
        "-cipher",
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256",
    ),
    (
        "TLS 1.2 ChaCha20",
        "-cipher",
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-CHACHA20-POLY1305",
    ),
];

pub(super) fn check(lan: &Lan, report: &mut CryptoReport) -> io::Result<()> {
    for (index, baseline) in BASELINE.iter().enumerate() {
        let default = negotiate(lan, report, *baseline)?;
        let variants = match index {
            0 if default.cipher.is_some() => TLS13,
            1 if default.cipher.is_some() => TLS12,
            _ => &[],
        };
        report.tls_probes.push(default);
        for &(label, option, value) in variants {
            let result = negotiate(
                lan,
                report,
                Probe {
                    label,
                    offer: Some((option, value)),
                    ..*baseline
                },
            )?;
            report.tls_probes.push(result);
        }
    }
    if report
        .tls_probes
        .iter()
        .any(|result| result.cipher.is_some())
    {
        report.status = CheckStatus::Completed;
        assess(&report.tls_probes, &mut report.findings);
    }
    report.notes.push("Only successful negotiations prove acceptance. Missing negotiations can reflect server policy, local OpenSSL policy, SNI, client authentication, or a service that uses another protocol.".to_owned());
    report.notes.push("This is a sampled comparison with the advisory. Certificate trust, key sizes, signature policy, and the full list of accepted suites were not verified.".to_owned());
    Ok(())
}

fn negotiate(lan: &Lan, report: &CryptoReport, probe: Probe) -> io::Result<ProbeResult> {
    let endpoint = report.endpoint.to_string();
    let bind = format!("{}:0", lan.source);
    let mut args = vec![
        "s_client",
        "-connect",
        &endpoint,
        "-bind",
        &bind,
        "-brief",
        "-no_ign_eof",
        probe.flag,
    ];
    if let Some(name) = &report.server_name {
        args.extend(["-servername", name]);
    } else {
        args.push("-noservername");
    }
    if let Some((key, value)) = probe.offer {
        args.extend([key, value]);
    }
    let output = run("/usr/bin/openssl", &args, "3s")?;
    if matches!(output.status.code(), Some(126 | 127)) {
        return Err(io::Error::other("could not start the OpenSSL client"));
    }
    let log = String::from_utf8_lossy(&output.stderr);
    Ok(observe(probe, &log, output.status.code() == Some(124)))
}

fn observe(probe: Probe, log: &str, timed_out: bool) -> ProbeResult {
    let field = |prefix: &str| {
        log.lines()
            .find_map(|line| line.trim().strip_prefix(prefix).map(str::trim))
    };
    let cipher = (field("Protocol version:") == Some(probe.version))
        .then(|| field("Ciphersuite:"))
        .flatten()
        .filter(|name| !matches!(*name, "" | "(NONE)" | "NONE"))
        .map(str::to_owned);
    let key_exchange = cipher.as_ref().and_then(|_| {
        [
            "Negotiated TLS1.3 group:",
            "Negotiated TLS1.2 group:",
            "Peer Temp Key:",
            "Server Temp Key:",
        ]
        .iter()
        .find_map(|label| field(label))
        .map(str::to_owned)
    });
    let status = if cipher.is_some() {
        "negotiated"
    } else if timed_out {
        "timeout"
    } else if [
        "Call to SSL_CONF_cmd",
        "no ciphers available",
        "no cipher match",
        "no protocols available",
        "unknown group",
    ]
    .iter()
    .any(|message| log.contains(message))
    {
        "client_unavailable"
    } else {
        "not_observed"
    };
    ProbeResult {
        label: probe.label,
        requested_version: probe.version,
        status,
        cipher,
        key_exchange,
    }
}

fn assess(probes: &[ProbeResult], findings: &mut Vec<PolicyFinding>) {
    let accepted: Vec<_> = probes
        .iter()
        .filter(|result| result.cipher.is_some())
        .collect();
    let versions: BTreeSet<_> = accepted
        .iter()
        .map(|probe| probe.requested_version)
        .collect();
    let legacy: Vec<_> = versions
        .iter()
        .copied()
        .filter(|version| matches!(*version, "TLSv1" | "TLSv1.1"))
        .collect();
    if !legacy.is_empty() {
        findings.push(PolicyFinding {
            rule: "tls-obsolete-version",
            advisory_action: 2,
            evidence: format!("Negotiated obsolete protocol versions: {}", legacy.join(", ")),
            mitigation: "Disable obsolete protocol versions and prefer TLS 1.3 with an approved profile.",
        });
    }
    if versions.contains("TLSv1.2") && !versions.contains("TLSv1.3") {
        findings.push(PolicyFinding {
            rule: "tls13-not-observed",
            advisory_action: 2,
            evidence: "TLS 1.2 negotiated. TLS 1.3 was not observed in the selected connection context.".to_owned(),
            mitigation: "Verify the endpoint and virtual host support for TLS 1.3. Document any TLS 1.2 exception.",
        });
    }
    let outside: BTreeSet<_> = accepted
        .iter()
        .filter_map(|probe| probe.cipher.as_deref())
        .filter(|cipher| {
            !(matches!(*cipher, "TLS_AES_256_GCM_SHA384")
                || cipher.contains("AES256") && cipher.ends_with("SHA384"))
        })
        .collect();
    if !outside.is_empty() {
        findings.push(PolicyFinding {
            rule: "tls-cipher-outside-cnsa-baseline",
            advisory_action: 2,
            evidence: format!("Negotiated suites outside the advisory's sampled AES-256/SHA-384 profile: {}", outside.into_iter().collect::<Vec<_>>().join(", ")),
            mitigation: "Check applicable CNSA cipher policy and client compatibility. Prefer approved profiles where required.",
        });
    }
    let review_groups: BTreeSet<_> = accepted
        .iter()
        .filter_map(|probe| probe.key_exchange.as_deref())
        .filter(|group| classical_group_needs_review(group))
        .collect();
    if !review_groups.is_empty() {
        findings.push(PolicyFinding {
            rule: "tls-classical-group-review",
            advisory_action: 2,
            evidence: format!("Negotiated classical groups outside the advisory examples or below its finite-field DH minimum: {}", review_groups.into_iter().collect::<Vec<_>>().join("; ")),
            mitigation: "Review allowed key-establishment groups against the applicable profile. Use P-384 where CNSA 1.0 fallback is required, or the approved PQC profile where supported.",
        });
    }
    if versions.contains("TLSv1.3")
        && !accepted.iter().any(|probe| {
            probe.requested_version == "TLSv1.3"
                && probe.cipher.as_deref() == Some("TLS_AES_256_GCM_SHA384")
                && probe.key_exchange.as_deref().is_some_and(|group| {
                    let group = group.to_ascii_lowercase();
                    group.contains("secp384r1mlkem1024")
                        || group.split([',', ' ']).next() == Some("mlkem1024")
                })
        })
    {
        findings.push(PolicyFinding {
            rule: "tls-mlkem1024-profile-not-observed",
            advisory_action: 5,
            evidence: "No sampled TLS 1.3 handshake established both AES-256-GCM/SHA-384 and a recognized ML-KEM-1024 group.".to_owned(),
            mitigation: "Verify support for the applicable TLS 1.3 PQC profile with a compatible client.",
        });
    }
}

fn classical_group_needs_review(group: &str) -> bool {
    let mut fields = group.split([',', ' ']).filter(|field| !field.is_empty());
    let Some(first) = fields.next() else {
        return false;
    };
    match first.to_ascii_lowercase().as_str() {
        "x25519" | "x448" | "p-256" | "secp256r1" | "prime256v1" | "ffdhe2048" => true,
        "ecdh" => fields.next().is_some_and(classical_group_needs_review),
        "dh" => fields
            .next()
            .and_then(|bits| bits.parse::<u32>().ok())
            .is_some_and(|bits| bits < 3072),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{BASELINE, assess, classical_group_needs_review, observe};

    #[test]
    fn reports_only_negotiated_suites_and_distinguishes_client_limitations() {
        let good = observe(
            BASELINE[0],
            "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nNegotiated TLS1.3 group: SecP384r1MLKEM1024",
            false,
        );
        let fallback = observe(
            BASELINE[1],
            "Protocol version: TLSv1.2\nCiphersuite: ECDHE-RSA-AES128-GCM-SHA256\nPeer Temp Key: X25519, 253 bits",
            false,
        );
        let rejected = observe(BASELINE[2], "no protocols available", false);
        assert_eq!(rejected.status, "client_unavailable");
        let mut findings = Vec::new();
        assess(&[good, fallback, rejected], &mut findings);
        assert_eq!(findings.len(), 2);
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule == "tls-cipher-outside-cnsa-baseline")
        );
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule == "tls-classical-group-review")
        );
        assert!(classical_group_needs_review("DH, 2048 bits"));
        assert!(!classical_group_needs_review("X25519MLKEM768"));
        assert!(!classical_group_needs_review("ECDH, secp384r1, 384 bits"));
    }

    #[test]
    fn records_tls12_without_claiming_tls13_is_unsupported() {
        let accepted = observe(
            BASELINE[1],
            "Protocol version: TLSv1.2\nCiphersuite: ECDHE-RSA-AES256-GCM-SHA384",
            false,
        );
        let mut findings = Vec::new();
        assess(&[accepted], &mut findings);
        assert_eq!(
            findings.first().map(|finding| finding.rule),
            Some("tls13-not-observed")
        );
    }
}
