use super::run;
use crate::{CheckStatus, Finding, FindingKind, Report};
use std::net::SocketAddr;

pub(crate) const OFFER_FIELDS: [&str; 6] = [
    "KEX algorithms",
    "host key algorithms",
    "ciphers ctos",
    "ciphers stoc",
    "MACs ctos",
    "MACs stoc",
];

const HYBRID_KEX: &[&str] = &[
    "mlkem768x25519-sha256",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "sntrup4591761x25519-sha512@tinyssh.org",
];

pub(crate) fn server_version(log: &str) -> Option<&str> {
    log.lines()
        .find_map(|line| line.strip_prefix("debug1: Remote protocol version "))
}

pub(crate) fn server_offer(log: &str) -> Option<[&str; 6]> {
    let mut fields = log
        .lines()
        .skip_while(|line| *line != "debug2: peer server KEXINIT proposal")
        .skip(1);
    let mut offer = [""; 6];
    for (value, expected) in offer.iter_mut().zip(OFFER_FIELDS) {
        let (name, list) = fields.next()?.strip_prefix("debug2: ")?.split_once(": ")?;
        if name != expected || list.is_empty() {
            return None;
        }
        *value = list;
    }
    Some(offer)
}

pub(crate) fn legacy_algorithms(kex: &str, host_keys: &str) -> Vec<&'static str> {
    const LEGACY: &[&str] = &[
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1",
        "ssh-dss",
        "ssh-dss-cert-v01@openssh.com",
        "ssh-rsa",
        "ssh-rsa-cert-v01@openssh.com",
    ];
    LEGACY
        .iter()
        .copied()
        .filter(|name| {
            kex.split(',')
                .chain(host_keys.split(','))
                .any(|algorithm| algorithm == *name)
        })
        .collect()
}

pub(crate) fn inspect(
    endpoint: SocketAddr,
    source: Option<std::net::Ipv4Addr>,
) -> std::io::Result<std::process::Output> {
    let port = endpoint.port().to_string();
    let address = endpoint.ip().to_string();
    // Empty trust stores and strict checking stop the client before user authentication.
    let mut args = vec![
        "-vv",
        "-F",
        "/dev/null",
        "-N",
        "-T",
        "-oBatchMode=yes",
        "-oStrictHostKeyChecking=yes",
        "-oUserKnownHostsFile=/dev/null",
        "-oGlobalKnownHostsFile=/dev/null",
        "-oVerifyHostKeyDNS=no",
        "-oUpdateHostKeys=no",
        "-oIdentityFile=none",
        "-oIdentityAgent=none",
        "-oPreferredAuthentications=none",
        "-oConnectTimeout=2",
        "-oConnectionAttempts=1",
        "-p",
        &port,
        "-l",
        "defenderemus-audit",
    ];
    let source = source.map(|ip| ip.to_string());
    if let Some(source) = &source {
        args.extend(["-b", source]);
    }
    args.extend(["--", &address]);
    run("/usr/bin/ssh", &args, "5s")
}

pub(crate) fn audit(report: &mut Report, endpoint: SocketAddr) {
    const CHECK: &str = "loopback_ssh";
    let output = match inspect(endpoint, None) {
        Ok(output) if !matches!(output.status.code(), Some(126 | 127)) => output,
        Ok(output) => {
            return report.check(
                CHECK,
                CheckStatus::Unavailable,
                format!(
                    "{endpoint}: could not run the OpenSSH client ({})",
                    output.status
                ),
            );
        }
        Err(error) => {
            return report.check(
                CHECK,
                CheckStatus::Unavailable,
                format!("{endpoint}: {error}"),
            );
        }
    };
    let log = String::from_utf8_lossy(&output.stderr);
    let Some(version) = server_version(&log) else {
        let reason = log
            .lines()
            .find(|line| line.starts_with("ssh: connect to host "));
        return report.check(
            CHECK,
            CheckStatus::Inconclusive,
            format!(
                "{endpoint}: {}",
                reason.unwrap_or("No SSH server version was observed.")
            ),
        );
    };
    let Some(offer) = server_offer(&log) else {
        return report.check(
            CHECK,
            CheckStatus::Inconclusive,
            format!("{endpoint}: {version}; server algorithm offer unavailable."),
        );
    };

    let details = OFFER_FIELDS
        .iter()
        .zip(offer)
        .map(|(label, value)| format!("{label}={value}"))
        .collect::<Vec<_>>()
        .join("; ");
    report.check(
        CHECK,
        CheckStatus::Completed,
        format!("{endpoint}: {version}; {details}"),
    );

    let [kex, host_keys, ..] = offer;
    let legacy = legacy_algorithms(kex, host_keys);
    if !legacy.is_empty() {
        report.findings.push(Finding {
            id: format!("ssh-legacy-algorithms:{endpoint}"),
            kind: FindingKind::Review,
            advisory_step: 1,
            asset: endpoint.to_string(),
            evidence: format!("The running SSH server ({version}) offers legacy key exchange or host-key signature algorithms: {}.", legacy.join(", ")),
            mitigation: "Confirm compatibility and remove legacy DSA or SHA-1 key exchange and signature options from the effective SSH policy. Verify again after reloading the service.",
        });
    }
    if !kex
        .split(',')
        .any(|algorithm| HYBRID_KEX.contains(&algorithm))
    {
        report.findings.push(Finding {
            id: format!("ssh-pq-kex-review:{endpoint}"),
            kind: FindingKind::Review,
            advisory_step: 5,
            asset: endpoint.to_string(),
            evidence: format!("No recognized hybrid post-quantum key exchange appears in the running SSH server's offer ({version})."),
            mitigation: "Review distribution updates and applicable crypto policy for SSH post-quantum key exchange support. Check client compatibility before enabling a new policy.",
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{legacy_algorithms, server_offer, server_version};

    #[test]
    fn reads_remote_banner_and_only_server_algorithms() {
        let log = concat!(
            "debug1: Local version string SSH-2.0-OpenSSH_10.6\r\n",
            "debug1: Remote protocol version 2.0, remote software version OpenSSH_9.9\r\n",
            "debug2: local client KEXINIT proposal\r\n",
            "debug2: KEX algorithms: client-only\r\n",
            "debug2: peer server KEXINIT proposal\r\n",
            "debug2: KEX algorithms: diffie-hellman-group14-sha1,ext-info-s\r\n",
            "debug2: host key algorithms: ssh-rsa,rsa-sha2-512\r\n",
            "debug2: ciphers ctos: aes128-ctr\r\n",
            "debug2: ciphers stoc: aes256-ctr\r\n",
            "debug2: MACs ctos: hmac-sha2-256\r\n",
            "debug2: MACs stoc: hmac-sha2-512\r\n",
        );
        assert_eq!(
            server_version(log),
            Some("2.0, remote software version OpenSSH_9.9")
        );
        let Some([kex, host_keys, ctos, stoc, _, _]) = server_offer(log) else {
            panic!("server offer missing");
        };
        assert_eq!((ctos, stoc), ("aes128-ctr", "aes256-ctr"));
        assert_eq!(
            legacy_algorithms(kex, host_keys),
            ["diffie-hellman-group14-sha1", "ssh-rsa"]
        );
    }

    #[test]
    fn rejects_client_only_and_partial_offers() {
        assert!(server_offer("debug2: local client KEXINIT proposal\ndebug2: KEX algorithms: mlkem768x25519-sha256").is_none());
        assert!(server_offer("debug2: peer server KEXINIT proposal\ndebug2: KEX algorithms: mlkem768x25519-sha256").is_none());
        assert_eq!(
            legacy_algorithms("diffie-hellman-group14-sha256", "rsa-sha2-512"),
            [] as [&str; 0]
        );
    }
}
