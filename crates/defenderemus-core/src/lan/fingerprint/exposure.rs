//! Exposure findings for open services. Each states only what was observed.

use super::{Exposure, HttpInfo, Reply, Service, Severity, has_word};
use Severity::{High, Low, Medium};

fn is_admin_page(http: &HttpInfo) -> bool {
    http.realm.is_some()
        || http.title.as_deref().is_some_and(|title| {
            let title = title.to_ascii_lowercase();
            ["login", "admin", "administrator", "administration"]
                .iter()
                .any(|word| has_word(&title, word))
        })
}

const fn database(port: u16) -> Option<&'static str> {
    Some(match port {
        1433 => "Microsoft SQL Server",
        1521 => "Oracle Database",
        3306 => "MySQL or MariaDB",
        5432 => "PostgreSQL",
        6379 => "Redis",
        9200 => "Elasticsearch",
        11211 => "memcached",
        27017 => "MongoDB",
        _ => return None,
    })
}

struct Findings(Vec<Exposure>);

impl Findings {
    fn add(
        &mut self,
        rule: &'static str,
        severity: Severity,
        port: u16,
        evidence: impl Into<String>,
        mitigation: &'static str,
    ) {
        self.0.push(Exposure {
            rule,
            severity,
            port,
            evidence: evidence.into(),
            mitigation,
        });
    }

    fn by_port(&mut self, port: u16) {
        if let Some(name) = database(port) {
            self.add(
                "database-reachable",
                Medium,
                port,
                format!("The usual {name} port is reachable. The service was inferred from the port number and its access control was not tested."),
                "Bind the database to loopback or allow only the hosts that need it, and require authentication and TLS.",
            );
        }
        match port {
            135 => self.add(
                "rpc-reachable",
                Low,
                port,
                "The Windows RPC endpoint mapper port is reachable.",
                "Use the Public network profile or a firewall rule to block RPC from devices that do not manage this host.",
            ),
            139 => self.add(
                "netbios-reachable",
                Low,
                port,
                "The legacy NetBIOS session port is reachable.",
                "Disable NetBIOS over TCP/IP if no older device needs it. Current file sharing uses port 445.",
            ),
            445 => self.add(
                "smb-reachable",
                Low,
                port,
                "The SMB file sharing port is reachable.",
                "Block port 445 if this host does not share files. Otherwise allow only the clients that need it.",
            ),
            _ => {}
        }
    }

    fn by_reply(&mut self, port: u16, reply: &Reply, now: i64) {
        match reply {
            Reply::None if port == 5555 => self.add(
                "adb-reachable",
                High,
                port,
                "The usual Android Debug Bridge port is reachable. The service was inferred from the port number.",
                "Turn off wireless or network debugging in the device's developer options.",
            ),
            Reply::Banner(text) => self.banner(port, text),
            Reply::Http(http) => {
                if port == 2375 {
                    self.add(
                        "docker-api-plaintext",
                        High,
                        port,
                        "The usual Docker API port answers unencrypted HTTP.",
                        "Remove the TCP listener or require mutual TLS. Access to the Docker API gives control of the host.",
                    );
                }
                if is_admin_page(http) {
                    self.add(
                        "http-admin-plaintext",
                        Low,
                        port,
                        "A sign-in or administration page is served over unencrypted HTTP.",
                        "Use HTTPS for administration and turn off or redirect the HTTP page.",
                    );
                }
            }
            Reply::Tls { tls, .. } => {
                if !tls.legacy_versions.is_empty() {
                    self.add(
                        "tls-legacy-version",
                        Medium,
                        port,
                        format!("The service accepts {}.", tls.legacy_versions.join(" and ")),
                        "Allow only TLS 1.2 and 1.3. Update the device if it has no such setting.",
                    );
                }
                if tls.not_after_unix_seconds.is_some_and(|end| end < now) {
                    self.add(
                        "certificate-expired",
                        Low,
                        port,
                        "The TLS certificate has expired.",
                        "Renew the certificate and automate renewal where possible.",
                    );
                }
            }
            Reply::Smb(smb) => {
                if smb.smb1 == Some(true) {
                    self.add(
                        "smb1-accepted",
                        High,
                        port,
                        "The server accepts SMB version 1.",
                        "Disable SMBv1. Replace or isolate any device that still needs it.",
                    );
                }
                if smb.signing_required == Some(false) {
                    self.add(
                        "smb-signing-not-required",
                        Medium,
                        port,
                        "The server supports SMB signing without requiring it, which can allow relay attacks.",
                        "Require SMB signing. In Windows policy, enable \"Microsoft network server: Digitally sign communications (always)\".",
                    );
                }
            }
            Reply::Rdp(rdp) if rdp.nla_required == Some(false) => self.add(
                "rdp-without-nla",
                Medium,
                port,
                "Remote Desktop accepts connections without Network Level Authentication.",
                "Require Network Level Authentication, or turn off Remote Desktop if it is unused.",
            ),
            Reply::None | Reply::Rdp(_) => {}
        }
    }

    fn banner(&mut self, port: u16, text: &str) {
        if matches!(port, 23 | 2323) && !text.starts_with("SSH-") {
            self.add(
                "telnet-open",
                High,
                port,
                "A service on a Telnet port accepts connections. Telnet sends passwords unencrypted.",
                "Turn off Telnet and use SSH. Isolate the device if it supports only Telnet.",
            );
        }
        if port == 21 && text.starts_with("220") {
            self.add(
                "ftp-open",
                Medium,
                port,
                "An FTP server is reachable. Plain FTP sends passwords unencrypted.",
                "Use SFTP or FTPS, or turn off the FTP service.",
            );
        }
        if text.starts_with("RFB ") {
            self.add(
                "vnc-reachable",
                Medium,
                port,
                "A VNC remote control service is reachable.",
                "Reach VNC through a VPN or SSH tunnel, require a strong password, or turn it off.",
            );
        }
    }
}

/// Check every open service and return findings with the most severe first.
pub(super) fn assess(services: &[Service], now_unix_seconds: i64) -> Vec<Exposure> {
    let mut findings = Findings(Vec::new());
    for service in services {
        findings.by_reply(service.port, &service.reply, now_unix_seconds);
        findings.by_port(service.port);
    }
    findings.0.sort_by_key(|finding| finding.severity);
    findings.0
}

#[cfg(test)]
mod tests {
    use super::super::{HttpInfo, RdpInfo, SmbInfo, TlsInfo};
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn rules(port: u16, reply: Reply) -> Vec<&'static str> {
        let service = Service {
            port,
            label: None,
            reply,
            error: None,
        };
        assess(&[service], NOW)
            .into_iter()
            .map(|finding| finding.rule)
            .collect()
    }

    fn banner(text: &str) -> Reply {
        Reply::Banner(text.into())
    }

    fn page(title: &str) -> Reply {
        Reply::Http(HttpInfo {
            status: 200,
            title: Some(title.into()),
            ..HttpInfo::default()
        })
    }

    fn smb(smb1: bool, signing: bool) -> Reply {
        Reply::Smb(SmbInfo {
            smb1: Some(smb1),
            signing_required: Some(signing),
            ..SmbInfo::default()
        })
    }

    fn tls(not_after: i64, legacy: &[&'static str]) -> Reply {
        Reply::Tls {
            tls: TlsInfo {
                not_after_unix_seconds: Some(not_after),
                legacy_versions: legacy.to_vec(),
                ..TlsInfo::default()
            },
            http: None,
        }
    }

    #[test]
    fn each_rule_fires_only_on_its_trigger() {
        let rdp = |nla| Reply::Rdp(RdpInfo { nla_required: nla });
        for (rule, port, bad, good_port, good) in [
            ("smb1-accepted", 445, smb(true, true), 445, smb(false, true)),
            ("telnet-open", 23, banner("login:"), 24, banner("login:")),
            ("docker-api-plaintext", 2375, page("x"), 2375, Reply::None),
            ("adb-reachable", 5555, Reply::None, 5555, page("x")),
            (
                "smb-signing-not-required",
                445,
                smb(false, false),
                445,
                smb(false, true),
            ),
            ("rdp-without-nla", 3389, rdp(Some(false)), 3389, rdp(None)),
            ("ftp-open", 21, banner("220 ready"), 21, banner("SSH-2.0-x")),
            (
                "vnc-reachable",
                5900,
                banner("RFB 003.008"),
                5900,
                Reply::None,
            ),
            (
                "tls-legacy-version",
                443,
                tls(NOW + 1, &["TLS 1.0"]),
                443,
                tls(NOW + 1, &[]),
            ),
            ("database-reachable", 5432, Reply::None, 5433, Reply::None),
            ("netbios-reachable", 139, Reply::None, 138, Reply::None),
            ("smb-reachable", 445, Reply::None, 446, Reply::None),
            ("rpc-reachable", 135, Reply::None, 136, Reply::None),
            (
                "certificate-expired",
                443,
                tls(NOW - 1, &[]),
                443,
                tls(NOW + 1, &[]),
            ),
            (
                "http-admin-plaintext",
                80,
                page("Admin Login"),
                80,
                page("Welcome"),
            ),
        ] {
            assert!(rules(port, bad).contains(&rule), "{rule} should fire");
            assert!(
                !rules(good_port, good).contains(&rule),
                "{rule} should stay silent"
            );
        }
    }

    #[test]
    fn ssh_on_a_telnet_port_is_not_telnet() {
        assert_eq!(rules(2323, banner("SSH-2.0-Example")), [""; 0]);
    }

    #[test]
    fn findings_are_ordered_by_severity() {
        let findings = assess(
            &[Service {
                port: 445,
                label: None,
                reply: smb(true, false),
                error: None,
            }],
            NOW,
        );
        assert!(findings.is_sorted_by_key(|finding| finding.severity));
        assert_eq!(findings.len(), 3);
    }
}
