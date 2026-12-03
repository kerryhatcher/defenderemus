mod distro;
mod ssh;
pub(super) use ssh::audit as check_ssh;

use crate::{CheckStatus, Finding, FindingKind, Report};
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    process::{Command, Output, Stdio},
};

fn run(program: &str, args: &[&str], seconds: &str) -> io::Result<Output> {
    Command::new("/usr/bin/timeout")
        .args(["--kill-after=1s", seconds, program])
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
}

fn diagnostic(output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    format!(
        "{} {}",
        output.status,
        stderr.trim().chars().take(500).collect::<String>()
    )
    .trim_end()
    .to_owned()
}

pub(super) fn inventory_listeners(report: &mut Report) {
    const CHECK: &str = "crypto_listeners";
    let output = match run("/usr/bin/ss", &["-H", "-ltn"], "5s") {
        Ok(output) if output.status.success() => output,
        Ok(output) => return report.check(CHECK, CheckStatus::Unavailable, diagnostic(&output)),
        Err(error) => return report.check(CHECK, CheckStatus::Unavailable, error.to_string()),
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut candidates = BTreeMap::<u16, Vec<&str>>::new();
    let mut unparsed = 0;
    for line in stdout.lines() {
        let Some((address, port)) = line
            .split_whitespace()
            .nth(3)
            .and_then(|endpoint| endpoint.rsplit_once(':'))
            .and_then(|(address, port)| port.parse::<u16>().ok().map(|port| (address, port)))
        else {
            unparsed += 1;
            continue;
        };
        if matches!(
            port,
            22 | 443 | 465 | 636 | 853 | 993 | 995 | 2376 | 6443 | 8443
        ) {
            candidates.entry(port).or_default().push(address);
        }
    }

    report.check(
        CHECK,
        if unparsed == 0 { CheckStatus::Completed } else { CheckStatus::Inconclusive },
        format!("{} conventional SSH/TLS listener ports; {unparsed} unparsed rows. Ports are hints and do not identify the protocol.", candidates.len()),
    );
    for (port, mut addresses) in candidates {
        addresses.sort_unstable();
        addresses.dedup();
        report.findings.push(Finding {
            id: format!("crypto-listener:tcp:{port}"),
            kind: FindingKind::Review,
            advisory_step: 1,
            asset: format!("tcp/{port}"),
            evidence: format!("Local TCP listener on {}", addresses.join(", ")),
            mitigation: "Identify the service and owner. Record its patch level and cryptographic dependencies. Prioritize review by exposure, mission impact, and data lifetime.",
        });
    }
}

const PACKAGE_PATTERNS: &[&str] = &[
    "openssl*",
    "openssh*",
    "nginx*",
    "httpd*",
    "haproxy",
    "gnutls*",
    "nss",
    "nss-*",
    "crypto-policies*",
    "liboqs*",
    "ca-certificates",
    "libreswan",
    "strongswan*",
];

fn is_crypto_package(package: &str) -> bool {
    let name = package.split(':').next().unwrap_or(package);
    PACKAGE_PATTERNS.iter().any(|pattern| {
        pattern
            .strip_suffix('*')
            .map_or(name == *pattern, |prefix| name.starts_with(prefix))
    }) || ["libssl", "libgnutls", "apache2", "libnss3"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn apt_updates(stdout: &str) -> impl Iterator<Item = (&str, &str)> {
    stdout.lines().filter_map(|line| {
        let mut fields = line.strip_prefix("Inst ")?.split_whitespace();
        let package = fields.next()?;
        let installed = fields.next()?;
        let candidate = fields.next()?.strip_prefix('(')?.trim_end_matches(')');
        (installed.starts_with('[') && installed.ends_with(']') && is_crypto_package(package))
            .then_some((package, candidate))
    })
}

fn dnf_updates(stdout: &str) -> impl Iterator<Item = (&str, &str)> {
    stdout.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let package = fields.next()?;
        let (name, _) = package.rsplit_once('.')?;
        let candidate = fields.next()?;
        fields.next()?;
        (fields.next().is_none() && is_crypto_package(name)).then_some((package, candidate))
    })
}

const PACKAGE_CHECK: &str = "crypto_package_updates";

pub(super) fn check_updates(report: &mut Report) {
    use distro::Profile;
    let contents = match distro::read_os_release() {
        Ok(contents) => contents,
        Err(error) => {
            report.check(
                "distro",
                CheckStatus::Unavailable,
                format!("Could not read os-release: {error}"),
            );
            return report.check(
                PACKAGE_CHECK,
                CheckStatus::Skipped,
                "Distribution is unknown.",
            );
        }
    };
    let distro = distro::parse(&contents);
    let profile = match distro.profile {
        Profile::Fedora => "Fedora / DNF5",
        Profile::Ubuntu => "Ubuntu and Debian / APT",
        Profile::SteamOs => "SteamOS / pacman inventory",
        Profile::Unsupported => "no package profile",
    };
    report.check(
        "distro",
        if distro.profile == Profile::Unsupported {
            CheckStatus::Inconclusive
        } else {
            CheckStatus::Completed
        },
        format!(
            "{} {} ({profile})",
            distro.id,
            distro.version.unwrap_or("version unknown")
        ),
    );
    let (manager, output) = match distro.profile {
        Profile::Fedora => {
            let mut args = vec![
                "--cacheonly",
                "--quiet",
                "--color=never",
                "--setopt=*.skip_if_unavailable=false",
                "check-upgrade",
            ];
            args.extend_from_slice(PACKAGE_PATTERNS);
            ("DNF5", run("/usr/bin/dnf5", &args, "30s"))
        }
        Profile::Ubuntu => (
            "APT",
            run(
                "/usr/bin/apt-get",
                &["--simulate", "--no-download", "upgrade"],
                "30s",
            ),
        ),
        Profile::SteamOs => return steamos_packages(report),
        Profile::Unsupported => {
            return report.check(
                PACKAGE_CHECK,
                CheckStatus::Skipped,
                "No package profile for this distribution.",
            );
        }
    };
    check_cached_updates(report, manager, distro.profile, output);
}

fn check_cached_updates(
    report: &mut Report,
    manager: &str,
    profile: distro::Profile,
    output: io::Result<Output>,
) {
    let dnf = profile == distro::Profile::Fedora;
    let output = match output {
        Ok(output) if output.status.success() || (dnf && output.status.code() == Some(100)) => {
            output
        }
        Ok(output) => {
            return report.check(
                PACKAGE_CHECK,
                CheckStatus::Unavailable,
                format!("{manager}: {}", diagnostic(&output)),
            );
        }
        Err(error) => {
            return report.check(
                PACKAGE_CHECK,
                CheckStatus::Unavailable,
                format!("{manager}: {error}"),
            );
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let updates: BTreeMap<_, _> = if dnf {
        dnf_updates(&stdout).collect()
    } else {
        apt_updates(&stdout).collect()
    };
    let incomplete = (dnf && output.status.code() == Some(100) && updates.is_empty())
        || !output.stderr.is_empty();
    report.check(
        PACKAGE_CHECK,
        if incomplete { CheckStatus::Inconclusive } else { CheckStatus::Completed },
        format!("{manager} found {} candidate updates using cached metadata. Metadata freshness and held or excluded packages are outside this check.{}", updates.len(),
            if incomplete { format!(" {}", diagnostic(&output)) } else { String::new() }),
    );
    for (package, candidate) in updates {
        report.findings.push(Finding {
            id: format!("crypto-package-update:{package}"),
            kind: FindingKind::UpdateAvailable,
            advisory_step: 5,
            asset: package.to_owned(),
            evidence: format!("{manager} cached candidate version {candidate}"),
            mitigation: "Verify the vendor's current update and PQC support. Test and schedule the package update with the service owner.",
        });
    }
}

fn pacman_inventory(stdout: &str) -> impl Iterator<Item = (&str, &str)> {
    stdout.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let package = fields.next()?;
        let version = fields.next()?;
        (fields.next().is_none() && is_crypto_package(package)).then_some((package, version))
    })
}

fn steamos_packages(report: &mut Report) {
    const INVENTORY: &str = "crypto_package_inventory";
    report.check(
        PACKAGE_CHECK,
        CheckStatus::Skipped,
        "Check Steam > Settings > System > Software Updates for SteamOS image updates.",
    );
    let output = match run("/usr/bin/pacman", &["--query", "--color", "never"], "15s") {
        Ok(output) if output.status.success() => output,
        Ok(output) => {
            return report.check(INVENTORY, CheckStatus::Unavailable, diagnostic(&output));
        }
        Err(error) => return report.check(INVENTORY, CheckStatus::Unavailable, error.to_string()),
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let packages: Vec<_> = pacman_inventory(&stdout)
        .map(|(name, version)| format!("{name} {version}"))
        .collect();
    report.check(
        INVENTORY,
        CheckStatus::Completed,
        if packages.is_empty() {
            "No selected packages in the local pacman inventory.".to_owned()
        } else {
            format!("Installed package versions: {}", packages.join(", "))
        },
    );
}

pub(super) fn check_tls(report: &mut Report, endpoint: SocketAddr) {
    const CHECK: &str = "loopback_tls";
    let endpoint = endpoint.to_string();
    let probe = |flag: &str, protocol: &str| -> io::Result<bool> {
        let output = run(
            "/usr/bin/openssl",
            &[
                "s_client",
                "-connect",
                &endpoint,
                "-brief",
                "-no_ign_eof",
                flag,
            ],
            "3s",
        )?;
        if output.status.code() == Some(127) {
            return Err(io::Error::new(io::ErrorKind::NotFound, diagnostic(&output)));
        }
        Ok(String::from_utf8_lossy(&output.stderr).lines().any(|line| {
            line.strip_prefix("Protocol version: ")
                .is_some_and(|version| version.trim() == protocol)
        }))
    };

    let tls13 = match probe("-tls1_3", "TLSv1.3") {
        Ok(negotiated) => negotiated,
        Err(error) => {
            return report.check(
                CHECK,
                CheckStatus::Unavailable,
                format!("{endpoint}: {error}"),
            );
        }
    };
    if tls13 {
        return report.check(CHECK, CheckStatus::Completed, format!("{endpoint}: TLS 1.3 negotiated. Certificate trust and PQC profile were not evaluated."));
    }
    let tls12 = match probe("-tls1_2", "TLSv1.2") {
        Ok(negotiated) => negotiated,
        Err(error) => {
            return report.check(
                CHECK,
                CheckStatus::Unavailable,
                format!("{endpoint}: {error}"),
            );
        }
    };
    if tls12 {
        report.findings.push(Finding {
            id: format!("tls13-not-negotiated:{endpoint}"),
            kind: FindingKind::LegacyProtocol,
            advisory_step: 2,
            asset: endpoint.clone(),
            evidence: "TLS 1.2 negotiated; TLS 1.3 was not observed with this client and its default connection settings.".to_owned(),
            mitigation: "Verify the TLS 1.3 configuration with the service owner and the intended server name and trust settings. Enable an approved TLS 1.3 profile where supported and document any TLS 1.2 exception.",
        });
        return report.check(
            CHECK,
            CheckStatus::Completed,
            format!("{endpoint}: TLS 1.2 negotiated; TLS 1.3 was not observed."),
        );
    }
    report.check(CHECK, CheckStatus::Inconclusive, format!("{endpoint}: no TLS 1.3 or TLS 1.2 handshake observed. The listener may be absent or require SNI, client authentication, or a protocol upgrade."));
}

#[cfg(test)]
mod tests {
    use super::{apt_updates, dnf_updates, pacman_inventory};

    #[test]
    fn ubuntu_apt_reports_updates_to_installed_crypto_packages() {
        let output = "\
Inst libssl3t64:amd64 [3.5.4-1] (3.5.4-2 Debian:stable [amd64])
Inst openssl (3.5.4-2 Debian:stable [amd64])
Inst vim [9.1-1] (9.1-2 Debian:stable [amd64])
Conf libssl3t64:amd64 (3.5.4-2 Debian:stable [amd64])
Inst nginx [1.26.3-1]";

        assert_eq!(
            apt_updates(output).collect::<Vec<_>>(),
            [("libssl3t64:amd64", "3.5.4-2")]
        );
    }

    #[test]
    fn fedora_dnf_keeps_architecture_and_candidate_version() {
        let output = "\
Available upgrades
openssl-libs.x86_64   1:3.5.4-2.fc45   updates
openssl-libs.i686     1:3.5.4-2.fc45   updates
curl.x86_64           8.21.0-1.fc45    updates
gnutls.x86_64         3.8.11-1.fc45";

        assert_eq!(
            dnf_updates(output).collect::<Vec<_>>(),
            [
                ("openssl-libs.x86_64", "1:3.5.4-2.fc45"),
                ("openssl-libs.i686", "1:3.5.4-2.fc45")
            ]
        );
    }
    #[test]
    fn steamos_pacman_inventory_keeps_installed_versions() {
        let output = "openssh 10.6p1-1\nopenssl 4.0.3-1\nmesa 26.1-1\nnginx";
        assert_eq!(
            pacman_inventory(output).collect::<Vec<_>>(),
            [("openssh", "10.6p1-1"), ("openssl", "4.0.3-1")]
        );
    }
}
