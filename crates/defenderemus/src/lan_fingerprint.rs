use clap::Args;
use defenderemus_core::lan::{
    self,
    fingerprint::{self, Clue, FingerprintReport, HttpInfo, Options, Reply, Service, ports},
};
use serde::Serialize;
use std::{
    io::{self, Write},
    net::Ipv4Addr,
    path::Path,
    time::Duration,
};

/// A parsed `--ports` value. The wrapper keeps clap from splitting the list.
#[derive(Clone)]
struct PortList(Vec<u16>);

fn port_list(text: &str) -> Result<PortList, String> {
    ports::parse(text).map(PortList)
}

#[derive(Args)]
pub(super) struct FingerprintArgs {
    #[command(flatten)]
    link: crate::lan::LinkArgs,

    /// Target IPv4 address on the selected LAN.
    target: Ipv4Addr,

    /// TCP ports to scan, such as 22,80,8000-8100. Replaces the default list.
    #[arg(long, value_name = "LIST", value_parser = port_list, conflicts_with = "all_ports")]
    ports: Option<PortList>,

    /// Scan every TCP port from 1 to 65535.
    #[arg(long)]
    all_ports: bool,

    /// Deadline for each connection attempt in milliseconds.
    #[arg(long, default_value = "1000", value_parser = clap::value_parser!(u64).range(100..=10_000))]
    timeout_ms: u64,
}

#[derive(Serialize)]
struct Saved<'a> {
    scan_id: i64,
    #[serde(flatten)]
    report: &'a FingerprintReport,
}

pub(super) fn run(args: &FingerprintArgs, db: &Path, output: &mut impl Write) -> io::Result<()> {
    let lan = lan::connected(&args.link.interface, args.link.source)?;
    let ports = match &args.ports {
        Some(list) => list.0.clone(),
        None if args.all_ports => (1..=u16::MAX).collect(),
        None => ports::DEFAULT_TCP.to_vec(),
    };
    let options = Options {
        ports,
        timeout: Duration::from_millis(args.timeout_ms),
    };
    let report = fingerprint::fingerprint(&lan, args.target, &options)?;
    let id = crate::storage::save_lan_report(
        db,
        report.scanned_at_unix_seconds,
        "fingerprint",
        &report.interface,
        &report.subnet,
        &report,
    )?;
    if args.link.json {
        return crate::write_json(
            output,
            &Saved {
                scan_id: id,
                report: &report,
            },
        );
    }
    print(id, &report, output)
}

fn print(id: i64, report: &FingerprintReport, output: &mut impl Write) -> io::Result<()> {
    let identity = &report.identity;
    writeln!(
        output,
        "Saved LAN fingerprint {id} ({:?})\n{} — {} ({} confidence)",
        report.status,
        report.target,
        identity.description.escape_debug(),
        format!("{:?}", identity.confidence).to_lowercase(),
    )?;
    if let Some(name) = &identity.name {
        writeln!(output, "  Name: {}", name.escape_debug())?;
    }
    if let Some(mac) = &report.mac
        && let Some(address) = &mac.mac
    {
        let origin = match (&mac.vendor, mac.locally_administered) {
            (Some(vendor), _) => vendor.name.escape_debug().to_string(),
            (None, Some(true)) => "locally administered".to_owned(),
            (None, _) => "unknown vendor".to_owned(),
        };
        writeln!(output, "  MAC: {} ({origin})", address.escape_debug())?;
    }
    clues("Evidence", &identity.evidence, output)?;
    clues("Conflicting evidence", &identity.conflicts, output)?;

    writeln!(
        output,
        "Open TCP ports: {} ({} closed, {} without a reply)",
        report.services.len(),
        report.closed,
        report.no_reply.len(),
    )?;
    for service in &report.services {
        let detail = describe(service);
        writeln!(
            output,
            "  {:<6}{:<14}{}",
            service.port,
            service.label.unwrap_or("unknown"),
            detail.escape_debug(),
        )?;
    }
    udp(report, output)?;

    if !report.findings.is_empty() {
        writeln!(output, "Findings")?;
    }
    for finding in &report.findings {
        writeln!(
            output,
            "  {} ({}) {}/tcp: {}\n    Mitigation: {}",
            finding.rule,
            format!("{:?}", finding.severity).to_lowercase(),
            finding.port,
            finding.evidence.escape_debug(),
            finding.mitigation,
        )?;
    }
    for note in &report.notes {
        writeln!(output, "Coverage: {}", note.escape_debug())?;
    }
    for service in &report.services {
        let protocol = match &service.reply {
            Reply::Tls { .. } => "tls",
            Reply::Banner(text) if text.starts_with("SSH-") => "ssh",
            _ => continue,
        };
        writeln!(
            output,
            "Next: defenderemus lan-crypto --interface {} --protocol {protocol} {}:{}",
            report.interface.escape_debug(),
            report.target,
            service.port,
        )?;
    }
    Ok(())
}

fn clues(title: &str, clues: &[Clue], output: &mut impl Write) -> io::Result<()> {
    if clues.is_empty() {
        return Ok(());
    }
    writeln!(output, "{title}")?;
    for clue in clues {
        writeln!(
            output,
            "  {:<12}{}",
            // Formatting the iterator directly would ignore the column width.
            clue.source.escape_debug().to_string(),
            clue.detail.escape_debug()
        )?;
    }
    Ok(())
}

fn udp(report: &FingerprintReport, output: &mut impl Write) -> io::Result<()> {
    let udp = &report.udp;
    if !udp.netbios_names.is_empty() {
        let names = udp.netbios_names.join(", ");
        writeln!(output, "NetBIOS names: {}", names.escape_debug())?;
    }
    if !udp.mdns_services.is_empty() {
        let services = udp.mdns_services.join(", ");
        writeln!(output, "mDNS services: {}", services.escape_debug())?;
    }
    if let Some(ssdp) = &udp.ssdp {
        let fields: Vec<_> = [
            &ssdp.friendly_name,
            &ssdp.manufacturer,
            &ssdp.model,
            &ssdp.server,
        ]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .collect();
        writeln!(output, "SSDP device: {}", fields.join(", ").escape_debug())?;
    }
    if let Some(number) = udp.snmp_enterprise {
        writeln!(output, "SNMP enterprise number: {number}")?;
    }
    Ok(())
}

fn page(http: &HttpInfo) -> String {
    let mut parts = vec![format!("HTTP {}", http.status)];
    for (label, value) in [
        ("server", &http.server),
        ("title", &http.title),
        ("realm", &http.realm),
        ("redirects to", &http.location),
    ] {
        if let Some(value) = value {
            parts.push(format!("{label} {value}"));
        }
    }
    parts.join("; ")
}

fn describe(service: &Service) -> String {
    match &service.reply {
        Reply::None => service
            .error
            .as_ref()
            .map_or_else(String::new, |error| format!("query failed: {error}")),
        Reply::Banner(text) => text.clone(),
        Reply::Http(http) => page(http),
        Reply::Tls { tls, http } => {
            let subject = tls.subject.as_deref().unwrap_or("no readable certificate");
            let mut text = format!("TLS; {subject}");
            if let Some(http) = http {
                text.push_str("; ");
                text.push_str(&page(http));
            }
            text
        }
        Reply::Smb(smb) => {
            let mut parts = Vec::new();
            if let Some(dialect) = smb.dialect {
                parts.push(format!("SMB {}.{}", dialect >> 8, (dialect >> 4) & 0xf));
            }
            if let Some(required) = smb.signing_required {
                parts.push(format!(
                    "signing {}",
                    if required { "required" } else { "not required" }
                ));
            }
            if let Some(accepted) = smb.smb1 {
                parts.push(format!(
                    "SMBv1 {}",
                    if accepted { "accepted" } else { "refused" }
                ));
            }
            parts.join("; ")
        }
        Reply::Rdp(rdp) => match rdp.nla_required {
            Some(true) => "Network Level Authentication required".to_owned(),
            Some(false) => "Network Level Authentication not required".to_owned(),
            None => "Remote Desktop".to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use defenderemus_core::{
        CheckStatus,
        lan::fingerprint::{Confidence, Identity, Platform, Strength, UdpInfo},
    };

    #[test]
    fn text_output_escapes_remote_strings() -> io::Result<()> {
        let report = FingerprintReport {
            scanned_at_unix_seconds: 0,
            interface: "lan0".into(),
            subnet: "192.0.2.0/24".into(),
            target: Ipv4Addr::new(192, 0, 2, 10),
            status: CheckStatus::Completed,
            mac: None,
            identity: Identity {
                platform: Platform::Unknown,
                description: "Unknown\x1b[2J".into(),
                name: Some("name\x1b[2J".into()),
                confidence: Confidence::Unknown,
                evidence: vec![Clue {
                    platform: Platform::Windows,
                    strength: Strength::Direct,
                    source: "445/tcp".into(),
                    detail: "SMB\x1b[2J".into(),
                }],
                conflicts: Vec::new(),
            },
            services: vec![Service {
                port: 22,
                label: Some("ssh"),
                reply: Reply::Banner("SSH-2.0-x\x1b[2J".into()),
                error: None,
            }],
            udp: UdpInfo {
                mdns_services: vec!["_x\x1b[2J".into()],
                ..UdpInfo::default()
            },
            closed: 3,
            no_reply: Vec::new(),
            findings: Vec::new(),
            notes: Vec::new(),
        };
        let mut output = Vec::new();
        print(7, &report, &mut output)?;
        let text = String::from_utf8_lossy(&output);
        assert!(!text.contains('\x1b'), "{text:?}");
        assert!(text.contains("SSH-2.0-x"));
        assert!(text.contains("_x"));
        assert!(text.contains("  445/tcp     SMB"), "{text}");
        assert!(text.contains("lan-crypto"));
        Ok(())
    }
}
