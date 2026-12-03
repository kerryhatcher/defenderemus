use clap::{Args, ValueEnum};
use defenderemus_core::lan::{
    self,
    crypto::{self, CryptoReport, Protocol},
};
use serde::Serialize;
use std::{
    io::{self, Write},
    net::SocketAddrV4,
    path::Path,
};

#[derive(Clone, Copy, ValueEnum)]
enum Mode {
    Tls,
    Ssh,
}

#[derive(Args)]
pub(super) struct CryptoArgs {
    #[command(flatten)]
    link: crate::lan::LinkArgs,

    /// Target IPv4 address and TCP port on the selected LAN.
    target: SocketAddrV4,

    /// Protocol expected on this port. HTTPS uses TLS.
    #[arg(long, value_enum)]
    protocol: Mode,

    /// TLS server name for a named virtual host.
    #[arg(long)]
    server_name: Option<String>,
}

#[derive(Serialize)]
struct SavedCrypto<'a> {
    scan_id: i64,
    #[serde(flatten)]
    report: &'a CryptoReport,
}

pub(super) fn run(args: &CryptoArgs, db: &Path, output: &mut impl Write) -> io::Result<()> {
    let lan = lan::connected(&args.link.interface, args.link.source)?;
    let protocol = match args.protocol {
        Mode::Tls => Protocol::Tls,
        Mode::Ssh => Protocol::Ssh,
    };
    let report = crypto::audit(&lan, args.target, protocol, args.server_name.as_deref())?;
    let id = crate::storage::save_lan_report(
        db,
        report.scanned_at_unix_seconds,
        protocol.method(),
        &report.interface,
        &report.subnet,
        &report,
    )?;
    if args.link.json {
        return crate::write_json(
            output,
            &SavedCrypto {
                scan_id: id,
                report: &report,
            },
        );
    }
    print(id, &report, output)
}

fn print(id: i64, report: &CryptoReport, output: &mut impl Write) -> io::Result<()> {
    writeln!(
        output,
        "Saved LAN crypto scan {id} for {} ({:?}, {:?}) against {}",
        report.endpoint, report.protocol, report.status, report.advisory,
    )?;
    if let Some(offer) = &report.ssh_offer {
        if let Some(version) = &offer.remote_version {
            writeln!(output, "SSH server: {}", version.escape_debug())?;
        }
        for (field, values) in &offer.proposals {
            writeln!(output, "{field}: {}", values.join(", ").escape_debug())?;
        }
    }
    for probe in &report.tls_probes {
        if let Some(cipher) = &probe.cipher {
            writeln!(
                output,
                "{}: {}{}",
                probe.label,
                cipher.escape_debug(),
                probe
                    .key_exchange
                    .as_ref()
                    .map_or_else(String::new, |group| format!(" / {}", group.escape_debug())),
            )?;
        } else {
            writeln!(output, "{}: {}", probe.label, probe.status)?;
        }
    }
    for finding in &report.findings {
        writeln!(
            output,
            "{} (action {}): {}\n  Mitigation: {}",
            finding.rule,
            finding.advisory_action,
            finding.evidence.escape_debug(),
            finding.mitigation,
        )?;
    }
    for note in &report.notes {
        writeln!(output, "Coverage: {note}")?;
    }
    Ok(())
}
