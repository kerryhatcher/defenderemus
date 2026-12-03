use clap::Args;
use defenderemus_core::lan::{self, Scan};
use serde::Serialize;
use std::{
    fs::OpenOptions,
    io::{self, Write},
    net::Ipv4Addr,
    num::{NonZeroU16, NonZeroU32},
    path::{Path, PathBuf},
};

#[derive(Args)]
pub(super) struct LinkArgs {
    /// Active Ethernet interface, as shown by ip link.
    #[arg(long, value_name = "NAME")]
    pub(super) interface: String,

    /// Local IPv4 address to use when the interface has multiple addresses.
    #[arg(long, value_name = "IP")]
    pub(super) source: Option<Ipv4Addr>,

    /// Print the scan report as JSON.
    #[arg(long)]
    pub(super) json: bool,
}

#[derive(Args)]
pub(super) struct DiscoverArgs {
    #[command(flatten)]
    link: LinkArgs,

    /// Maximum peers allowed in the selected subnet (up to 65536).
    #[arg(long, default_value = "1024", value_parser = clap::value_parser!(u32).range(1..=65536))]
    max_hosts: u32,

    /// Per-peer ping deadline in seconds.
    #[arg(long, default_value = "1", value_parser = clap::value_parser!(u16).range(1..=10))]
    timeout_seconds: u16,
}

#[derive(Args)]
pub(super) struct CaptureArgs {
    #[command(flatten)]
    link: LinkArgs,

    /// Maximum capture duration in seconds.
    #[arg(long, default_value = "15", value_parser = clap::value_parser!(u16).range(1..=300))]
    seconds: u16,

    /// Stop after examining this many Ethernet frames.
    #[arg(long, default_value = "4096", value_parser = clap::value_parser!(u32).range(1..=65536))]
    max_packets: u32,

    /// Write observed local Ethernet/ARP/IPv4 headers to a new PCAP file.
    #[arg(long, value_name = "FILE")]
    pcap: Option<PathBuf>,
}

pub(super) fn discover(args: &DiscoverArgs, db: &Path, output: &mut impl Write) -> io::Result<()> {
    let lan = lan::connected(&args.link.interface, args.link.source)?;
    let scan = lan::discover(
        &lan,
        NonZeroU32::try_from(args.max_hosts).map_err(io::Error::other)?,
        NonZeroU16::try_from(args.timeout_seconds).map_err(io::Error::other)?,
    )?;
    let id = crate::storage::save_lan_scan(db, &scan)?;
    print(id, &scan, args.link.json, output)
}

pub(super) fn capture(args: CaptureArgs, db: &Path, output: &mut impl Write) -> io::Result<()> {
    let lan = lan::connected(&args.link.interface, args.link.source)?;
    let captured = lan::capture(
        &lan,
        NonZeroU16::try_from(args.seconds).map_err(io::Error::other)?,
        NonZeroU32::try_from(args.max_packets).map_err(io::Error::other)?,
    )?;
    let id = crate::storage::save_lan_scan(db, &captured.scan)?;
    if let Some(path) = args.pcap {
        save_pcap(&path, &captured.pcap).map_err(|error| {
            io::Error::other(format!(
                "LAN scan {id} was saved; could not export {}: {error}",
                path.display()
            ))
        })?;
    }
    print(id, &captured.scan, args.link.json, output)
}

fn save_pcap(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[derive(Serialize)]
struct SavedScan<'a> {
    scan_id: i64,
    #[serde(flatten)]
    scan: &'a Scan,
}

fn print(id: i64, scan: &Scan, json: bool, output: &mut impl Write) -> io::Result<()> {
    if json {
        return crate::write_json(output, &SavedScan { scan_id: id, scan });
    }
    writeln!(
        output,
        "Saved LAN scan {id} for {} on {}: {} hosts",
        scan.subnet,
        scan.interface.escape_debug(),
        scan.hosts.len()
    )?;
    if scan.method == "icmp_echo" {
        writeln!(
            output,
            "{} ping attempts, {} probe errors",
            scan.ping_attempts, scan.ping_failures
        )?;
    } else {
        writeln!(
            output,
            "{} captured frames, {} dropped by kernel{}",
            scan.frames_seen,
            scan.kernel_drops
                .map_or_else(|| "unknown".to_owned(), |drops| drops.to_string()),
            if scan.packet_limit_reached {
                " (packet limit reached)"
            } else {
                ""
            },
        )?;
    }
    for host in &scan.hosts {
        if host.echo_reply {
            writeln!(output, "{} — ICMP echo reply", host.ip)?;
        } else {
            writeln!(
                output,
                "{} — {} ARP, {} IPv4 frames; {}",
                host.ip,
                host.arp_frames,
                host.ipv4_frames,
                host.source_macs.join(", ")
            )?;
        }
    }
    Ok(())
}
