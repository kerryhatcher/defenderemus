use clap::Args;
use defenderemus_core::{
    investigation::{ids, ssh},
    lan::{self, identity, routing},
};
use rusqlite::OptionalExtension;
use serde::Serialize;
use std::{
    io::{self, Write},
    net::{IpAddr, Ipv4Addr},
    num::{NonZeroU16, NonZeroU32},
    path::{Path, PathBuf},
};

#[derive(Args)]
pub(super) struct IdentityArgs {
    #[command(flatten)]
    link: crate::lan::LinkArgs,

    /// Limit the report to this on-link IPv4 peer.
    target: Option<Ipv4Addr>,

    /// Wireshark-format manufacturer table (defaults to tshark -G manuf).
    #[arg(long, value_name = "FILE")]
    manuf: Option<PathBuf>,

    /// Existing p0f text log written with p0f -o.
    #[arg(long, value_name = "FILE")]
    p0f_log: Option<PathBuf>,
}

#[derive(Args)]
pub(super) struct SshArgs {
    /// Limit observations to this remote IPv4 or IPv6 address.
    #[arg(long)]
    source: Option<IpAddr>,

    /// Look back this many hours in the system journal.
    #[arg(long, default_value = "24", value_parser = clap::value_parser!(u32).range(1..=720))]
    hours: u32,

    /// Maximum number of recent OpenSSH journal entries to consider.
    #[arg(long, default_value = "5000", value_parser = clap::value_parser!(u32).range(1..=10_000))]
    limit: u32,

    /// Read current bans from this Fail2ban jail, for example sshd.
    #[arg(long)]
    fail2ban_jail: Option<String>,

    /// Write the review as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub(super) struct IdsArgs {
    /// Suricata EVE JSON file for the interval of interest.
    #[arg(value_name = "EVE_JSON")]
    log: PathBuf,

    /// Destination IPv4 or IPv6 address of the system under investigation.
    #[arg(long)]
    target: IpAddr,

    /// Limit alerts to this source address.
    #[arg(long)]
    source: Option<IpAddr>,

    /// Write the review as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub(super) struct TraceArgs {
    /// Numeric IPv4 destination.
    target: Ipv4Addr,

    /// Maximum IP hops to trace.
    #[arg(long, default_value = "8", value_parser = clap::value_parser!(u16).range(1..=30))]
    max_hops: u16,

    /// Write the trace as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub(super) struct RouteDiscoverArgs {
    /// Aligned RFC 1918 IPv4 subnet (/24 through /32).
    #[arg(value_name = "CIDR")]
    subnet: String,

    /// Initial IP time to live for each echo request.
    #[arg(long, default_value = "4", value_parser = clap::value_parser!(u16).range(1..=32))]
    ttl: u16,

    /// Per-address ping deadline in seconds.
    #[arg(long, default_value = "1", value_parser = clap::value_parser!(u16).range(1..=10))]
    timeout_seconds: u16,

    /// Write the reachability report as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct Saved<T> {
    report_id: i64,
    kind: String,
    report: T,
}

pub(super) fn identify(args: &IdentityArgs, db: &Path, output: &mut impl Write) -> io::Result<()> {
    let lan = lan::connected(&args.link.interface, args.link.source)?;
    let report = identity::identify(
        &lan,
        args.target,
        args.manuf.as_deref(),
        args.p0f_log.as_deref(),
    )?;
    let saved = store(db, report.scanned_at_unix_seconds, "lan_identity", report)?;
    if args.link.json {
        return crate::write_json(output, &saved);
    }
    writeln!(
        output,
        "Saved LAN identity report {} on {}.",
        saved.report_id,
        saved.report.interface.escape_debug()
    )?;
    writeln!(
        output,
        "MAC vendor lookup: {:?}. Peers with evidence: {}.",
        saved.report.vendor_status,
        saved.report.peers.len()
    )?;
    for (ip, peer) in &saved.report.peers {
        writeln!(output, "{ip}")?;
        for neighbor in &peer.neighbors {
            let vendor = neighbor.vendor.as_ref().map_or_else(
                || {
                    if neighbor.locally_administered == Some(true) {
                        "locally administered".to_owned()
                    } else {
                        "vendor unknown".to_owned()
                    }
                },
                |vendor| format!("{} (/{})", vendor.name.escape_debug(), vendor.prefix_bits),
            );
            writeln!(
                output,
                "  MAC {} [{}] {vendor}",
                neighbor.mac.as_deref().unwrap_or("unknown"),
                neighbor.state.join(", ").escape_debug()
            )?;
        }
        for clue in &peer.tcp_fingerprints {
            let params = clue.parameters.as_deref().unwrap_or("no modifiers");
            writeln!(
                output,
                "  p0f OS hint: {} ({}, {} observations, last {})",
                clue.os.escape_debug(),
                params.escape_debug(),
                clue.observations,
                clue.last_observed.escape_debug()
            )?;
        }
    }
    if args.p0f_log.is_none() {
        writeln!(
            output,
            "Supply --p0f-log to include passive OS fingerprints."
        )?;
    }
    Ok(())
}

pub(super) fn ssh(args: &SshArgs, db: &Path, output: &mut impl Write) -> io::Result<()> {
    let report = ssh::review(
        args.source,
        NonZeroU32::try_from(args.hours).map_err(io::Error::other)?,
        NonZeroU32::try_from(args.limit).map_err(io::Error::other)?,
        args.fail2ban_jail.as_deref(),
    )?;
    let saved = store(db, report.collected_at_unix_seconds, "ssh_review", report)?;
    if args.json {
        return crate::write_json(output, &saved);
    }
    writeln!(
        output,
        "Saved SSH review {}. Examined {} journal entries in the last {} hours.",
        saved.report_id, saved.report.journal_entries_read, saved.report.hours
    )?;
    for check in &saved.report.checks {
        writeln!(
            output,
            "{} ({:?}): {}",
            check.name,
            check.status,
            check.detail.escape_debug()
        )?;
    }
    for (ip, source) in &saved.report.sources {
        writeln!(
            output,
            "{ip}  failed={}  invalid-user={}  accepted={}{}",
            source.failed,
            source.invalid_user,
            source.accepted,
            if source.currently_banned == Some(true) {
                "  currently banned"
            } else {
                ""
            }
        )?;
    }
    Ok(())
}

pub(super) fn ids(args: &IdsArgs, db: &Path, output: &mut impl Write) -> io::Result<()> {
    let report = ids::review(&args.log, args.target, args.source)?;
    let saved = store(db, report.collected_at_unix_seconds, "ids_review", report)?;
    if args.json {
        return crate::write_json(output, &saved);
    }
    writeln!(
        output,
        "Saved IDS review {}. {} matching alerts from {} records ({} unparsed).",
        saved.report_id,
        saved.report.alerts.len(),
        saved.report.records_read,
        saved.report.unparsed_records
    )?;
    for alert in &saved.report.alerts {
        writeln!(
            output,
            "{}  {} -> {}  rule {}  {}",
            alert.timestamp.escape_debug(),
            alert.source,
            alert.target_port.map_or_else(
                || saved.report.target.to_string(),
                |port| std::net::SocketAddr::new(saved.report.target, port).to_string()
            ),
            alert.signature_id,
            alert.signature.escape_debug()
        )?;
    }
    Ok(())
}

pub(super) fn trace(args: &TraceArgs, db: &Path, output: &mut impl Write) -> io::Result<()> {
    let report = routing::trace(
        args.target,
        NonZeroU16::try_from(args.max_hops).map_err(io::Error::other)?,
    )?;
    let saved = store(db, report.collected_at_unix_seconds, "route_trace", report)?;
    if args.json {
        return crate::write_json(output, &saved);
    }
    let report = saved.report;
    writeln!(
        output,
        "Saved route trace {} for {} ({:?}).",
        saved.report_id, report.target, report.status
    )?;
    for route in report.routes {
        write!(output, "Route: {}", route.dst.escape_debug())?;
        if let Some(gateway) = route.gateway {
            write!(output, " via {gateway}")?;
        }
        if let Some(device) = route.device {
            write!(output, " dev {}", device.escape_debug())?;
        }
        if let Some(source) = route.preferred_source {
            write!(output, " src {source}")?;
        }
        writeln!(output)?;
    }
    for line in report.trace.lines() {
        writeln!(output, "{}", line.escape_debug())?;
    }
    if let Some(diagnostic) = report.diagnostic {
        writeln!(output, "{}", diagnostic.escape_debug())?;
    }
    Ok(())
}

pub(super) fn route_discover(
    args: &RouteDiscoverArgs,
    db: &Path,
    output: &mut impl Write,
) -> io::Result<()> {
    let report = routing::discover(
        &args.subnet,
        NonZeroU16::try_from(args.ttl).map_err(io::Error::other)?,
        NonZeroU16::try_from(args.timeout_seconds).map_err(io::Error::other)?,
    )?;
    let saved = store(
        db,
        report.collected_at_unix_seconds,
        "route_discover",
        report,
    )?;
    if args.json {
        return crate::write_json(output, &saved);
    }
    let report = saved.report;
    writeln!(
        output,
        "Saved reachability report {} for {} with TTL {}. {} echo replies from {} attempts ({} probe errors).",
        saved.report_id,
        report.subnet,
        report.ttl,
        report.echo_replies.len(),
        report.attempts,
        report.failures
    )?;
    for ip in report.echo_replies {
        writeln!(output, "{ip}")?;
    }
    Ok(())
}

fn store<T: Serialize>(db: &Path, time: u64, kind: &str, report: T) -> io::Result<Saved<T>> {
    Ok(Saved {
        report_id: crate::storage::save_investigation(db, time, kind, &report)?,
        kind: kind.to_owned(),
        report,
    })
}

pub(super) fn show(path: &Path, id: Option<i64>, output: &mut impl Write) -> io::Result<()> {
    let db = crate::history::open(path)?;
    let version: u32 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(io::Error::other)?;
    if version < 5 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no investigation reports saved",
        ));
    }
    let query = if id.is_some() {
        "SELECT id, kind, report_json FROM investigation_reports WHERE id = ?1"
    } else {
        "SELECT id, kind, report_json FROM investigation_reports WHERE ?1 IS NULL ORDER BY id DESC LIMIT 1"
    };
    let result = db
        .query_row(query, [id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .optional()
        .map_err(io::Error::other)?;
    let (report_id, kind, report) = result
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "investigation report not found"))?;
    crate::write_json(
        output,
        &Saved {
            report_id,
            kind,
            report: serde_json::from_str::<serde_json::Value>(&report)?,
        },
    )
}
