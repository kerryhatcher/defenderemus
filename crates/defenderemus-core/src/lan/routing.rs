//! Bounded tracing and IPv4 reachability checks using the system routing table.

use super::{Ping, Route, ip_json, mask, ping_targets};
use crate::{CheckStatus, investigation::now, linux};
use serde::Serialize;
use std::{io, net::Ipv4Addr, num::NonZeroU16};

#[derive(Debug, Serialize)]
pub struct TraceReport {
    pub collected_at_unix_seconds: u64,
    pub target: Ipv4Addr,
    pub max_hops: u16,
    pub routes: Vec<Route>,
    pub status: CheckStatus,
    pub destination_replied: bool,
    pub trace: String,
    pub diagnostic: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ReachabilityReport {
    pub collected_at_unix_seconds: u64,
    pub subnet: String,
    pub ttl: u16,
    pub timeout_seconds: u16,
    pub attempts: usize,
    pub failures: usize,
    pub echo_replies: Vec<Ipv4Addr>,
}

/// Show the kernel route and record a bounded numeric UDP trace.
///
/// # Errors
/// Returns an error for invalid targets or when the routing table cannot be read.
pub fn trace(target: Ipv4Addr, max_hops: NonZeroU16) -> io::Result<TraceReport> {
    let max_hops = max_hops.get();
    if max_hops > 30 || target.is_unspecified() || target.is_multicast() || target.is_broadcast() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "select a unicast IPv4 target and at most 30 hops",
        ));
    }
    let target_text = target.to_string();
    let routes = ip_json(&["-j", "-4", "route", "get", "fibmatch", &target_text])?;
    let mut report = TraceReport {
        collected_at_unix_seconds: now()?,
        target,
        max_hops,
        routes,
        status: CheckStatus::Unavailable,
        destination_replied: false,
        trace: String::new(),
        diagnostic: None,
    };
    match linux::run(
        "/usr/bin/tracepath",
        &["-4", "-n", "-m", &max_hops.to_string(), "--", &target_text],
        "20s",
    ) {
        Ok(output) => {
            report.trace = String::from_utf8_lossy(&output.stdout).into_owned();
            report.destination_replied = destination_replied(&report.trace, &target_text);
            report.status = match output.status.code() {
                Some(0) if report.destination_replied => CheckStatus::Completed,
                Some(126 | 127) => CheckStatus::Unavailable,
                _ => CheckStatus::Inconclusive,
            };
            if !output.status.success() || !output.stderr.is_empty() {
                report.diagnostic = Some(linux::diagnostic(&output));
            }
        }
        Err(error) => report.diagnostic = Some(error.to_string()),
    }
    Ok(report)
}

fn destination_replied(trace: &str, target: &str) -> bool {
    trace.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next().is_some_and(|hop| hop.ends_with(':'))
            && words.next() == Some(target)
            && words.any(|word| word == "reached")
    })
}

/// Test an explicitly selected RFC 1918 IPv4 range using one ICMP echo per address.
///
/// # Errors
/// Returns an error for unsupported or misaligned CIDRs or when ping cannot run.
pub fn discover(
    subnet: &str,
    ttl: NonZeroU16,
    timeout: NonZeroU16,
) -> io::Result<ReachabilityReport> {
    let collected_at_unix_seconds = now()?;
    let targets = private_targets(subnet)?;
    let ttl = ttl.get();
    let timeout_seconds = timeout.get();
    if ttl > 32 || timeout_seconds > 10 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reachability requires at most 32 hops and a timeout of at most 10 seconds",
        ));
    }
    let mut report = ReachabilityReport {
        collected_at_unix_seconds,
        subnet: subnet.to_owned(),
        ttl,
        timeout_seconds,
        attempts: 0,
        failures: 0,
        echo_replies: Vec::new(),
    };
    ping_targets(
        &targets,
        timeout,
        &["-t", &ttl.to_string()],
        |address, result| {
            report.attempts += 1;
            match result {
                Ping::Reply => report.echo_replies.push(address),
                Ping::Failed => report.failures += 1,
                Ping::NoReply => {}
            }
        },
    )?;
    report.echo_replies.sort_unstable();
    Ok(report)
}

fn private_targets(cidr: &str) -> io::Result<Vec<Ipv4Addr>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "select an aligned RFC 1918 IPv4 CIDR from /24 through /32",
        )
    };
    let (network, prefix) = cidr.split_once('/').ok_or_else(invalid)?;
    let network = network.parse::<Ipv4Addr>().map_err(|_| invalid())?;
    let prefix = prefix.parse::<u8>().map_err(|_| invalid())?;
    if !network.is_private() || !(24..=32).contains(&prefix) {
        return Err(invalid());
    }
    let first = u32::from(network);
    let host_mask = !mask(prefix);
    if first & host_mask != 0 {
        return Err(invalid());
    }
    let last = first | host_mask;
    let range = if prefix < 31 {
        first + 1..=last - 1
    } else {
        first..=last
    };
    Ok(range.map(Ipv4Addr::from).collect())
}

#[cfg(test)]
mod tests {
    use super::{destination_replied, private_targets};

    #[test]
    fn restricts_reachability_to_small_aligned_private_ranges() -> std::io::Result<()> {
        assert!(private_targets("172.26.38.2/24").is_err());
        assert!(private_targets("172.26.38.0/23").is_err());
        assert!(private_targets("172.32.0.0/24").is_err());
        let peers = private_targets("172.26.38.0/24")?;
        assert_eq!(peers.len(), 254);
        assert_eq!(peers[0].octets(), [172, 26, 38, 1]);
        assert_eq!(peers[253].octets(), [172, 26, 38, 254]);
        assert_eq!(private_targets("172.26.38.2/31")?.len(), 2);
        assert_eq!(private_targets("172.26.38.2/32")?.len(), 1);
        Ok(())
    }

    #[test]
    fn distinguishes_gateway_reply_from_target_reply() {
        let trace = " 1: 192.168.1.1 0.1ms reached\n Resume: pmtu 1500\n";
        assert!(!destination_replied(trace, "172.26.38.2"));
        let trace = " 1: 192.168.1.1 0.1ms\n 2: 172.26.38.2 0.6ms reached\n";
        assert!(destination_replied(trace, "172.26.38.2"));
    }
}
