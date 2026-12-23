//! Read-only discovery of hosts on directly attached Linux Ethernet networks.

mod capture;
pub mod crypto;
pub mod fingerprint;
pub mod identity;
pub mod routing;
pub use capture::{Capture, capture};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::BTreeMap,
    io,
    net::Ipv4Addr,
    num::{NonZeroU16, NonZeroU32},
    process::{Command, Stdio},
    sync::atomic::{AtomicU32, Ordering},
    time::SystemTime,
};

/// Ethernet interface and connected IPv4 subnet selected by the operating system.
#[derive(Debug)]
pub struct Lan {
    interface: String,
    source: Ipv4Addr,
    network: Ipv4Addr,
    prefix: u8,
    local_addresses: Vec<Ipv4Addr>,
}

impl Lan {
    /// The connected subnet in CIDR notation.
    #[must_use]
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.network, self.prefix)
    }

    /// Name of the selected Ethernet interface.
    #[must_use]
    pub fn interface_name(&self) -> &str {
        &self.interface
    }

    /// Local IPv4 source address selected for this interface.
    #[must_use]
    pub fn source_address(&self) -> Ipv4Addr {
        self.source
    }

    /// Validate that `target` is directly reachable on this interface.
    ///
    /// # Errors
    ///
    /// Returns an error when the target is outside the selected subnet or has
    /// no direct route on the interface.
    pub fn validate_peer(&self, target: Ipv4Addr) -> io::Result<()> {
        self.check_peer_route(target)
    }

    fn bounds(&self) -> (u32, u32) {
        let network = u32::from(self.network);
        let broadcast = network | !mask(self.prefix);
        if self.prefix < 31 {
            (network + 1, broadcast - 1)
        } else {
            // Point-to-point /31 links can use both addresses.
            (network, broadcast)
        }
    }

    fn is_peer(&self, address: Ipv4Addr) -> bool {
        let (first, last) = self.bounds();
        (first..=last).contains(&u32::from(address))
            && !address.is_unspecified()
            && !address.is_multicast()
            && !address.is_broadcast()
            && !self.local_addresses.contains(&address)
    }

    fn check_peer_route(&self, target: Ipv4Addr) -> io::Result<()> {
        if target == self.source {
            return Ok(());
        }
        if !self.is_peer(target) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{target} is outside the selected peer scope {}",
                    self.cidr()
                ),
            ));
        }
        let routes: Vec<Route> = ip_json(&[
            "-j",
            "-4",
            "route",
            "get",
            &target.to_string(),
            "from",
            &self.source.to_string(),
        ])?;
        if routes.iter().any(|route| {
            route.device.as_deref() == Some(self.interface.as_str()) && route.gateway.is_none()
        }) {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "{target} has no direct route on {}",
                self.interface
            )))
        }
    }

    fn report(&self, method: &'static str) -> io::Result<Scan> {
        Ok(Scan {
            method,
            scanned_at_unix_seconds: SystemTime::UNIX_EPOCH
                .elapsed()
                .map_err(io::Error::other)?
                .as_secs(),
            interface: self.interface.clone(),
            source: self.source,
            subnet: self.cidr(),
            hosts: Vec::new(),
            ping_attempts: 0,
            ping_failures: 0,
            frames_seen: 0,
            packet_limit_reached: false,
            kernel_drops: None,
        })
    }
}

/// Local observations from one discovery run.
#[derive(Debug, Serialize)]
pub struct Scan {
    pub method: &'static str,
    pub scanned_at_unix_seconds: u64,
    pub interface: String,
    pub source: Ipv4Addr,
    pub subnet: String,
    pub hosts: Vec<Host>,
    pub ping_attempts: u32,
    pub ping_failures: u32,
    pub frames_seen: u32,
    pub packet_limit_reached: bool,
    pub kernel_drops: Option<u64>,
}

/// Evidence for a peer's activity. A passive observation does not test ICMP.
#[derive(Debug, Serialize)]
pub struct Host {
    pub ip: Ipv4Addr,
    pub echo_reply: bool,
    pub arp_frames: u32,
    pub ipv4_frames: u32,
    pub source_macs: Vec<String>,
}

impl Host {
    fn new(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            echo_reply: false,
            arp_frames: 0,
            ipv4_frames: 0,
            source_macs: Vec::new(),
        }
    }
}

#[derive(Deserialize)]
struct Interface {
    ifname: String,
    link_type: Option<String>,
    flags: Vec<String>,
    #[serde(default)]
    addr_info: Vec<Address>,
}

#[derive(Deserialize)]
struct Address {
    local: Ipv4Addr,
    prefixlen: u8,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Route {
    pub dst: String,
    pub gateway: Option<Ipv4Addr>,
    #[serde(rename(deserialize = "dev"))]
    pub device: Option<String>,
    #[serde(rename(deserialize = "prefsrc"))]
    pub preferred_source: Option<Ipv4Addr>,
}

fn ip_json<T: DeserializeOwned>(args: &[&str]) -> io::Result<T> {
    let output = crate::linux::run("/usr/bin/ip", args, "5s")?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "ip: {}",
            crate::linux::diagnostic(&output)
        )));
    }
    serde_json::from_slice(&output.stdout).map_err(io::Error::other)
}

fn mask(prefix: u8) -> u32 {
    u32::MAX << (32 - prefix)
}

fn select(interfaces: &[Interface], interface: &str, source: Option<Ipv4Addr>) -> io::Result<Lan> {
    let link = interfaces
        .iter()
        .find(|link| {
            link.ifname == interface
                && link.link_type.as_deref() == Some("ether")
                && interface.parse::<Ipv4Addr>().is_err()
                && link.flags.iter().any(|flag| flag == "UP")
                && !link
                    .flags
                    .iter()
                    .any(|flag| matches!(flag.as_str(), "LOOPBACK" | "POINTOPOINT"))
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "choose an active Ethernet interface",
            )
        })?;
    let mut addresses = link
        .addr_info
        .iter()
        .filter(|address| source.is_none_or(|ip| address.local == ip));
    let address = addresses.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the interface has no matching IPv4 address",
        )
    })?;
    if addresses.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the interface has multiple IPv4 addresses; pass --source",
        ));
    }
    if !(1..=32).contains(&address.prefixlen)
        || address.local.is_multicast()
        || address.local.is_unspecified()
        || address.local.is_broadcast()
        || address.local.is_loopback()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the interface has no usable unicast IPv4 subnet",
        ));
    }
    Ok(Lan {
        interface: link.ifname.clone(),
        source: address.local,
        network: Ipv4Addr::from(u32::from(address.local) & mask(address.prefixlen)),
        prefix: address.prefixlen,
        local_addresses: interfaces
            .iter()
            .flat_map(|item| item.addr_info.iter().map(|address| address.local))
            .collect(),
    })
}

/// Select an active Ethernet interface and one of its configured IPv4 addresses.
///
/// # Errors
///
/// Returns an error for non-Linux hosts, unavailable interface data or an
/// interface without a unique matching IPv4 address.
pub fn connected(interface: &str, source: Option<Ipv4Addr>) -> io::Result<Lan> {
    if !cfg!(target_os = "linux") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "LAN discovery requires Linux",
        ));
    }
    let interfaces: Vec<Interface> = ip_json(&["-j", "-d", "-4", "address", "show"])?;
    select(&interfaces, interface, source)
}

#[derive(Clone, Copy, Debug)]
enum Ping {
    Reply,
    NoReply,
    Failed,
}

fn ping(address: Ipv4Addr, seconds: &str, routing_args: &[&str]) -> io::Result<Ping> {
    let status = Command::new("/usr/bin/ping")
        .args(["-4", "-n", "-c", "1", "-w", seconds])
        .args(routing_args)
        .args(["--", &address.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(match status.code() {
        Some(0) => Ping::Reply,
        Some(1) => Ping::NoReply,
        _ => Ping::Failed,
    })
}

fn add_result(report: &mut Scan, address: Ipv4Addr, result: Ping) {
    report.ping_attempts += 1;
    match result {
        Ping::Reply => {
            let mut host = Host::new(address);
            host.echo_reply = true;
            report.hosts.push(host);
        }
        Ping::Failed => report.ping_failures += 1,
        Ping::NoReply => {}
    }
}

fn targets(lan: &Lan, max_hosts: NonZeroU32) -> io::Result<Vec<Ipv4Addr>> {
    let (first, last) = lan.bounds();
    let local = lan
        .local_addresses
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    let local_count = local
        .iter()
        .filter(|address| (first..=last).contains(&u32::from(**address)))
        .count();
    let target_count = u64::from(last - first) + 1 - local_count as u64;
    if target_count > u64::from(max_hosts.get().min(65_536)) {
        return Err(io::Error::other(format!(
            "{} has {target_count} peer addresses, above the scan limit",
            lan.cidr()
        )));
    }
    Ok((first..=last)
        .map(Ipv4Addr::from)
        .filter(|address| lan.is_peer(*address))
        .collect())
}

/// Send one ICMP echo request per peer address on the directly connected subnet.
///
/// # Errors
///
/// Returns an error if the connected route is missing, the subnet exceeds
/// the target limit or the probe program cannot run.
pub fn discover(lan: &Lan, max_hosts: NonZeroU32, timeout: NonZeroU16) -> io::Result<Scan> {
    let mut report = lan.report("icmp_echo")?;
    let targets = targets(lan, max_hosts)?;
    if targets.is_empty() {
        return Ok(report);
    }
    let routes: Vec<Route> = ip_json(&[
        "-j",
        "-4",
        "route",
        "show",
        "scope",
        "link",
        "dev",
        &lan.interface,
    ])?;
    let subnet = lan.cidr();
    let on_link = routes.iter().any(|route| {
        route.gateway.is_none()
            && (route.dst == subnet || (lan.prefix == 32 && route.dst == lan.source.to_string()))
    });
    if !on_link {
        return Err(io::Error::other(format!(
            "no directly connected route for {subnet} on {}",
            lan.interface
        )));
    }

    let source = lan.source.to_string();
    let routing_args = ["-r", "-I", &lan.interface, "-I", &source];
    ping_targets(&targets, timeout, &routing_args, |address, result| {
        add_result(&mut report, address, result);
    })?;
    report.hosts.sort_unstable_by_key(|host| host.ip);
    Ok(report)
}

fn ping_targets(
    targets: &[Ipv4Addr],
    timeout: NonZeroU16,
    routing_args: &[&str],
    mut on_result: impl FnMut(Ipv4Addr, Ping),
) -> io::Result<()> {
    let Some(&first) = targets.first() else {
        return Ok(());
    };
    let seconds = timeout.get().min(10).to_string();
    // Check the first target synchronously before launching worker processes.
    let first_result = ping(first, &seconds, routing_args)?;
    if matches!(first_result, Ping::Failed) {
        return Err(io::Error::other(
            "ping failed on the first target; check ICMP permissions and routing",
        ));
    }
    on_result(first, first_result);

    let next = AtomicU32::new(1);
    std::thread::scope(|threads| -> io::Result<()> {
        let mut workers = Vec::new();
        for _ in 0..targets.len().saturating_sub(1).min(16) {
            workers.push(std::thread::Builder::new().spawn_scoped(threads, || {
                let mut results = Vec::new();
                while let Some(address) = targets.get(next.fetch_add(1, Ordering::Relaxed) as usize)
                {
                    results.push((
                        *address,
                        ping(*address, &seconds, routing_args).unwrap_or(Ping::Failed),
                    ));
                }
                results
            })?);
        }
        for worker in workers {
            let results = worker
                .join()
                .map_err(|_| io::Error::other("ICMP probe worker failed"))?;
            for (address, result) in results {
                on_result(address, result);
            }
        }
        Ok(())
    })
}

fn passive_host(hosts: &mut BTreeMap<Ipv4Addr, Host>, ip: Ipv4Addr, mac: [u8; 6], arp: bool) {
    let host = hosts.entry(ip).or_insert_with(|| Host::new(ip));
    if arp {
        host.arp_frames += 1;
    } else {
        host.ipv4_frames += 1;
    }
    let mac = mac.map(|value| format!("{value:02x}")).join(":");
    if !host.source_macs.contains(&mac) {
        host.source_macs.push(mac);
        host.source_macs.sort_unstable();
    }
}

#[cfg(test)]
mod tests {
    use super::{Interface, select, targets};
    use std::net::Ipv4Addr;

    #[test]
    fn selects_only_local_ethernet_and_excludes_own_and_reserved_addresses()
    -> Result<(), Box<dyn std::error::Error>> {
        let links: Vec<Interface> = serde_json::from_str(
            r#"[
            {"ifname":"lan0","link_type":"ether","flags":["UP"],"addr_info":[
              {"local":"192.168.50.3","prefixlen":29},{"local":"192.168.50.4","prefixlen":29}]},
            {"ifname":"tun0","link_type":"none","flags":["UP","POINTOPOINT"],"addr_info":[
              {"local":"100.64.0.1","prefixlen":24}]}
        ]"#,
        )?;
        assert!(select(&links, "lan0", None).is_err());
        assert!(select(&links, "tun0", None).is_err());
        let lan = select(&links, "lan0", Some(Ipv4Addr::new(192, 168, 50, 3)))?;
        assert_eq!(lan.cidr(), "192.168.50.0/29");
        for octet in [0, 3, 4, 7, 8] {
            assert!(!lan.is_peer(Ipv4Addr::new(192, 168, 50, octet)));
        }
        assert!(lan.is_peer(Ipv4Addr::new(192, 168, 50, 6)));
        assert!(lan.validate_peer(Ipv4Addr::new(8, 8, 8, 8)).is_err());
        let limit = |n| std::num::NonZeroU32::new(n).ok_or("invalid test limit");
        assert!(targets(&lan, limit(3)?).is_err());
        assert_eq!(
            targets(&lan, limit(4)?)?,
            [1, 2, 5, 6].map(|octet| Ipv4Addr::new(192, 168, 50, octet))
        );

        Ok(())
    }

    #[test]
    fn point_to_point_prefix_keeps_the_other_peer() -> Result<(), Box<dyn std::error::Error>> {
        let links: Vec<Interface> = serde_json::from_str(
            r#"[
            {"ifname":"lan0","link_type":"ether","flags":["UP"],"addr_info":[{"local":"10.1.2.0","prefixlen":31}]}
        ]"#,
        )?;
        let lan = select(&links, "lan0", None)?;
        assert!(lan.is_peer(Ipv4Addr::new(10, 1, 2, 1)));
        Ok(())
    }
}
