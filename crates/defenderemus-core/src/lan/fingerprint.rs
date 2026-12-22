//! Identify one directly connected device from its open ports and service replies.
//!
//! Probes send only discovery and pre-authentication messages. They never log
//! in, guess passwords or send exploit requests.

mod banner;
mod classify;
mod exposure;
mod http;
mod net;
pub mod ports;
mod rdp;
mod smb;
mod tls;
mod udp;

pub use http::HttpInfo;
pub use net::{PortResult, PortState};
pub use rdp::RdpInfo;
pub use smb::SmbInfo;
pub use tls::TlsInfo;
pub use udp::{SsdpInfo, UdpInfo};

use super::{
    Lan,
    identity::{self, NeighborClue},
};
use crate::{CheckStatus, linux};
use net::Dialer;
use serde::Serialize;
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    time::{Duration, Instant, SystemTime},
};

/// An open TCP port and what its service said.
#[derive(Clone, Debug, Serialize)]
pub struct Service {
    pub port: u16,
    /// Usual service for the port number. It is a hint, not evidence.
    pub label: Option<&'static str>,
    pub reply: Reply,
    pub error: Option<String>,
}

/// A recognized service reply.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    None,
    Banner(String),
    Http(HttpInfo),
    Tls {
        tls: TlsInfo,
        http: Option<HttpInfo>,
    },
    Smb(SmbInfo),
    Rdp(RdpInfo),
}

/// Broad device or operating system family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Windows,
    Linux,
    Apple,
    Android,
    Bsd,
    NetworkEquipment,
    Printer,
    Camera,
    Nas,
    Embedded,
    Unknown,
}

/// How well the evidence supports the identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
    Unknown,
}

/// Evidence strength, from a port pattern to the device's own statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Strength {
    Port,
    Banner,
    Direct,
}

/// One observation that points to a platform.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Clue {
    pub platform: Platform,
    pub strength: Strength,
    pub source: String,
    pub detail: String,
}

/// Best supported identity, with the evidence for and against it.
#[derive(Clone, Debug, Serialize)]
pub struct Identity {
    pub platform: Platform,
    pub description: String,
    pub name: Option<String>,
    pub confidence: Confidence,
    pub evidence: Vec<Clue>,
    pub conflicts: Vec<Clue>,
}

/// Priority of an exposure finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    High,
    Medium,
    Low,
}

/// An exposed service and what to do about it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Exposure {
    pub rule: &'static str,
    pub severity: Severity,
    pub port: u16,
    pub evidence: String,
    pub mitigation: &'static str,
}

/// What to scan and how long to wait for each connection.
#[derive(Clone, Debug)]
pub struct Options {
    pub ports: Vec<u16>,
    pub timeout: Duration,
}

/// Everything learned about one target.
#[derive(Debug, Serialize)]
pub struct FingerprintReport {
    pub scanned_at_unix_seconds: u64,
    pub interface: String,
    pub subnet: String,
    pub target: Ipv4Addr,
    pub status: CheckStatus,
    pub mac: Option<NeighborClue>,
    pub identity: Identity,
    pub services: Vec<Service>,
    pub udp: UdpInfo,
    pub closed: usize,
    pub no_reply: Vec<u16>,
    pub findings: Vec<Exposure>,
    pub notes: Vec<String>,
}

/// Most services queried at once.
const PROBE_WORKERS: usize = 16;
/// Time after which no further service query starts.
const QUERY_BUDGET: Duration = Duration::from_secs(60);

/// Scan and query one on-link target, then identify it and assess exposure.
///
/// # Errors
///
/// Returns an error for off-link targets, unavailable neighbor data, clock
/// errors or a failed scan worker. A failed probe is kept in its service.
pub fn fingerprint(
    lan: &Lan,
    target: Ipv4Addr,
    options: &Options,
) -> io::Result<FingerprintReport> {
    lan.check_peer_route(target)?;
    let scanned_at = SystemTime::UNIX_EPOCH
        .elapsed()
        .map_err(io::Error::other)?
        .as_secs();
    let dialer = Dialer {
        source: lan.source,
        timeout: options.timeout,
    };
    // One connection fills the neighbor cache, so a baseline MAC exists.
    if let Some(&port) = options.ports.first() {
        let _ = dialer.connect(SocketAddrV4::new(target, port));
    }
    let before = neighbor(lan, target)?;
    let results = net::scan(&dialer, target, &options.ports)?;
    let ports_in = |state| {
        results
            .iter()
            .filter(move |result| result.state == state)
            .map(|result| result.port)
            .collect::<Vec<_>>()
    };
    let open = ports_in(PortState::Open);
    let closed = ports_in(PortState::Closed).len();
    let failed = ports_in(PortState::Error);
    let (services, udp) = std::thread::scope(|threads| {
        let udp = threads.spawn(|| udp::probe(&dialer, target));
        let services = query(&dialer, target, &open)?;
        let udp = udp
            .join()
            .map_err(|_| io::Error::other("UDP probe worker failed"))?;
        Ok::<_, io::Error>((services, udp))
    })?;
    let after = neighbor(lan, target)?;

    let mac = |clue: &Option<NeighborClue>| clue.as_ref().and_then(|clue| clue.mac.clone());
    let answered = !open.is_empty() || closed > 0 || udp != UdpInfo::default();
    let (status, mut notes) = status(mac(&before).as_deref(), mac(&after).as_deref(), answered);
    if !failed.is_empty() {
        notes.push(format!("{} ports could not be checked.", failed.len()));
    }
    let unanswered = services.iter().filter(|item| item.error.is_some()).count();
    if unanswered > 0 {
        notes.push(format!(
            "{unanswered} open ports did not answer or were not queried in time. The device may be asleep, so wake it and scan again."
        ));
    }
    let mac = after.or(before);
    let vendor = mac
        .as_ref()
        .and_then(|clue| clue.vendor.as_ref())
        .map(|vendor| vendor.name.as_str());
    Ok(FingerprintReport {
        scanned_at_unix_seconds: scanned_at,
        interface: lan.interface.clone(),
        subnet: lan.cidr(),
        target,
        status,
        identity: classify::classify(&services, &udp, vendor),
        findings: exposure::assess(&services, i64::try_from(scanned_at).unwrap_or(i64::MAX)),
        mac,
        services,
        udp,
        closed,
        no_reply: ports_in(PortState::NoReply),
        notes,
    })
}

/// Whether lowercase `text` contains `word` as a whole word.
fn has_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(start, _)| {
        let before = text[..start].chars().next_back();
        let after = text[start + word.len()..].chars().next();
        !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphabetic)
    })
}

fn neighbor(lan: &Lan, target: Ipv4Addr) -> io::Result<Option<NeighborClue>> {
    if target == lan.source {
        return Ok(None);
    }
    let mut report = identity::identify(lan, Some(target), None, None)?;
    Ok(report
        .peers
        .remove(&target)
        .and_then(|peer| peer.neighbors.into_iter().next()))
}

fn status(before: Option<&str>, after: Option<&str>, answered: bool) -> (CheckStatus, Vec<String>) {
    let moved = before.zip(after).filter(|(before, after)| before != after);
    if let Some((before, after)) = moved {
        return (
            CheckStatus::Inconclusive,
            vec![format!(
                "The MAC address changed from {before} to {after} around the scan, so results may mix two devices."
            )],
        );
    }
    if !answered {
        return (
            CheckStatus::Inconclusive,
            vec!["The target did not reply. It may be offline or filtering, so this does not show that nothing is exposed.".to_owned()],
        );
    }
    let mut notes = Vec::new();
    if before.is_none() {
        notes.push("No MAC address was known before the scan, so a move to another device could not be checked.".to_owned());
    }
    (CheckStatus::Completed, notes)
}

/// Query every open port, then retry failed queries once, keeping port order.
fn query(dialer: &Dialer, target: Ipv4Addr, ports: &[u16]) -> io::Result<Vec<Service>> {
    query_with(ports, QUERY_BUDGET, |port| {
        ask(dialer, SocketAddrV4::new(target, port))
    })
}

fn query_with(
    ports: &[u16],
    budget: Duration,
    ask: impl Fn(u16) -> io::Result<Reply> + Sync,
) -> io::Result<Vec<Service>> {
    let started = Instant::now();
    let pass = |ports: &[u16]| {
        net::pooled(PROBE_WORKERS, ports, |&port| {
            if started.elapsed() < budget {
                service(port, ask(port))
            } else {
                service(
                    port,
                    Err(io::Error::other("not queried: time limit reached")),
                )
            }
        })
    };
    let (failed, mut services): (Vec<_>, Vec<_>) = pass(ports)?
        .into_iter()
        .partition(|service| service.error.is_some());
    let failed: Vec<u16> = failed.iter().map(|service| service.port).collect();
    services.extend(pass(&failed)?);
    services.sort_unstable_by_key(|service| service.port);
    Ok(services)
}

fn service(port: u16, answer: io::Result<Reply>) -> Service {
    let (reply, error) = match answer {
        Ok(reply) => (reply, None),
        Err(error) => (Reply::None, Some(error.to_string())),
    };
    Service {
        port,
        label: ports::label(port),
        reply,
        error,
    }
}

/// Ask one open port what it is, starting with its usual service.
fn ask(dialer: &Dialer, target: SocketAddrV4) -> io::Result<Reply> {
    let port = target.port();
    match port {
        // Raw printer ports print whatever they receive. RPC and NetBIOS
        // sessions have no simple question that adds to the port itself.
        135 | 139 | 9100..=9107 => return Ok(Reply::None),
        445 => return smb::probe(dialer, target).map(Reply::Smb),
        3389 => {
            if let Some(rdp) = rdp::probe(dialer, target)? {
                return Ok(Reply::Rdp(rdp));
            }
        }
        _ => {}
    }
    let tls = || {
        tls::probe(dialer, target).map(|found| found.map(|(tls, http)| Reply::Tls { tls, http }))
    };
    let tls_first = linux::conventional_tls_port(port);
    if tls_first {
        if let Some(reply) = tls()? {
            return Ok(reply);
        }
    }
    if let Some(text) = banner::read(dialer, target)? {
        return Ok(Reply::Banner(text));
    }
    let page = http::get(&mut dialer.connect(target)?, *target.ip(), "/").map(|(info, _)| info);
    // Many TLS servers answer plain HTTP with status 400.
    if !tls_first && page.as_ref().is_none_or(|page| page.status == 400) {
        if let Some(reply) = tls()? {
            return Ok(reply);
        }
    }
    Ok(page.map_or(Reply::None, Reply::Http))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, net::TcpListener};

    #[test]
    fn silence_is_inconclusive() {
        let (status, notes) = status(None, None, false);
        assert!(matches!(status, CheckStatus::Inconclusive));
        assert!(notes[0].contains("does not show that nothing is exposed"));
    }

    #[test]
    fn changed_mac_is_inconclusive() {
        let (old, new) = ("02:00:5e:00:53:01", "02:00:5e:00:53:02");
        let (status, notes) = status(Some(old), Some(new), true);
        assert!(matches!(status, CheckStatus::Inconclusive));
        assert!(notes[0].contains(old) && notes[0].contains(new));
    }

    #[test]
    fn steady_answers_complete() {
        let mac = Some("02:00:5e:00:53:01");
        let (result, notes) = status(mac, mac, true);
        assert!(matches!(result, CheckStatus::Completed));
        assert_eq!(notes, [""; 0]);
    }

    #[test]
    fn a_missing_baseline_mac_is_noted() {
        let (result, notes) = status(None, Some("02:00:5e:00:53:01"), true);
        assert!(matches!(result, CheckStatus::Completed));
        assert!(notes[0].contains("could not be checked"));
    }

    #[test]
    fn words_match_only_at_boundaries() {
        assert!(has_word("cisco ios", "cisco"));
        assert!(has_word("(win32) openssl", "win32"));
        assert!(has_word("francisco, a cisco shop", "cisco"));
        assert!(has_word("esp32-example", "esp32"));
        assert!(!has_word("san francisco weather", "cisco"));
        assert!(!has_word("badminton club", "admin"));
        assert!(!has_word("appleton library", "apple"));
    }

    #[test]
    fn queries_stop_when_the_budget_is_spent() -> io::Result<()> {
        let services = query_with(&[22, 80], Duration::ZERO, |_| Ok(Reply::None))?;
        assert_eq!(services.len(), 2);
        assert!(services.iter().all(|service| service.error.is_some()));
        Ok(())
    }

    #[test]
    fn failed_queries_are_retried_after_the_first_pass() -> io::Result<()> {
        let asked = std::sync::Mutex::new(Vec::new());
        let services = query_with(&[22, 80], QUERY_BUDGET, |port| {
            let mut asked = asked.lock().unwrap();
            asked.push(port);
            if port == 22 && asked.len() <= 2 {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(Reply::Banner("example".into()))
        })?;
        assert_eq!(asked.into_inner().unwrap().len(), 3);
        assert_eq!(services[0].port, 22);
        assert!(services.iter().all(|service| service.error.is_none()));
        Ok(())
    }

    #[test]
    fn printer_ports_receive_no_data() -> io::Result<()> {
        let dialer = Dialer {
            source: Ipv4Addr::LOCALHOST,
            timeout: Duration::from_millis(100),
        };
        // Nothing listens here, so any connection attempt would be an error.
        let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9100);
        assert!(matches!(ask(&dialer, target)?, Reply::None));
        Ok(())
    }

    #[test]
    fn unknown_ports_are_recognized_by_their_reply() -> io::Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = (&stream).write_all(b"SSH-2.0-Example\r\n");
            }
        });
        let dialer = Dialer {
            source: Ipv4Addr::LOCALHOST,
            timeout: Duration::from_secs(1),
        };
        let services = query(&dialer, Ipv4Addr::LOCALHOST, &[port])?;
        assert!(matches!(&services[0].reply, Reply::Banner(text) if text == "SSH-2.0-Example"));
        Ok(())
    }
}
