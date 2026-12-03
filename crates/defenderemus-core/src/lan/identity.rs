//! Passive IPv4 peer identity clues from the neighbor cache and p0f.

use super::{Lan, ip_json};
use crate::{CheckStatus, investigation::read_log, linux};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io, net::Ipv4Addr, path::Path, time::SystemTime};

/// Cached link-layer address and optional fingerprint evidence for one peer.
#[derive(Debug, Default, Serialize)]
pub struct Peer {
    pub neighbors: Vec<NeighborClue>,
    pub tcp_fingerprints: Vec<TcpFingerprint>,
}

#[derive(Debug, Serialize)]
pub struct NeighborClue {
    pub mac: Option<String>,
    pub state: Vec<String>,
    pub locally_administered: Option<bool>,
    pub vendor: Option<Vendor>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Vendor {
    pub name: String,
    pub prefix_bits: u8,
}

#[derive(Debug, Serialize)]
pub struct TcpFingerprint {
    pub os: String,
    pub parameters: Option<String>,
    pub first_observed: String,
    pub last_observed: String,
    pub observations: usize,
}

/// Passive identity observations scoped to the selected subnet.
#[derive(Debug, Serialize)]
pub struct IdentityReport {
    pub scanned_at_unix_seconds: u64,
    pub interface: String,
    pub subnet: String,
    pub target: Option<Ipv4Addr>,
    pub vendor_status: CheckStatus,
    pub vendor_source: String,
    pub fingerprint_source: Option<String>,
    pub peers: BTreeMap<Ipv4Addr, Peer>,
}

#[derive(Deserialize)]
struct Neighbor {
    dst: Ipv4Addr,
    lladdr: Option<String>,
    #[serde(default)]
    state: Vec<String>,
}

/// Read existing neighbor entries and optionally correlate a p0f log by IP.
///
/// # Errors
/// Returns an error if the target is outside the subnet, neighbor collection
/// fails, or an explicitly supplied file cannot be read.
pub fn identify(
    lan: &Lan,
    target: Option<Ipv4Addr>,
    manuf: Option<&Path>,
    p0f: Option<&Path>,
) -> io::Result<IdentityReport> {
    if target.is_some_and(|target| !lan.is_peer(target)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "select a peer IPv4 address on the connected subnet",
        ));
    }
    let includes = |ip| lan.is_peer(ip) && target.is_none_or(|target| ip == target);
    let neighbors: Vec<Neighbor> = ip_json(&["-j", "-4", "neigh", "show", "dev", &lan.interface])?;
    let (vendors, vendor_source) = match manuf {
        Some(path) => (vendor_table(&read_log(path)?), path.display().to_string()),
        None => (
            linux::run("/usr/bin/tshark", &["-G", "manuf"], "10s")
                .ok()
                .filter(|output| output.status.success())
                .map_or_else(BTreeMap::new, |output| {
                    vendor_table(&String::from_utf8_lossy(&output.stdout))
                }),
            "tshark -G manuf".to_owned(),
        ),
    };
    let mut peers = BTreeMap::<_, Peer>::new();
    for neighbor in neighbors.into_iter().filter(|n| includes(n.dst)) {
        peers
            .entry(neighbor.dst)
            .or_default()
            .neighbors
            .push(neighbor_clue(neighbor, &vendors));
    }
    if let Some(path) = p0f {
        add_fingerprints(&read_log(path)?, includes, &mut peers);
    }
    Ok(IdentityReport {
        scanned_at_unix_seconds: SystemTime::UNIX_EPOCH
            .elapsed()
            .map_err(io::Error::other)?
            .as_secs(),
        interface: lan.interface.clone(),
        subnet: lan.cidr(),
        target,
        vendor_status: if vendors.is_empty() {
            CheckStatus::Unavailable
        } else {
            CheckStatus::Completed
        },
        vendor_source,
        fingerprint_source: p0f.map(|path| path.display().to_string()),
        peers,
    })
}

fn mac_octets(text: &str) -> Option<([u8; 6], usize)> {
    let mut bytes = [0_u8; 6];
    let mut count = 0;
    for (index, octet) in text.split(':').enumerate() {
        if octet.len() != 2 {
            return None;
        }
        *bytes.get_mut(index)? = u8::from_str_radix(octet, 16).ok()?;
        count += 1;
    }
    Some((bytes, count))
}

fn mac_value(bytes: [u8; 6]) -> u64 {
    let mut padded = [0; 8];
    padded[2..].copy_from_slice(&bytes);
    u64::from_be_bytes(padded)
}

fn vendor_table(text: &str) -> BTreeMap<(u8, u64), Vendor> {
    let mut vendors = BTreeMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let mut columns = line.splitn(2, char::is_whitespace);
        let Some(prefix) = columns.next() else {
            continue;
        };
        let Some(names) = columns.next() else {
            continue;
        };
        let (base, length) = prefix.split_once('/').unwrap_or((prefix, "24"));
        let (Some((octets, count)), Ok(bits)) = (mac_octets(base), length.parse::<u8>()) else {
            continue;
        };
        if !(24..=48).contains(&bits) || usize::from(bits) > count * 8 {
            continue;
        }
        let names = names.trim();
        let name = names
            .split_once(char::is_whitespace)
            .map_or(names, |(_, full)| full.trim());
        if !name.is_empty() {
            vendors.insert(
                (bits, mac_value(octets) >> (48 - bits)),
                Vendor {
                    name: name.to_owned(),
                    prefix_bits: bits,
                },
            );
        }
    }
    vendors
}

fn neighbor_clue(neighbor: Neighbor, vendors: &BTreeMap<(u8, u64), Vendor>) -> NeighborClue {
    let mut clue = NeighborClue {
        mac: None,
        state: neighbor.state,
        locally_administered: None,
        vendor: None,
    };
    if let Some((bytes, 6)) = neighbor.lladdr.as_deref().and_then(mac_octets) {
        clue.mac = neighbor.lladdr;
        clue.locally_administered = Some(bytes[0] & 2 != 0);
        if bytes[0].trailing_zeros() >= 2 && bytes != [0; 6] {
            let value = mac_value(bytes);
            clue.vendor = (24..=48)
                .rev()
                .find_map(|bits| vendors.get(&(bits, value >> (48 - bits))))
                .cloned();
        }
    }
    clue
}

fn add_fingerprints(
    text: &str,
    includes: impl Fn(Ipv4Addr) -> bool,
    peers: &mut BTreeMap<Ipv4Addr, Peer>,
) {
    let mut matches = BTreeMap::new();
    for line in text.lines() {
        let Some((time, fields)) = line
            .strip_prefix('[')
            .and_then(|line| line.split_once("] "))
        else {
            continue;
        };
        let fields: BTreeMap<_, _> = fields
            .split('|')
            .filter_map(|f| f.split_once('='))
            .collect();
        if !matches!(fields.get("mod"), Some(&("syn" | "syn+ack"))) {
            continue;
        }
        let Some(subject @ ("cli" | "srv")) = fields.get("subj").copied() else {
            continue;
        };
        let ip = fields
            .get(subject)
            .and_then(|value| value.split_once('/'))
            .and_then(|(ip, _)| ip.parse::<Ipv4Addr>().ok());
        let (Some(ip), Some(&os)) = (ip.filter(|&ip| includes(ip)), fields.get("os")) else {
            continue;
        };
        if os.is_empty() || os == "???" {
            continue;
        }
        let parameters = fields
            .get("params")
            .copied()
            .filter(|&value| value != "none");
        let fingerprint = matches
            .entry((ip, os, parameters))
            .or_insert_with(|| TcpFingerprint {
                os: os.to_owned(),
                parameters: parameters.map(str::to_owned),
                first_observed: time.to_owned(),
                last_observed: time.to_owned(),
                observations: 0,
            });
        fingerprint.observations += 1;
        if time < fingerprint.first_observed.as_str() {
            time.clone_into(&mut fingerprint.first_observed);
        }
        if time > fingerprint.last_observed.as_str() {
            time.clone_into(&mut fingerprint.last_observed);
        }
    }
    for ((ip, _, _), fingerprint) in matches {
        peers
            .entry(ip)
            .or_default()
            .tcp_fingerprints
            .push(fingerprint);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chooses_longest_prefix_and_skips_locally_administered_addresses() {
        let vendors = vendor_table(
            "00:11:22  Base  Base Vendor\n00:11:22:30:00:00/28   Medium\tMedium Vendor\n00:11:22:33:40:00/36 Narrow Narrow Vendor\n02:11:22 Local",
        );
        let clue = |mac: &str| {
            neighbor_clue(
                Neighbor {
                    dst: Ipv4Addr::LOCALHOST,
                    lladdr: Some(mac.into()),
                    state: vec!["STALE".into()],
                },
                &vendors,
            )
        };
        assert_eq!(
            clue("00:11:22:33:45:01").vendor.unwrap().name,
            "Narrow Vendor"
        );
        assert_eq!(clue("00:11:22:39:45:01").vendor.unwrap().prefix_bits, 28);
        let local = clue("02:11:22:00:00:01");
        assert_eq!(local.locally_administered, Some(true));
        assert!(local.vendor.is_none());
    }

    #[test]
    fn fingerprints_the_reported_subject_and_ignores_unknowns() {
        let mut peers = BTreeMap::new();
        let target = Ipv4Addr::new(192, 0, 2, 2);
        add_fingerprints(
            "[2026/12/03 12:00:00] mod=syn+ack|cli=192.0.2.1/123|srv=192.0.2.2/22|subj=srv|os=Windows 7 or 8|params=fuzzy\n\
             [2026/12/03 11:00:00] mod=syn|cli=192.0.2.2/234|srv=192.0.2.1/443|subj=cli|os=Windows 7 or 8|params=fuzzy\n\
             [2026/12/03 13:00:00] mod=syn|cli=192.0.2.2/234|srv=192.0.2.1/443|subj=cli|os=???\n\
             [2026/12/03 13:00:00] mod=syn|cli=192.0.2.1/234|srv=192.0.2.2/443|subj=cli|os=Linux",
            |ip| ip == target,
            &mut peers,
        );
        let clues = &peers[&target].tcp_fingerprints;
        assert_eq!(clues.len(), 1);
        assert_eq!(clues[0].observations, 2);
        assert_eq!(clues[0].first_observed, "2026/12/03 11:00:00");
    }
}
