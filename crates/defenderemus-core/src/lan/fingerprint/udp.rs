//! Discovery questions sent directly to one device over UDP.
//!
//! Formats follow RFC 1002 (`NetBIOS`), RFC 6762 (mDNS), RFC 3414 (`SNMPv3`
//! engine discovery) and the `UPnP` Device Architecture (SSDP).

use super::{
    http,
    net::{Dialer, u16_be},
};
use serde::Serialize;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket},
    time::{Duration, Instant},
};

const WAIT: Duration = Duration::from_millis(1500);
/// How long to collect further datagrams after the first one.
const SETTLE: Duration = Duration::from_millis(300);
const MAX_ITEMS: usize = 40;

/// Node status question for the wildcard name `*`.
const NETBIOS_REQUEST: &[u8; 50] =
    b"\xde\xfe\0\0\0\x01\0\0\0\0\0\0\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\0\0\x21\0\x01";

/// Replies to UDP discovery questions. An empty field means no usable reply,
/// which does not show that the port is closed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct UdpInfo {
    pub netbios_names: Vec<String>,
    pub mdns_services: Vec<String>,
    pub ssdp: Option<SsdpInfo>,
    /// IANA enterprise number in the SNMP engine ID.
    pub snmp_enterprise: Option<u32>,
}

/// What a `UPnP` device says about itself.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SsdpInfo {
    pub server: Option<String>,
    pub location: Option<String>,
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
}

fn exchange(dialer: &Dialer, target: SocketAddrV4, request: &[u8]) -> Vec<Vec<u8>> {
    let mut replies = Vec::new();
    let _ = collect(dialer, target, request, &mut replies);
    replies
}

fn collect(
    dialer: &Dialer,
    target: SocketAddrV4,
    request: &[u8],
    replies: &mut Vec<Vec<u8>>,
) -> io::Result<()> {
    let socket: UdpSocket = dialer.udp()?;
    socket.send_to(request, target)?;
    let mut deadline = Instant::now() + WAIT;
    let mut buffer = vec![0; 9000];
    while replies.len() < 8 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        socket.set_read_timeout(Some(left))?;
        let (size, sender) = socket.recv_from(&mut buffer)?;
        // Some services answer from a new port, so only the address must match.
        if sender.ip() == IpAddr::V4(*target.ip()) {
            replies.push(buffer[..size].to_vec());
            deadline = deadline.min(Instant::now() + SETTLE);
        }
    }
    Ok(())
}

/// Decode a DNS name and return it with the offset after it.
fn dns_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut at = start;
    let mut after = None;
    // Bounds both label count and compression jumps, so loops always end.
    for _ in 0..64 {
        let length = *packet.get(at)?;
        match length {
            0 => return Some((labels.join("."), after.unwrap_or(at + 1))),
            1..=63 => {
                let end = at + 1 + usize::from(length);
                labels.push(String::from_utf8_lossy(packet.get(at + 1..end)?).into_owned());
                at = end;
            }
            0xc0.. => {
                after = after.or(Some(at + 2));
                at = usize::from(u16_be(packet, at)? & 0x3fff);
            }
            _ => return None,
        }
    }
    None
}

/// Return the type and data range of each answer record.
fn dns_answers(packet: &[u8]) -> Vec<(u16, std::ops::Range<usize>)> {
    let mut answers = Vec::new();
    let mut read = || -> Option<()> {
        let mut at = 12;
        for _ in 0..u16_be(packet, 4)? {
            at = dns_name(packet, at)?.1 + 4;
        }
        for _ in 0..u16_be(packet, 6)? {
            at = dns_name(packet, at)?.1;
            let start = at + 10;
            let end = start + usize::from(u16_be(packet, at + 8)?);
            packet.get(start..end)?;
            answers.push((u16_be(packet, at)?, start..end));
            at = end;
        }
        Some(())
    };
    let _ = read();
    answers
}

fn parse_netbios(packet: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    for (kind, range) in dns_answers(packet) {
        let Some((&count, entries)) = packet[range].split_first().filter(|_| kind == 0x21) else {
            continue;
        };
        for entry in entries.chunks_exact(18).take(count.into()) {
            // Suffixes 0x00 and 0x20 are the computer; group names are not.
            if matches!(entry[15], 0 | 0x20) && entry[16] & 0x80 == 0 {
                let name = String::from_utf8_lossy(&entry[..15]).trim_end().to_owned();
                if !name.is_empty() && !names.contains(&name) {
                    names.push(name);
                }
            }
        }
    }
    names
}

fn parse_mdns(packet: &[u8]) -> Vec<String> {
    dns_answers(packet)
        .into_iter()
        .filter(|(kind, _)| *kind == 12)
        .filter_map(|(_, range)| dns_name(packet, range.start))
        .map(|(name, _)| name)
        .filter(|name| !name.is_empty())
        .take(MAX_ITEMS)
        .collect()
}

fn mdns_request() -> Vec<u8> {
    const SERVICES: [&str; 8] = [
        "_services._dns-sd._udp",
        "_ipp._tcp",
        "_pdl-datastream._tcp",
        "_airplay._tcp",
        "_googlecast._tcp",
        "_workstation._tcp",
        "_companion-link._tcp",
        "_http._tcp",
    ];
    let mut packet = vec![0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0];
    for service in SERVICES {
        for label in service.split('.').chain(["local"]) {
            packet.push(u8::try_from(label.len()).unwrap_or_default());
            packet.extend_from_slice(label.as_bytes());
        }
        packet.extend_from_slice(&[0, 0, 12, 0, 1]);
    }
    packet
}

/// Encode a BER element shorter than 128 bytes.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut element = vec![tag, u8::try_from(value.len()).unwrap_or(0x7f)];
    element.extend_from_slice(value);
    element
}

fn snmp_request() -> Vec<u8> {
    let header = tlv(0x30, &[2, 1, 1, 2, 3, 0, 0xff, 0xe3, 4, 1, 4, 2, 1, 3]);
    let security = tlv(0x30, &[4, 0, 2, 1, 0, 2, 1, 0, 4, 0, 4, 0, 4, 0]);
    let get = tlv(0xa0, &[2, 1, 1, 2, 1, 0, 2, 1, 0, 0x30, 0]);
    let scoped = tlv(0x30, &[vec![4, 0, 4, 0], get].concat());
    tlv(
        0x30,
        &[vec![2, 1, 3], header, tlv(4, &security), scoped].concat(),
    )
}

/// Read one BER element, returning its tag, value and the remaining bytes.
fn ber(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let first = *bytes.get(1)?;
    let (length, start) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        if !(1..=2).contains(&count) {
            return None;
        }
        let digits = bytes.get(2..2 + count)?;
        let length = digits
            .iter()
            .fold(0, |total, digit| (total << 8) | usize::from(*digit));
        (length, 2 + count)
    };
    let end = start + length;
    Some((*bytes.first()?, bytes.get(start..end)?, &bytes[end..]))
}

/// Read the enterprise number from an `SNMPv3` authoritative engine ID.
fn parse_snmp(packet: &[u8]) -> Option<u32> {
    let (0x30, message, _) = ber(packet)? else {
        return None;
    };
    let (2, [3], rest) = ber(message)? else {
        return None;
    };
    let (_, _, rest) = ber(rest)?;
    let (4, security, _) = ber(rest)? else {
        return None;
    };
    let (0x30, fields, _) = ber(security)? else {
        return None;
    };
    let (4, engine, _) = ber(fields)? else {
        return None;
    };
    let prefix = <[u8; 4]>::try_from(engine.get(..4)?).ok()?;
    Some(u32::from_be_bytes(prefix) & 0x7fff_ffff).filter(|number| *number != 0)
}

fn parse_ssdp(packet: &[u8]) -> Option<SsdpInfo> {
    let reply = String::from_utf8_lossy(packet);
    let mut lines = reply.lines();
    if !lines.next()?.starts_with("HTTP/1.1 200") {
        return None;
    }
    let mut info = SsdpInfo::default();
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        let value: String = value.trim().chars().take(300).collect();
        if value.is_empty() {
            continue;
        }
        match name.trim().to_ascii_lowercase().as_str() {
            "server" => info.server = Some(value),
            "location" => info.location = Some(value),
            _ => {}
        }
    }
    Some(info)
}

fn describe(body: &str, info: &mut SsdpInfo) {
    info.friendly_name = http::element(body, "friendlyname");
    info.manufacturer = http::element(body, "manufacturer");
    info.model = http::element(body, "modelname");
}

/// Accept a description URL only when it names the target's own address.
fn local_url(url: &str, target: Ipv4Addr) -> Option<(SocketAddrV4, String)> {
    let rest = url.strip_prefix("http://")?;
    let slash = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(slash);
    let endpoint = authority
        .parse::<SocketAddrV4>()
        .or_else(|_| {
            authority
                .parse::<Ipv4Addr>()
                .map(|address| SocketAddrV4::new(address, 80))
        })
        .ok()?;
    if *endpoint.ip() != target
        || endpoint.port() == 0
        || !path.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    let path = if path.is_empty() { "/" } else { path };
    Some((endpoint, path.to_owned()))
}

fn ssdp(dialer: &Dialer, target: Ipv4Addr) -> Option<SsdpInfo> {
    let request = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {target}:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n"
    );
    let mut info = exchange(dialer, SocketAddrV4::new(target, 1900), request.as_bytes())
        .iter()
        .find_map(|reply| parse_ssdp(reply))?;
    let body = info
        .location
        .as_deref()
        .and_then(|url| local_url(url, target))
        .and_then(|(endpoint, path)| http::get(&mut dialer.connect(endpoint).ok()?, target, &path));
    if let Some((_, body)) = body {
        describe(&String::from_utf8_lossy(&body), &mut info);
    }
    Some(info)
}

/// Ask each discovery service once. Silence leaves its field empty.
pub(super) fn probe(dialer: &Dialer, target: Ipv4Addr) -> UdpInfo {
    let ask = |port, request: &[u8]| exchange(dialer, SocketAddrV4::new(target, port), request);
    std::thread::scope(|threads| {
        let netbios = threads.spawn(|| ask(137, NETBIOS_REQUEST));
        let mdns = threads.spawn(|| ask(5353, &mdns_request()));
        let snmp = threads.spawn(|| ask(161, &snmp_request()));
        let ssdp = threads.spawn(|| ssdp(dialer, target));
        let mut mdns_services: Vec<_> = mdns
            .join()
            .unwrap_or_default()
            .iter()
            .flat_map(|reply| parse_mdns(reply))
            .collect();
        mdns_services.sort_unstable();
        mdns_services.dedup();
        mdns_services.truncate(MAX_ITEMS);
        UdpInfo {
            netbios_names: netbios
                .join()
                .unwrap_or_default()
                .first()
                .map(|reply| parse_netbios(reply))
                .unwrap_or_default(),
            mdns_services,
            snmp_enterprise: snmp
                .join()
                .unwrap_or_default()
                .iter()
                .find_map(|reply| parse_snmp(reply)),
            ssdp: ssdp.join().unwrap_or_default(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

    fn netbios() -> Vec<u8> {
        let mut reply = vec![0xde, 0xfe, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        reply.extend_from_slice(&NETBIOS_REQUEST[12..46]);
        reply.extend_from_slice(&[0, 0x21, 0, 1, 0, 0, 0, 0, 0, 101, 3]);
        for (name, suffix, group) in [
            ("EXAMPLE-PC", 0, 0),
            ("WORKGROUP", 0, 0x80),
            ("EXAMPLE-PC", 0x20, 0),
        ] {
            reply.extend_from_slice(format!("{name:<15}").as_bytes());
            reply.extend_from_slice(&[suffix, group | 4, 0]);
        }
        // Adapter address and statistics follow the names.
        reply.extend_from_slice(&[0x02, 0, 0x5e, 0, 0x53, 1]);
        reply.resize(reply.len() + 40, 0);
        reply
    }

    fn mdns() -> Vec<u8> {
        let mut reply = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        reply.extend_from_slice(b"\x04_ipp\x04_tcp\x05local\0");
        reply.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 10, 0, 10]);
        reply.extend_from_slice(b"\x07Printer\xc0\x0c");
        reply
    }

    fn snmp() -> Vec<u8> {
        let engine = tlv(4, &[0x80, 0, 0x1f, 0x88, 4, b'x']);
        let security = tlv(0x30, &[engine, vec![2, 1, 0, 2, 1, 0]].concat());
        let header = tlv(0x30, &[2, 1, 1, 2, 1, 1, 4, 1, 0, 2, 1, 3]);
        tlv(
            0x30,
            &[vec![2, 1, 3], header, tlv(4, &security), vec![0x30, 0]].concat(),
        )
    }

    #[test]
    fn reads_names_services_and_engine_id() {
        assert_eq!(parse_netbios(&netbios()), ["EXAMPLE-PC"]);
        assert_eq!(parse_mdns(&mdns()), ["Printer._ipp._tcp.local"]);
        assert_eq!(parse_snmp(&snmp()), Some(8072));
        assert_eq!(parse_snmp(&snmp_request()), None);
    }

    #[test]
    fn dns_pointer_loops_end() {
        let mut reply = mdns();
        let last = reply.len() - 1;
        reply[last] = u8::try_from(last - 1).unwrap();
        assert_eq!(parse_mdns(&reply), [""; 0]);
    }

    #[test]
    fn ssdp_urls_must_match_the_target() {
        let accepted = |url| local_url(url, TARGET);
        assert_eq!(
            accepted("http://192.0.2.10:80/d.xml"),
            Some((SocketAddrV4::new(TARGET, 80), "/d.xml".to_owned()))
        );
        assert_eq!(
            accepted("http://192.0.2.10"),
            Some((SocketAddrV4::new(TARGET, 80), "/".to_owned()))
        );
        for bad in [
            "http://192.0.2.11/d.xml",
            "http://device.example/d.xml",
            "https://192.0.2.10/d.xml",
            "http://192.0.2.10@198.51.100.1/",
            "http://192.0.2.10/a b",
            "http://192.0.2.10/a\r\nX: y",
        ] {
            assert_eq!(accepted(bad), None, "{bad}");
        }
    }

    #[test]
    fn ssdp_description_fields_are_read() {
        let mut info = parse_ssdp(
            b"HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.0 Example/1\r\nLocation: http://192.0.2.10/d.xml\r\n\r\n",
        )
        .unwrap();
        describe(
            "<device><friendlyName>Office</friendlyName><manufacturer>Example</manufacturer><modelName>Printer 1</modelName></device>",
            &mut info,
        );
        assert_eq!(info.server.as_deref(), Some("Linux UPnP/1.0 Example/1"));
        assert_eq!(info.friendly_name.as_deref(), Some("Office"));
        assert_eq!(info.manufacturer.as_deref(), Some("Example"));
        assert_eq!(info.model.as_deref(), Some("Printer 1"));
        assert_eq!(parse_ssdp(b"NOTIFY * HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    #[cfg_attr(
        target_os = "macos",
        ignore = "macOS assigns only 127.0.0.1 to the loopback interface"
    )]
    fn replies_from_other_hosts_are_ignored() -> io::Result<()> {
        let service = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))?;
        let port = service.local_addr()?.port();
        let server = std::thread::spawn(move || {
            for reply in [&b"wrong"[..], b"right"] {
                let mut request = [0; 16];
                let (_, client) = service.recv_from(&mut request).unwrap();
                if reply == b"right" {
                    service.send_to(reply, client).unwrap();
                } else {
                    stranger.send_to(reply, client).unwrap();
                }
            }
        });
        let dialer = Dialer {
            source: Ipv4Addr::LOCALHOST,
            timeout: Duration::from_secs(1),
        };
        let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        assert_eq!(exchange(&dialer, target, b"one"), [[0; 0]; 0]);
        assert_eq!(exchange(&dialer, target, b"two"), [b"right".to_vec()]);
        server.join().unwrap();
        Ok(())
    }

    #[test]
    fn every_truncation_is_safe() {
        for reply in [netbios(), mdns(), snmp()] {
            for end in 0..=reply.len() {
                let part = &reply[..end];
                let _ = (parse_netbios(part), parse_mdns(part), parse_snmp(part));
            }
            for index in 0..reply.len() {
                let mut hostile = reply.clone();
                hostile[index] = 0xff;
                let _ = (
                    parse_netbios(&hostile),
                    parse_mdns(&hostile),
                    parse_snmp(&hostile),
                );
            }
        }
    }
}
