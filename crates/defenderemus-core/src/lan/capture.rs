use super::{Lan, Scan, passive_host};
use std::{
    collections::BTreeMap,
    io,
    net::Ipv4Addr,
    num::{NonZeroU16, NonZeroU32},
    process::{Command, Stdio},
};

const ETHERNET_HEADER: usize = 14;
const IPV4_HEADER: usize = ETHERNET_HEADER + 20;
const ARP_HEADER: usize = ETHERNET_HEADER + 28;

/// Passive discovery results and a Wireshark-readable, header-only PCAP.
#[derive(Debug)]
pub struct Capture {
    pub scan: Scan,
    pub pcap: Vec<u8>,
}

/// Observe local IPv4 and ARP senders without transmitting probes.
///
/// # Errors
///
/// Returns an error if tcpdump cannot capture on the selected interface, the
/// capture is interrupted unexpectedly, or the capture format is invalid.
pub fn capture(lan: &Lan, seconds: NonZeroU16, packets: NonZeroU32) -> io::Result<Capture> {
    let seconds = seconds.get().min(300).to_string();
    let packets = packets.get().min(65_536);
    let scan = lan.report("passive_ethernet")?;
    let output = Command::new("/usr/bin/timeout")
        .args([
            "--signal=INT",
            "--kill-after=2s",
            &seconds,
            "/usr/bin/tcpdump",
            "-i",
            &lan.interface,
            "-y",
            "EN10MB",
            "-p",
            "-Q",
            "in",
            "-nn",
            "-U",
            "-s",
            "42",
            "-c",
            &packets.to_string(),
            "-w",
            "-",
            &format!("arp or (ip and src net {})", lan.cidr()),
        ])
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()?;
    if !matches!(output.status.code(), Some(0 | 124)) {
        return Err(io::Error::other(format!(
            "tcpdump could not capture on {}: {}",
            lan.interface,
            crate::linux::diagnostic(&output),
        )));
    }
    let mut capture = process_capture(lan, &output.stdout, scan)?;
    capture.scan.packet_limit_reached = capture.scan.frames_seen >= packets;
    capture.scan.kernel_drops = String::from_utf8_lossy(&output.stderr)
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_suffix(" packet dropped by kernel")
                .or_else(|| line.trim().strip_suffix(" packets dropped by kernel"))
                .and_then(|count| count.parse().ok())
        });
    Ok(capture)
}

#[derive(Clone, Copy)]
enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    fn read(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }

    fn encode(self, value: u32) -> [u8; 4] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }
}

fn format_error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn process_capture(lan: &Lan, bytes: &[u8], mut scan: Scan) -> io::Result<Capture> {
    let (global, mut records) = bytes
        .split_at_checked(24)
        .ok_or_else(|| format_error("tcpdump did not produce a complete PCAP header"))?;
    let order = match global.first_chunk::<4>() {
        Some([0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1]) => ByteOrder::Little,
        Some([0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d]) => ByteOrder::Big,
        _ => return Err(format_error("unsupported PCAP format")),
    };
    let network = global
        .last_chunk::<4>()
        .ok_or_else(|| format_error("missing PCAP link type"))?;
    if order.read(*network) & 0xffff != 1 {
        return Err(format_error("capture does not contain Ethernet frames"));
    }

    let mut sanitized = Vec::from(global);
    let mut hosts = BTreeMap::new();
    while !records.is_empty() {
        let (header, data) = records
            .split_first_chunk::<16>()
            .ok_or_else(|| format_error("incomplete PCAP record header"))?;
        let [_, _, _, _, _, _, _, _, a, b, c, d, ..] = *header;
        let captured = order.read([a, b, c, d]) as usize;
        if captured > ARP_HEADER {
            return Err(format_error("PCAP record exceeds the capture header limit"));
        }
        let (frame, tail) = data
            .split_at_checked(captured)
            .ok_or_else(|| format_error("incomplete PCAP packet data"))?;
        records = tail;
        scan.frames_seen += 1;
        if let Some((ip, mac, header_len, arp)) = sender(frame).filter(|(ip, ..)| lan.is_peer(*ip))
        {
            passive_host(&mut hosts, ip, mac, arp);
            sanitized.extend_from_slice(&header[..8]);
            sanitized.extend_from_slice(
                &order.encode(u32::try_from(header_len).map_err(io::Error::other)?),
            );
            sanitized.extend_from_slice(&header[12..]);
            sanitized.extend_from_slice(&frame[..header_len]);
        }
    }
    scan.hosts = hosts.into_values().collect();
    Ok(Capture {
        scan,
        pcap: sanitized,
    })
}

fn sender(frame: &[u8]) -> Option<(Ipv4Addr, [u8; 6], usize, bool)> {
    let (ethernet, body) = frame.split_first_chunk::<ETHERNET_HEADER>()?;
    let mac: [u8; 6] = ethernet.get(6..12)?.try_into().ok()?;
    if mac[0] & 1 != 0 || mac == [0; 6] {
        return None;
    }
    match ethernet.last_chunk::<2>()? {
        [0x08, 0x00] => {
            let header = body.first_chunk::<20>()?;
            let [version, _, _, _, _, _, _, _, _, _, _, _, a, b, c, d, ..] = *header;
            (version >> 4 == 4 && version & 0x0f >= 5).then_some((
                Ipv4Addr::new(a, b, c, d),
                mac,
                IPV4_HEADER,
                false,
            ))
        }
        [0x08, 0x06] => {
            let header = body.first_chunk::<28>()?;
            match header {
                [
                    0,
                    1,
                    8,
                    0,
                    6,
                    4,
                    0,
                    1 | 2,
                    m0,
                    m1,
                    m2,
                    m3,
                    m4,
                    m5,
                    a,
                    b,
                    c,
                    d,
                    ..,
                ] if mac == [*m0, *m1, *m2, *m3, *m4, *m5] => {
                    Some((Ipv4Addr::new(*a, *b, *c, *d), mac, ARP_HEADER, true))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{ARP_HEADER, IPV4_HEADER, process_capture};
    use crate::lan::{Interface, select};
    use std::net::Ipv4Addr;

    fn fixture(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
        bytes.extend([0; 8]);
        bytes.extend(42_u32.to_le_bytes());
        bytes.extend(1_u32.to_le_bytes());
        for frame in frames {
            let length = u32::try_from(frame.len()).unwrap_or_default();
            bytes.extend([0; 8]);
            bytes.extend(length.to_le_bytes());
            bytes.extend(length.to_le_bytes());
            bytes.extend(frame);
        }
        bytes
    }

    #[test]
    fn captures_only_local_senders_and_exports_no_ipv4_payload()
    -> Result<(), Box<dyn std::error::Error>> {
        let links: Vec<Interface> = serde_json::from_str(
            r#"[
            {"ifname":"lan0","link_type":"ether","flags":["UP"],"addr_info":[{"local":"192.168.2.1","prefixlen":24}]}
        ]"#,
        )?;
        let lan = select(&links, "lan0", None)?;
        let mut ipv4 = vec![0xff; ARP_HEADER];
        ipv4[6..14].copy_from_slice(&[2, 0, 0, 0, 0, 2, 8, 0]);
        ipv4[14] = 0x45;
        ipv4[26..30].copy_from_slice(&[192, 168, 2, 7]);
        ipv4[IPV4_HEADER..].copy_from_slice(b"secret!!");
        let mut outside = ipv4.clone();
        outside[26..30].copy_from_slice(&[192, 168, 3, 7]);
        let mut arp = ipv4.clone();
        arp[13] = 6;
        arp[14..32].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1, 2, 0, 0, 0, 0, 2, 192, 168, 2, 7]);
        arp[32..42].copy_from_slice(&[0, 0, 0, 0, 0, 0, 192, 168, 2, 1]);
        let input = fixture(&[ipv4, outside, arp]);
        let capture = process_capture(&lan, &input, lan.report("passive_ethernet")?)?;
        assert_eq!(capture.scan.frames_seen, 3);
        let [host] = capture.scan.hosts.as_slice() else {
            return Err("expected one host".into());
        };
        assert_eq!(host.ip, Ipv4Addr::new(192, 168, 2, 7));
        assert_eq!(
            (host.arp_frames, host.ipv4_frames, host.echo_reply),
            (1, 1, false)
        );
        assert_eq!(capture.pcap.len(), 24 + 2 * 16 + IPV4_HEADER + ARP_HEADER);
        assert!(!capture.pcap.windows(8).any(|bytes| bytes == b"secret!!"));
        assert!(
            process_capture(
                &lan,
                &input[..input.len() - 1],
                lan.report("passive_ethernet")?
            )
            .is_err()
        );
        Ok(())
    }
}
