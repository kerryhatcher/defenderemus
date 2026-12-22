//! Whether Remote Desktop requires authentication before a session starts.
//!
//! Layouts follow MS-RDPBCGR 2.2.1.1-2.2.1.2.

use super::net::{Dialer, PROBE_DEADLINE, read_until, u32_le};
use serde::Serialize;
use std::{
    io::{self, Write},
    net::SocketAddrV4,
    time::Instant,
};

/// Offer TLS without Network Level Authentication, so a server that insists
/// on it has to say so.
const REQUEST: [u8; 19] = [3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 1, 0, 0, 0];

/// Remote Desktop negotiation result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RdpInfo {
    pub nla_required: Option<bool>,
}

fn parse(reply: &[u8]) -> Option<RdpInfo> {
    if reply.first() != Some(&3) || reply.get(5)? & 0xf0 != 0xd0 || reply.len() < 11 {
        return None;
    }
    let nla_required = match (reply.get(11), u32_le(reply, 15)) {
        // A plain confirmation or a selected protocol accepts sessions
        // without Network Level Authentication, as does "TLS not allowed".
        (None, _) | (Some(2), Some(0 | 1)) | (Some(3), Some(2)) => Some(false),
        (Some(3), Some(5)) => Some(true),
        _ => None,
    };
    Some(RdpInfo { nla_required })
}

pub(super) fn probe(dialer: &Dialer, target: SocketAddrV4) -> io::Result<Option<RdpInfo>> {
    let mut stream = dialer.connect(target)?;
    stream.write_all(&REQUEST)?;
    let reply = read_until(&mut stream, 512, Instant::now() + PROBE_DEADLINE, |bytes| {
        bytes
            .get(2..4)
            .is_some_and(|size| bytes.len() >= usize::from(u16::from_be_bytes([size[0], size[1]])))
    });
    Ok(parse(&reply))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn confirm(kind: u8, value: u8) -> Vec<u8> {
        vec![
            3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, kind, 0, 8, 0, value, 0, 0, 0,
        ]
    }

    #[test]
    fn rdp_distinguishes_nla() {
        let nla = |reply: &[u8]| parse(reply).map(|info| info.nla_required);
        assert_eq!(nla(&confirm(3, 5)), Some(Some(true)));
        assert_eq!(nla(&confirm(2, 0)), Some(Some(false)));
        assert_eq!(nla(&confirm(2, 1)), Some(Some(false)));
        assert_eq!(nla(&confirm(3, 3)), Some(None));
        // Servers older than protocol negotiation confirm without extra data.
        let old = [3, 0, 0, 11, 6, 0xd0, 0, 0, 0x12, 0x34, 0];
        assert_eq!(nla(&old), Some(Some(false)));
        assert_eq!(nla(b"HTTP/1.1 400 Bad Request"), None);
    }

    #[test]
    fn every_truncation_is_safe() {
        let reply = confirm(3, 5);
        for end in 0..reply.len() {
            let _ = parse(&reply[..end]);
            assert_eq!(parse(&reply[..end.min(10)]), None);
        }
    }
}
