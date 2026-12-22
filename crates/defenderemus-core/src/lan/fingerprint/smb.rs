//! What an SMB server says about itself before authentication.
//!
//! Layouts follow MS-SMB2 2.2.3-2.2.6 and MS-NLMP 2.2.1.2. The exchange stops
//! at the server's challenge, so no credentials are ever sent.

use super::net::{Dialer, MAX_REPLY, PROBE_DEADLINE, read_until, u16_le, u32_le};
use serde::Serialize;
use std::{
    io::{self, Write},
    net::{SocketAddrV4, TcpStream},
    time::Instant,
};

const DIALECTS: [u16; 4] = [0x0202, 0x0210, 0x0300, 0x0302];
const NTLM: &[u8] = b"NTLMSSP\0";

/// Unauthenticated SMB server details.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SmbInfo {
    pub dialect: Option<u16>,
    pub signing_required: Option<bool>,
    pub smb1: Option<bool>,
    /// Major version, minor version and build number.
    pub version: Option<(u8, u8, u16)>,
    pub netbios_name: Option<String>,
    pub dns_name: Option<String>,
    pub domain: Option<String>,
}

/// Prefix a message with its length for SMB over TCP.
fn frame(message: &[u8]) -> Vec<u8> {
    let length = u32::try_from(message.len()).unwrap_or_default();
    let mut framed = length.to_be_bytes().to_vec();
    framed.extend_from_slice(message);
    framed
}

fn header(command: u16, message_id: u64) -> Vec<u8> {
    let mut header = vec![0; 64];
    header[..4].copy_from_slice(b"\xfeSMB");
    header[4] = 64;
    header[12..14].copy_from_slice(&command.to_le_bytes());
    header[14] = 1; // Request one credit.
    header[24..32].copy_from_slice(&message_id.to_le_bytes());
    header
}

fn negotiate_request() -> Vec<u8> {
    let mut message = header(0, 0);
    message.extend_from_slice(&[36, 0, 4, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
    message.extend_from_slice(b"defenderemus-lan"); // Client GUID, 16 bytes.
    message.extend_from_slice(&[0; 8]);
    for dialect in DIALECTS {
        message.extend_from_slice(&dialect.to_le_bytes());
    }
    frame(&message)
}

/// Encode one DER element. All values used here are shorter than 128 bytes.
fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut element = vec![tag, u8::try_from(value.len()).unwrap_or(0x7f)];
    element.extend_from_slice(value);
    element
}

fn session_request() -> Vec<u8> {
    const SPNEGO: &[u8] = &[0x2b, 6, 1, 5, 5, 2];
    const NTLMSSP: &[u8] = &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10];
    // Ask for Unicode, the target name, target information and the version.
    const FLAGS: u32 = 0x0200_0000 | 0x0080_0000 | 0x0008_0000 | 0x0000_0200 | 0x0000_0005;
    let mut ntlm = NTLM.to_vec();
    ntlm.extend_from_slice(&1_u32.to_le_bytes());
    ntlm.extend_from_slice(&FLAGS.to_le_bytes());
    ntlm.resize(40, 0);

    let mut token = der(0xa0, &der(0x30, &der(6, NTLMSSP)));
    token.extend_from_slice(&der(0xa2, &der(4, &ntlm)));
    let mut blob = der(6, SPNEGO);
    blob.extend_from_slice(&der(0xa0, &der(0x30, &token)));
    let blob = der(0x60, &blob);

    let mut message = header(1, 1);
    message.extend_from_slice(&[25, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 88, 0]);
    message.extend_from_slice(&u16::try_from(blob.len()).unwrap_or_default().to_le_bytes());
    message.extend_from_slice(&[0; 8]);
    message.extend_from_slice(&blob);
    frame(&message)
}

fn smb1_request() -> Vec<u8> {
    const DIALECT: &[u8] = b"\x02NT LM 0.12\0";
    let mut message = vec![0; 33];
    message[..5].copy_from_slice(b"\xffSMB\x72");
    message[9] = 0x18;
    message[10..12].copy_from_slice(&0xc801_u16.to_le_bytes());
    message.extend_from_slice(
        &u16::try_from(DIALECT.len())
            .unwrap_or_default()
            .to_le_bytes(),
    );
    message.extend_from_slice(DIALECT);
    frame(&message)
}

fn is_smb2(reply: &[u8], command: u16) -> bool {
    reply.starts_with(b"\xfeSMB") && u16_le(reply, 12) == Some(command)
}

/// Read the selected dialect and whether signing is required.
fn parse_negotiate(reply: &[u8]) -> Option<(u16, bool)> {
    if !is_smb2(reply, 0) || u32_le(reply, 8)? != 0 {
        return None;
    }
    Some((u16_le(reply, 68)?, u16_le(reply, 66)? & 2 != 0))
}

/// Read the version and names in an NTLM challenge.
fn parse_challenge(reply: &[u8]) -> Option<SmbInfo> {
    const HAS_VERSION: u32 = 0x0200_0000;
    if !is_smb2(reply, 1) {
        return None;
    }
    let start = reply.windows(NTLM.len()).position(|part| part == NTLM)?;
    let message = reply.get(start..)?;
    if u32_le(message, 8)? != 2 {
        return None;
    }
    let mut info = SmbInfo::default();
    if u32_le(message, 20)? & HAS_VERSION != 0 {
        info.version = message
            .get(48..50)
            .zip(u16_le(message, 50))
            .map(|(version, build)| (version[0], version[1], build));
    }
    let length = usize::from(u16_le(message, 40)?);
    let offset = usize::try_from(u32_le(message, 44)?).ok()?;
    let mut pairs = message
        .get(offset..offset.checked_add(length)?)
        .unwrap_or_default();
    while let (Some(id), Some(size)) = (u16_le(pairs, 0), u16_le(pairs, 2)) {
        let end = 4 + usize::from(size);
        let Some(value) = pairs.get(4..end).filter(|_| id != 0) else {
            break;
        };
        let text = || {
            let units: Vec<u16> = value
                .chunks_exact(2)
                .take(255)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            Some(String::from_utf16_lossy(&units)).filter(|name| !name.is_empty())
        };
        match id {
            1 => info.netbios_name = text(),
            2 => info.domain = text(),
            3 => info.dns_name = text(),
            _ => {}
        }
        pairs = &pairs[end..];
    }
    Some(info)
}

/// Read whether the server accepted the only SMB 1 dialect offered.
fn parse_smb1(reply: &[u8]) -> Option<bool> {
    if !reply.starts_with(b"\xffSMB\x72") {
        return None;
    }
    Some(u32_le(reply, 5)? == 0 && u16_le(reply, 33)? != 0xffff)
}

fn exchange(stream: &mut TcpStream, request: &[u8], deadline: Instant) -> io::Result<Vec<u8>> {
    stream.write_all(request)?;
    let size = |bytes: &[u8]| {
        bytes
            .get(1..4)
            .map(|length| u32::from_be_bytes([0, length[0], length[1], length[2]]) as usize + 4)
    };
    let mut reply = read_until(stream, MAX_REPLY, deadline, |bytes| {
        size(bytes).is_some_and(|size| bytes.len() >= size)
    });
    if reply.is_empty() && Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    reply.drain(..reply.len().min(4));
    Ok(reply)
}

/// Ask for the dialect, signing policy, version and names, then test SMB 1.
pub(super) fn probe(dialer: &Dialer, target: SocketAddrV4) -> io::Result<SmbInfo> {
    let deadline = Instant::now() + PROBE_DEADLINE;
    let mut stream = dialer.connect(target)?;
    let negotiated = parse_negotiate(&exchange(&mut stream, &negotiate_request(), deadline)?);
    let mut info = SmbInfo::default();
    if let Some((dialect, signing_required)) = negotiated {
        if let Ok(reply) = exchange(&mut stream, &session_request(), deadline) {
            info = parse_challenge(&reply).unwrap_or_default();
        }
        info.dialect = Some(dialect);
        info.signing_required = Some(signing_required);
    }
    drop(stream);
    info.smb1 = probe_smb1(dialer, target);
    Ok(info)
}

fn probe_smb1(dialer: &Dialer, target: SocketAddrV4) -> Option<bool> {
    let deadline = Instant::now() + PROBE_DEADLINE;
    let mut stream = dialer.connect(target).ok()?;
    let reply = exchange(&mut stream, &smb1_request(), deadline);
    match reply {
        Ok(reply) if reply.is_empty() => Some(false),
        Ok(reply) => parse_smb1(&reply),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn smb2(command: u16, body: &[u8]) -> Vec<u8> {
        let mut reply = vec![0; 64];
        reply[..4].copy_from_slice(b"\xfeSMB");
        reply[4] = 64;
        reply[12..14].copy_from_slice(&command.to_le_bytes());
        reply.extend_from_slice(body);
        reply
    }

    fn negotiate(mode: u8, dialect: u16) -> Vec<u8> {
        let mut body = vec![65, 0, mode, 0];
        body.extend_from_slice(&dialect.to_le_bytes());
        body.resize(64, 0);
        smb2(0, &body)
    }

    fn challenge(version: [u8; 8]) -> Vec<u8> {
        let mut info = Vec::new();
        for (id, value) in [
            (2_u16, "EXAMPLE"),
            (1, "EXAMPLE-PC"),
            (4, "example"),
            (3, "example-pc.example"),
        ] {
            let value: Vec<u8> = value.encode_utf16().flat_map(u16::to_le_bytes).collect();
            info.extend_from_slice(&id.to_le_bytes());
            info.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
            info.extend_from_slice(&value);
        }
        info.extend_from_slice(&[0; 4]);
        let length = u16::try_from(info.len()).unwrap().to_le_bytes();
        let mut message = b"NTLMSSP\0\x02\0\0\0".to_vec();
        message.resize(20, 0);
        message.extend_from_slice(&0x0280_0001_u32.to_le_bytes());
        message.resize(40, 0);
        message.extend_from_slice(&[length[0], length[1], length[0], length[1], 56, 0, 0, 0]);
        message.extend_from_slice(&version);
        message.extend_from_slice(&info);
        let mut body = vec![9, 0, 0, 0, 72, 0, 0, 0, 0xa1, 0x81];
        body.extend_from_slice(&message);
        smb2(1, &body)
    }

    fn smb1(index: u16) -> Vec<u8> {
        let mut reply = vec![0; 33];
        reply[..5].copy_from_slice(b"\xffSMB\x72");
        reply[32] = 17;
        reply.extend_from_slice(&index.to_le_bytes());
        reply.resize(80, 0);
        reply
    }

    const WINDOWS: [u8; 8] = [10, 0, 0xf4, 0x65, 0, 0, 0, 15];

    #[test]
    fn challenge_yields_build_and_names() {
        let info = parse_challenge(&challenge(WINDOWS)).unwrap();
        assert_eq!(info.version, Some((10, 0, 26100)));
        assert_eq!(info.netbios_name.as_deref(), Some("EXAMPLE-PC"));
        assert_eq!(info.dns_name.as_deref(), Some("example-pc.example"));
        assert_eq!(info.domain.as_deref(), Some("EXAMPLE"));
    }

    #[test]
    fn negotiate_reads_dialect_and_signing() {
        assert_eq!(
            parse_negotiate(&negotiate(1, 0x0302)),
            Some((0x0302, false))
        );
        assert_eq!(parse_negotiate(&negotiate(3, 0x0302)), Some((0x0302, true)));
        assert_eq!(parse_negotiate(&smb1(0)), None);
    }

    #[test]
    fn smb1_requires_an_accepted_dialect() {
        assert_eq!(parse_smb1(&smb1(0)), Some(true));
        assert_eq!(parse_smb1(&smb1(0xffff)), Some(false));
        assert_eq!(parse_smb1(&negotiate(1, 0x0302)), None);
    }

    #[test]
    fn every_truncation_is_safe() {
        for reply in [challenge(WINDOWS), negotiate(1, 0x0302), smb1(0)] {
            for end in 0..=reply.len() {
                let _ = (
                    parse_challenge(&reply[..end]),
                    parse_negotiate(&reply[..end]),
                    parse_smb1(&reply[..end]),
                );
            }
            for index in 0..reply.len() {
                let mut hostile = reply.clone();
                for byte in hostile.iter_mut().skip(index).take(4) {
                    *byte = 0xff;
                }
                let _ = (
                    parse_challenge(&hostile),
                    parse_negotiate(&hostile),
                    parse_smb1(&hostile),
                );
            }
        }
    }

    #[test]
    fn a_silent_server_is_a_timeout() -> io::Result<()> {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let mut stream = TcpStream::connect(listener.local_addr()?)?;
        stream.set_read_timeout(Some(std::time::Duration::from_millis(50)))?;
        let deadline = Instant::now() + std::time::Duration::from_millis(100);
        let error = exchange(&mut stream, b"hello", deadline).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        Ok(())
    }

    #[test]
    fn requests_carry_their_own_length() {
        for request in [negotiate_request(), session_request(), smb1_request()] {
            let length = u32::from_be_bytes([0, request[1], request[2], request[3]]);
            assert_eq!(length as usize, request.len() - 4);
        }
    }
}
