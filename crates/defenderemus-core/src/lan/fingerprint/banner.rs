//! Text a service sends on its own after a connection opens.

use super::net::{Dialer, read_until};
use std::{
    io,
    net::SocketAddrV4,
    time::{Duration, Instant},
};

/// Shown when a peer negotiates Telnet options before sending text.
pub(super) const TELNET: &str = "(Telnet option negotiation)";
const MAX_CHARS: usize = 512;

/// Drop Telnet commands and surrounding line breaks.
fn clean(bytes: &[u8]) -> Option<String> {
    const IAC: u8 = 0xff;
    let mut text = Vec::new();
    let mut telnet = false;
    let mut rest = bytes;
    while let Some((&byte, tail)) = rest.split_first() {
        rest = tail;
        if byte != IAC {
            text.push(byte);
            continue;
        }
        match tail.first() {
            // WILL, WONT, DO and DONT each name one option.
            Some(0xfb..=0xfe) => {
                telnet = true;
                rest = tail.get(2..).unwrap_or_default();
            }
            // Subnegotiation runs until IAC SE.
            Some(0xfa) => {
                telnet = true;
                rest = tail
                    .windows(2)
                    .position(|pair| pair == [IAC, 0xf0])
                    .and_then(|end| tail.get(end + 2..))
                    .unwrap_or_default();
            }
            _ => rest = tail.get(1..).unwrap_or_default(),
        }
    }
    let text = String::from_utf8_lossy(&text);
    let text: String = text
        .trim_matches(['\r', '\n', '\0'])
        .chars()
        .take(MAX_CHARS)
        .collect();
    if text.trim().is_empty() {
        return telnet.then(|| TELNET.to_owned());
    }
    Some(text)
}

/// Wait briefly for the service to speak first.
pub(super) fn read(dialer: &Dialer, target: SocketAddrV4) -> io::Result<Option<String>> {
    let mut stream = dialer.connect(target)?;
    let deadline = Instant::now() + Duration::from_millis(1500);
    let bytes = read_until(&mut stream, 2048, deadline, |reply| reply.ends_with(b"\n"));
    Ok(clean(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_strips_telnet_negotiation() {
        assert_eq!(clean(b"\xff\xfd\x18login: ").as_deref(), Some("login: "));
        assert_eq!(
            clean(b"\xff\xfa\x18\x01\xff\xf0Example\r\n").as_deref(),
            Some("Example")
        );
        assert_eq!(clean(b"\xff\xfd\x18").as_deref(), Some(TELNET));
        assert_eq!(clean(b""), None);
        assert_eq!(clean(b"\r\n"), None);
        assert_eq!(clean(&[b'a'; 2000]).unwrap().len(), 512);
        for end in 0..6 {
            let _ = clean(&b"\xff\xfa\x18\x01\xff\xf0"[..end]);
        }
    }
}
