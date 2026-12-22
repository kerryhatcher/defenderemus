//! One plain request for a device's front page.

use super::net::{MAX_REPLY, PROBE_DEADLINE, read_until};
use serde::Serialize;
use std::{
    io::{Read, Write},
    net::Ipv4Addr,
    time::Instant,
};

/// Longest header value or title kept in a report.
const MAX_TEXT: usize = 200;

/// Identifying parts of an HTTP response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HttpInfo {
    pub status: u16,
    pub server: Option<String>,
    pub title: Option<String>,
    pub realm: Option<String>,
    /// Redirect target. It is recorded and never requested.
    pub location: Option<String>,
}

fn split(reply: &[u8]) -> (&[u8], &[u8]) {
    for separator in [&b"\r\n\r\n"[..], b"\n\n"] {
        if let Some(at) = reply
            .windows(separator.len())
            .position(|part| part == separator)
        {
            return (&reply[..at], &reply[at + separator.len()..]);
        }
    }
    (reply, &[])
}

fn text(value: &str) -> Option<String> {
    let value: String = value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(MAX_TEXT)
        .collect();
    (!value.is_empty()).then_some(value)
}

/// Return the text of the first element with this lowercase name.
pub(super) fn element(body: &str, name: &str) -> Option<String> {
    // ASCII lowercasing keeps byte offsets aligned with the original text.
    let lower = body.to_ascii_lowercase();
    let start = lower.find(&format!("<{name}"))?;
    let open = start + lower.get(start..)?.find('>')? + 1;
    let close = open + lower.get(open..)?.find("</")?;
    text(
        &body
            .get(open..close)?
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&amp;", "&"),
    )
}

fn parse(reply: &[u8]) -> Option<HttpInfo> {
    if !reply.starts_with(b"HTTP/") {
        return None;
    }
    let (head, body) = split(reply);
    let head = String::from_utf8_lossy(head);
    let mut lines = head.lines();
    let mut info = HttpInfo {
        status: lines.next()?.split_whitespace().nth(1)?.parse().ok()?,
        title: element(&String::from_utf8_lossy(body), "title"),
        ..HttpInfo::default()
    };
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        match name.trim().to_ascii_lowercase().as_str() {
            "server" => info.server = text(value),
            "location" => info.location = text(value),
            "www-authenticate" => {
                info.realm = value
                    .split_once("realm=\"")
                    .and_then(|(_, rest)| rest.split('"').next())
                    .and_then(text)
                    .or(info.realm);
            }
            _ => {}
        }
    }
    Some(info)
}

fn complete(reply: &[u8]) -> bool {
    let (head, body) = split(reply);
    if head.len() == reply.len() {
        return false;
    }
    String::from_utf8_lossy(head)
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, length)| length.trim().parse::<usize>().ok())
        .is_some_and(|length| body.len() >= length)
}

/// Request one path and return the details with the response body.
pub(super) fn get(
    stream: &mut (impl Read + Write),
    host: Ipv4Addr,
    path: &str,
) -> Option<(HttpInfo, Vec<u8>)> {
    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: defenderemus\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;
    stream.flush().ok()?;
    let reply = read_until(stream, MAX_REPLY, Instant::now() + PROBE_DEADLINE, complete);
    let info = parse(&reply)?;
    Some((info, split(&reply).1.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Read,
        net::{SocketAddrV4, TcpListener},
        time::Duration,
    };

    #[test]
    fn parses_server_title_and_realm() {
        let info = parse(
            b"HTTP/1.1 401 Unauthorized\r\nSERVER: Example/2.0\r\nwww-authenticate: Basic realm=\"Example\"\r\n\r\n<html><TITLE lang=en>\n Example &amp; Co </TITLE>",
        )
        .unwrap();
        assert_eq!(info.status, 401);
        assert_eq!(info.server.as_deref(), Some("Example/2.0"));
        assert_eq!(info.title.as_deref(), Some("Example & Co"));
        assert_eq!(info.realm.as_deref(), Some("Example"));
        assert_eq!(parse(b"SSH-2.0-Example\r\n"), None);
        assert_eq!(parse(b"HTTP/1.1 abc\r\n\r\n"), None);
        assert_eq!(parse(b""), None);
    }

    #[test]
    fn hostile_replies_are_safe() {
        for reply in [
            &b"HTTP/1.1 200 OK\r\n\r\n<title>\xff\xfe\xc4\xb0</title"[..],
            b"HTTP/1.1 200 OK\nServer:\n\n<title></title>",
            b"HTTP/1.1 200\r\nWWW-Authenticate: Digest realm=\"\r\n\r\n<title",
        ] {
            for end in 0..=reply.len() {
                let _ = parse(&reply[..end]);
            }
        }
    }

    #[test]
    fn redirects_are_recorded_not_followed() -> std::io::Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 1024];
            let size = stream.read(&mut request).unwrap();
            stream
                .write_all(b"HTTP/1.0 302 Found\r\nLocation: http://198.51.100.1/\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            drop(stream);
            listener.set_nonblocking(true).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            assert!(listener.accept().is_err());
            String::from_utf8_lossy(&request[..size]).into_owned()
        });
        let dialer = crate::lan::fingerprint::net::Dialer {
            source: Ipv4Addr::LOCALHOST,
            timeout: Duration::from_secs(1),
        };
        let mut stream = dialer.connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))?;
        let (info, _) = get(&mut stream, Ipv4Addr::LOCALHOST, "/").unwrap();
        assert_eq!(info.location.as_deref(), Some("http://198.51.100.1/"));
        assert!(server.join().unwrap().starts_with("GET / HTTP/1.0\r\n"));
        Ok(())
    }
}
