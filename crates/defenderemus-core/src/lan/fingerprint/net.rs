//! Source-bound connections, bounded reads and the TCP connect scan.

use serde::Serialize;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::{
    io::{self, Read},
    net::{Ipv4Addr, SocketAddrV4, TcpStream, UdpSocket},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

/// Largest reply kept from one service.
pub(super) const MAX_REPLY: usize = 64 * 1024;
/// Longest total time for one question and its reply.
pub(super) const PROBE_DEADLINE: Duration = Duration::from_secs(5);

fn bytes<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
    data.get(at..at.checked_add(N)?)?.try_into().ok()
}

pub(super) fn u16_le(data: &[u8], at: usize) -> Option<u16> {
    bytes(data, at).map(u16::from_le_bytes)
}

pub(super) fn u16_be(data: &[u8], at: usize) -> Option<u16> {
    bytes(data, at).map(u16::from_be_bytes)
}

pub(super) fn u32_le(data: &[u8], at: usize) -> Option<u32> {
    bytes(data, at).map(u32::from_le_bytes)
}

/// Most connections the scan opens at once.
const WORKERS: usize = 64;
/// Longest single wait for data, so deadlines are checked regularly.
const READ_SLICE: Duration = Duration::from_millis(250);

/// Opens connections from the address selected for the scan.
#[derive(Clone, Copy, Debug)]
pub(super) struct Dialer {
    pub(super) source: Ipv4Addr,
    pub(super) timeout: Duration,
}

impl Dialer {
    pub(super) fn connect(&self, target: SocketAddrV4) -> io::Result<TcpStream> {
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        socket.bind(&SockAddr::from(SocketAddrV4::new(self.source, 0)))?;
        socket.connect_timeout(&SockAddr::from(target), self.timeout)?;
        socket.set_read_timeout(Some(READ_SLICE))?;
        socket.set_write_timeout(Some(self.timeout))?;
        Ok(socket.into())
    }

    pub(super) fn udp(&self) -> io::Result<UdpSocket> {
        UdpSocket::bind((self.source, 0))
    }
}

/// Read until `done`, `max` bytes, end of stream, an error or the deadline.
///
/// Returns whatever arrived. Streams from [`Dialer::connect`] wake at least
/// every [`READ_SLICE`], so a slow sender cannot hold the probe open.
pub(super) fn read_until(
    stream: &mut impl Read,
    max: usize,
    deadline: Instant,
    done: impl Fn(&[u8]) -> bool,
) -> Vec<u8> {
    let mut reply = Vec::new();
    let mut buffer = [0; 4096];
    while reply.len() < max && Instant::now() < deadline && !done(&reply) {
        let want = buffer.len().min(max - reply.len());
        match stream.read(&mut buffer[..want]) {
            Ok(0) => break,
            Ok(count) => reply.extend_from_slice(&buffer[..count]),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
    }
    reply
}

/// What one TCP connection attempt showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    Open,
    Closed,
    NoReply,
    Error,
}

/// The outcome for one scanned port.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct PortResult {
    pub port: u16,
    pub state: PortState,
}

fn attempt(dialer: &Dialer, target: SocketAddrV4) -> PortState {
    match dialer.connect(target) {
        Ok(_) => PortState::Open,
        Err(error) => match error.kind() {
            io::ErrorKind::ConnectionRefused => PortState::Closed,
            io::ErrorKind::TimedOut
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable => PortState::NoReply,
            _ => PortState::Error,
        },
    }
}

/// Try a full TCP connection to each port, retrying once when nothing answers.
pub(super) fn scan(
    dialer: &Dialer,
    target: Ipv4Addr,
    ports: &[u16],
) -> io::Result<Vec<PortResult>> {
    let next = AtomicUsize::new(0);
    let mut results = std::thread::scope(|threads| -> io::Result<Vec<PortResult>> {
        let mut workers = Vec::new();
        for _ in 0..ports.len().min(WORKERS) {
            workers.push(std::thread::Builder::new().spawn_scoped(threads, || {
                let mut found = Vec::new();
                while let Some(&port) = ports.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let endpoint = SocketAddrV4::new(target, port);
                    let mut state = attempt(dialer, endpoint);
                    if state == PortState::NoReply {
                        state = attempt(dialer, endpoint);
                    }
                    found.push(PortResult { port, state });
                }
                found
            })?);
        }
        let mut results = Vec::with_capacity(ports.len());
        for worker in workers {
            results.extend(
                worker
                    .join()
                    .map_err(|_| io::Error::other("TCP scan worker failed"))?,
            );
        }
        Ok(results)
    })?;
    results.sort_unstable_by_key(|result| result.port);
    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Write,
        net::{Ipv4Addr, TcpListener},
        time::{Duration, Instant},
    };

    fn dialer() -> Dialer {
        Dialer {
            source: Ipv4Addr::LOCALHOST,
            timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn scan_separates_open_from_closed() -> io::Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let open = listener.local_addr()?.port();
        let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
            .local_addr()?
            .port();
        let results = scan(&dialer(), Ipv4Addr::LOCALHOST, &[open, closed])?;
        let state = |port| results.iter().find(|r| r.port == port).map(|r| r.state);
        assert_eq!(state(open), Some(PortState::Open));
        assert_eq!(state(closed), Some(PortState::Closed));
        assert!(results.is_sorted_by_key(|result| result.port));
        Ok(())
    }

    #[test]
    fn drip_feed_stops_at_the_deadline() -> io::Result<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            while stream.write_all(b"x").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let started = Instant::now();
        let mut stream = dialer().connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))?;
        let bytes = read_until(
            &mut stream,
            4096,
            started + Duration::from_millis(200),
            |_| false,
        );
        assert_ne!(bytes, [0_u8; 0]);
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(stream);
        server.join().unwrap();
        Ok(())
    }

    #[test]
    fn read_stops_at_the_size_limit() {
        let far = Instant::now() + Duration::from_secs(5);
        let reply = [7_u8; 100];
        assert_eq!(read_until(&mut &reply[..], 10, far, |_| false).len(), 10);
        assert_eq!(
            read_until(&mut &reply[..], 90, far, |b| b.len() >= 90).len(),
            90
        );
    }
}
