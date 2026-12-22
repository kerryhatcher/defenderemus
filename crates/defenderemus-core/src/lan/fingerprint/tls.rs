//! Certificate details and legacy protocol support of a TLS service.

use super::{
    http::{self, HttpInfo},
    net::{Dialer, PROBE_DEADLINE, Timed, read_until},
};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, ring},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use serde::Serialize;
use std::{
    io::{self, Write},
    net::{IpAddr, SocketAddrV4},
    sync::Arc,
    time::{Duration, Instant},
};
use x509_cert::{
    Certificate,
    der::Decode,
    ext::pkix::{SubjectAltName, name::GeneralName},
};

/// Most certificate names kept in a report.
const MAX_NAMES: usize = 20;

/// Details of a TLS service. The certificate has not been validated.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TlsInfo {
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub names: Vec<String>,
    pub not_after_unix_seconds: Option<i64>,
    pub legacy_versions: Vec<&'static str>,
}

/// Accepts every certificate because this probe only inspects them. It never
/// sends secrets, and nothing learned here is treated as authenticated.
#[derive(Debug)]
struct InspectOnly(CryptoProvider);

impl ServerCertVerifier for InspectOnly {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn describe(der: &[u8], info: &mut TlsInfo) {
    let Ok(certificate) = Certificate::from_der(der) else {
        return;
    };
    let certificate = certificate.tbs_certificate;
    let name = |value: String| {
        let value: String = value.chars().take(200).collect();
        (!value.is_empty()).then_some(value)
    };
    info.subject = name(certificate.subject.to_string());
    info.issuer = name(certificate.issuer.to_string());
    let not_after = certificate.validity.not_after.to_unix_duration();
    info.not_after_unix_seconds = i64::try_from(not_after.as_secs()).ok();
    if let Ok(Some((_, names))) = certificate.get::<SubjectAltName>() {
        info.names = names
            .0
            .iter()
            .filter_map(|entry| match entry {
                GeneralName::DnsName(dns) => name(dns.to_string()),
                GeneralName::IpAddress(address) => {
                    let bytes = address.as_bytes();
                    <[u8; 4]>::try_from(bytes)
                        .map(IpAddr::from)
                        .or_else(|_| <[u8; 16]>::try_from(bytes).map(IpAddr::from))
                        .ok()
                        .map(|address| address.to_string())
                }
                _ => None,
            })
            .take(MAX_NAMES)
            .collect();
    }
}

fn connect(
    dialer: &Dialer,
    target: SocketAddrV4,
    limit: Duration,
) -> io::Result<Option<StreamOwned<ClientConnection, Timed>>> {
    #[expect(
        deprecated,
        reason = "inspection sends no secrets, and ring avoids a C toolchain dependency"
    )]
    let provider = ring::default_provider();
    let config = ClientConfig::builder_with_provider(Arc::new(provider.clone()))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InspectOnly(provider)))
        .with_no_client_auth();
    let name = ServerName::from(IpAddr::V4(*target.ip()));
    let mut session = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
    let stream = dialer.connect(target)?;
    let deadline = Instant::now() + limit;
    let mut socket = Timed { stream, deadline };
    while session.is_handshaking() {
        match session.complete_io(&mut socket) {
            Ok(_) => {}
            Err(error)
                if Instant::now() < deadline
                    && matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
            // Silence is not worth two more legacy attempts.
            Err(error) if Instant::now() >= deadline => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, error));
            }
            Err(_) => return Ok(None),
        }
    }
    Ok(Some(StreamOwned::new(session, socket)))
}

/// Build a `ClientHello` whose highest version is TLS 1.0 (1) or TLS 1.1 (2).
fn legacy_hello(minor: u8) -> Vec<u8> {
    // Common CBC suites with ECDHE, DHE and RSA key exchange (RFC 5246, 8422).
    const CIPHERS: [u16; 9] = [
        0xc009, 0xc00a, 0xc013, 0xc014, 0x0033, 0x0039, 0x002f, 0x0035, 0x000a,
    ];
    // Supported groups P-256, P-384 and P-521, then uncompressed points.
    const EXTENSIONS: [u8; 18] = [0, 10, 0, 8, 0, 6, 0, 23, 0, 24, 0, 25, 0, 11, 0, 2, 1, 0];
    let mut body = vec![3, minor];
    body.extend_from_slice(b"defenderemus inspects this only."); // 32-byte random.
    body.extend_from_slice(&[0, 0, 18]);
    for cipher in CIPHERS {
        body.extend_from_slice(&cipher.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0, 0, 18]);
    body.extend_from_slice(&EXTENSIONS);
    let length = u16::try_from(body.len()).unwrap_or_default();
    let mut hello = vec![0x16, 3, 1];
    hello.extend_from_slice(&(length + 4).to_be_bytes());
    hello.extend_from_slice(&[1, 0]);
    hello.extend_from_slice(&length.to_be_bytes());
    hello.extend_from_slice(&body);
    hello
}

/// Whether the reply selects the requested version. Other data is `None`.
fn accepts(reply: &[u8], minor: u8) -> Option<bool> {
    match (reply.first()?, reply.get(1)?) {
        (0x15, 3) => Some(false),
        (0x16, 3) if *reply.get(5)? == 2 => Some(reply.get(9..11)? == [3, minor]),
        _ => None,
    }
}

fn accepts_legacy(dialer: &Dialer, target: SocketAddrV4, minor: u8) -> Option<bool> {
    let mut stream = dialer.connect(target).ok()?;
    stream.write_all(&legacy_hello(minor)).ok()?;
    let deadline = Instant::now() + PROBE_DEADLINE;
    accepts(
        &read_until(&mut stream, 512, deadline, |reply| reply.len() >= 11),
        minor,
    )
}

/// Inspect a TLS service and the page behind it. `None` means no TLS reply.
pub(super) fn probe(
    dialer: &Dialer,
    target: SocketAddrV4,
) -> io::Result<Option<(TlsInfo, Option<HttpInfo>)>> {
    let mut info = TlsInfo::default();
    let mut page = None;
    let modern = match connect(dialer, target, PROBE_DEADLINE) {
        Err(error) if error.kind() == io::ErrorKind::TimedOut => return Ok(None),
        result => result?,
    };
    let mut answered = modern.is_some();
    if let Some(mut stream) = modern {
        if let Some(leaf) = stream.conn.peer_certificates().and_then(<[_]>::first) {
            describe(leaf, &mut info);
        }
        stream.sock.deadline = Instant::now() + PROBE_DEADLINE;
        page = http::get(&mut stream, *target.ip(), "/").map(|(details, _)| details);
    }
    for (minor, version) in [(1, "TLS 1.0"), (2, "TLS 1.1")] {
        if accepts_legacy(dialer, target, minor) == Some(true) {
            answered = true;
            info.legacy_versions.push(version);
        }
    }
    Ok(answered.then_some((info, page)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_hello_is_well_formed() {
        for minor in [1, 2] {
            let hello = legacy_hello(minor);
            assert_eq!(hello[..3], [0x16, 3, 1]);
            let record = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
            assert_eq!(record, hello.len() - 5);
            let handshake = u32::from_be_bytes([0, hello[6], hello[7], hello[8]]) as usize;
            assert_eq!(handshake, hello.len() - 9);
            assert_eq!(hello[9..11], [3, minor]);
        }
    }

    #[test]
    fn server_hello_must_match_the_requested_version() {
        let hello = |minor| [0x16, 3, minor, 0, 50, 2, 0, 0, 46, 3, minor];
        assert_eq!(accepts(&hello(1), 1), Some(true));
        assert_eq!(accepts(&hello(1), 2), Some(false));
        assert_eq!(accepts(&[0x15, 3, 1, 0, 2, 2, 70], 1), Some(false));
        assert_eq!(accepts(b"HTTP/1.1 400 Bad Request", 1), None);
        for end in 0..11 {
            assert_ne!(accepts(&hello(1)[..end], 1), Some(true));
        }
    }

    #[test]
    fn certificate_names_and_expiry_are_read() {
        let der = include_bytes!("fixtures/device-cert.der");
        let mut info = TlsInfo::default();
        describe(der, &mut info);
        assert!(info.subject.unwrap().contains("device.example"));
        assert!(info.issuer.unwrap().contains("Example Devices"));
        assert_eq!(info.names, ["device.example", "192.0.2.10"]);
        assert_eq!(info.not_after_unix_seconds, Some(2_113_330_526));
        let mut broken = TlsInfo::default();
        describe(&der[..40], &mut broken);
        assert_eq!(broken, TlsInfo::default());
    }

    #[test]
    fn a_drip_fed_handshake_stops_at_the_deadline() -> io::Result<()> {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // One large record that arrives a byte at a time for four seconds.
            let _ = stream.write_all(&[0x16, 3, 3, 0x40, 0]);
            for _ in 0..200 {
                if stream.write_all(&[2]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let dialer = Dialer {
            source: std::net::Ipv4Addr::LOCALHOST,
            timeout: Duration::from_secs(1),
        };
        let target = SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port);
        let started = Instant::now();
        let result = connect(&dialer, target, Duration::from_millis(300));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(
            result.map(|_| ()).map_err(|error| error.kind()),
            Err(io::ErrorKind::TimedOut)
        );
        Ok(())
    }

    #[test]
    fn a_service_without_tls_is_not_reported_as_tls() -> io::Result<()> {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = (&stream).write_all(b"220 example ready\r\n");
            }
        });
        let dialer = Dialer {
            source: std::net::Ipv4Addr::LOCALHOST,
            timeout: Duration::from_secs(1),
        };
        let target = SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port);
        assert!(probe(&dialer, target)?.is_none());
        Ok(())
    }
}
