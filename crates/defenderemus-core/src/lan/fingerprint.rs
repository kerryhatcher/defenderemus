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

use serde::Serialize;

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
