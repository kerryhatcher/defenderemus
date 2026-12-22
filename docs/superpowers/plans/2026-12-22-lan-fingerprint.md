# LAN Fingerprint Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `defenderemus lan-fingerprint`, which identifies one on-link device from its open ports and service replies, and reports exposure findings with mitigations.

**Architecture:** A bounded TCP connect scan feeds per-protocol probes. Each probe is a thin socket function around a pure parser that returns a typed reply. Classification and exposure rules are pure functions over those replies.

**Tech Stack:** Rust, `std::net`, `socket2`, `rustls` (ring), `x509-cert`, existing serde/clap/rusqlite.

**Spec:** `docs/superpowers/specs/2026-12-22-lan-fingerprint-design.md`

## Global Constraints

- Core builds on Rust 1.85.0; the CLI on 1.98.0. `unsafe_code` is denied. Clippy pedantic is clean.
- No code or data copied from Nmap (NPSL).
- No logins, password or community-string guesses, or exploit requests.
- One target per run, checked by `Lan::check_peer_route` before any packet. Sockets bind to `Lan::source`.
- At most 64 concurrent connections. Default timeout 1000 ms, range 100-10000. One retry, only after a timeout.
- Every reply: at most 64 KiB and a total deadline of 5 s. Every parser takes `&[u8]`, never panics, and returns `Option`.
- Fixtures use invented names and RFC 5737 addresses. Live runs use a temporary `--report-dir`.
- Dependencies: `socket2 = "0.6"`; `rustls = { version = "0.23", default-features = false, features = ["std", "ring", "tls12"] }`; `x509-cert = { version = "0.2", default-features = false, features = ["std"] }`. Update `Cargo.lock` with the pinned toolchain.
- Builds queue on a machine-wide lock. Run one filtered `nextest` command per check. Do not set `CARGO_UNLIMITED`.
- All paths below are under `crates/defenderemus-core/src/lan/` unless they start with `crates/` or `docs/`.

## Review Focus

1. A service that sends one byte at a time forever: the probe ends at its total deadline (Task 1).
2. Linux with Samba on 139/445: reported as Linux/Unix, not Windows (Task 5).
3. A device that drops everything: "Unknown" and inconclusive, not "no exposure" (Task 6).
4. Terminal escape codes in a banner, title, or certificate name: escaped in text output (Task 6).
5. The IP moves to another MAC during the scan: the report is inconclusive (Task 6).

## Files

| File | Responsibility |
| --- | --- |
| `fingerprint.rs` | Report types and `fingerprint()` orchestration |
| `fingerprint/net.rs` | Source-bound connect, bounded reads, TCP scan |
| `fingerprint/ports.rs` | Default ports, labels, port-list parsing |
| `fingerprint/smb.rs`, `rdp.rs`, `http.rs`, `tls.rs`, `banner.rs`, `udp.rs` | One protocol family each: request, parser, probe |
| `fingerprint/classify.rs` | Platform, confidence, evidence |
| `fingerprint/exposure.rs` | Exposure rules |
| `crates/defenderemus/src/lan_fingerprint.rs` | Arguments, saving, output |

---

### Task 1: Port list and TCP scan

**Files:** Create `fingerprint.rs`, `fingerprint/net.rs`, `fingerprint/ports.rs`. Modify `lan.rs` (`pub mod fingerprint;`), the core `Cargo.toml` (`socket2`), and `Cargo.lock`.

**Interfaces produced:**
- `net::Dialer { source: Ipv4Addr, timeout: Duration }`, `Copy`; `fn connect(&self, SocketAddrV4) -> io::Result<TcpStream>`; `fn udp(&self) -> io::Result<UdpSocket>`
- `net::read_until(stream: &mut impl Read, max: usize, deadline: Instant, done: impl Fn(&[u8]) -> bool) -> Vec<u8>`: returns what arrived
- `net::scan(&Dialer, Ipv4Addr, &[u16]) -> io::Result<Vec<PortResult>>`, sorted by port
- `pub struct PortResult { pub port: u16, pub state: PortState }`; `pub enum PortState { Open, Closed, NoReply, Error }`
- `ports::DEFAULT_TCP: &[u16]`; `ports::label(u16) -> Option<&'static str>`; `pub fn ports::parse(&str) -> Result<Vec<u16>, String>`

- [ ] **Step 1: Write failing tests**
  - `parses_ranges_and_rejects_bad_ports`: `parse("80,22,8000-8002,80") == Ok(vec![22,80,8000,8001,8002])`; `""`, `"0"`, `"65536"`, `"90-80"`, `"a"` are errors.
  - `default_ports_are_sorted_unique_and_cover_platforms`: strictly increasing; contains 22, 23, 80, 135, 139, 443, 445, 554, 631, 2375, 3389, 5357, 5555, 5900, 8009, 8291, 9100, 32400, 49664..=49675, 62078; length 200..=500.
  - `scan_separates_open_from_closed`: loopback listener is `Open`; a port bound then dropped is `Closed`.
  - `drip_feed_stops_at_the_deadline`: a listener writes one byte every 20 ms; a 200 ms deadline returns a nonempty result in under 1 s.
  - `read_stops_at_the_size_limit`: a 10-byte limit on a 100-byte reply returns 10 bytes.
- [ ] **Step 2:** `cargo nextest run -p defenderemus-core fingerprint` fails to compile.
- [ ] **Step 3: Implement.** Scan with `std::thread::scope`, `min(64, ports.len())` workers and an `AtomicUsize` index, as in `ping_targets`. Refused is `Closed`; timeout and host/network unreachable are `NoReply`; anything else is `Error`. Before each read, set the socket timeout to the smaller of 250 ms and the time remaining.
- [ ] **Step 4:** Rerun; all pass.
- [ ] **Step 5:** Commit `feat(lan): add a bounded TCP connect scan`.

### Task 2: SMB and RDP

**Files:** Create `fingerprint/smb.rs`, `fingerprint/rdp.rs`.

**Interfaces produced:**
- `pub struct SmbInfo { pub dialect: Option<u16>, pub signing_required: Option<bool>, pub smb1: Option<bool>, pub version: Option<(u8, u8, u16)>, pub netbios_name, pub dns_name, pub domain: Option<String> }` (`Default`)
- `smb::probe(&Dialer, SocketAddrV4) -> io::Result<SmbInfo>`; parsers `parse_negotiate(&[u8]) -> Option<(u16, bool)>`, `parse_challenge(&[u8]) -> Option<SmbInfo>`, `parse_smb1(&[u8]) -> Option<bool>`
- `pub struct RdpInfo { pub nla_required: Option<bool> }`; `rdp::probe(..) -> io::Result<RdpInfo>`; `rdp::parse(&[u8]) -> Option<RdpInfo>`

- [ ] **Step 1: Write failing tests** with byte builders in the test module.
  - `challenge_yields_build_and_names`: version (10, 0, 26100), NetBIOS `EXAMPLE-PC`, DNS `example-pc.example`.
  - `negotiate_reads_dialect_and_signing`: security mode 1 gives `(0x0302, false)`; mode 3 gives `true`.
  - `smb1_requires_an_accepted_dialect`: index 0 is `Some(true)`; 0xffff is `Some(false)`; an SMB2 reply is `None`.
  - `rdp_distinguishes_nla`: failure code 5 (`HYBRID_REQUIRED_BY_SERVER`) is `Some(true)`; selected protocol 0 or 1 is `Some(false)`.
  - `every_truncation_is_safe`: every prefix of every fixture, and each fixture with length and offset fields set to 0xff, returns without a panic.
- [ ] **Step 2:** `cargo nextest run -p defenderemus-core fingerprint::smb fingerprint::rdp` fails.
- [ ] **Step 3: Implement** from MS-SMB2 2.2.3-2.2.6, MS-NLMP 2.2.1.2, and MS-RDPBCGR 2.2.1.1-2.2.1.2. Offer SMB2 dialects 0x0202, 0x0210, 0x0300, 0x0302. Send an NTLM type 1 message in SPNEGO, read the type 2 challenge, then close; never build a type 3. Test SMBv1 on a second connection offering only `NT LM 0.12`; a closed connection is `Some(false)`, a timeout `None`. For RDP, request TLS only (protocol 1), so a server that insists on NLA says so. Read integers through a bounds-checked helper using `slice::get`.
- [ ] **Step 4:** Rerun; all pass.
- [ ] **Step 5:** Commit `feat(lan): read SMB and RDP service details`.

### Task 3: HTTP, TLS, and banners

**Files:** Create `fingerprint/http.rs`, `fingerprint/tls.rs`, `fingerprint/banner.rs`. Modify the core `Cargo.toml` (`rustls`, `x509-cert`) and `Cargo.lock`.

**Interfaces produced:**
- `pub struct HttpInfo { pub status: u16, pub server, pub title, pub realm, pub location: Option<String> }`; `http::get(&mut (impl Read + Write), host: Ipv4Addr, path: &str) -> Option<(HttpInfo, Vec<u8>)>`, where the `Vec` is the body; `http::parse(&[u8]) -> Option<HttpInfo>`
- `pub struct TlsInfo { pub subject, pub issuer: Option<String>, pub names: Vec<String>, pub not_after_unix_seconds: Option<i64>, pub legacy_versions: Vec<&'static str> }`; `tls::probe(&Dialer, SocketAddrV4) -> io::Result<Option<(TlsInfo, Option<HttpInfo>)>>`; `tls::legacy_hello(minor: u8) -> Vec<u8>`; `tls::accepts(&[u8], minor: u8) -> Option<bool>`
- `banner::read(&Dialer, SocketAddrV4) -> io::Result<Option<String>>`; `banner::clean(&[u8]) -> Option<String>`

- [ ] **Step 1: Write failing tests**
  - `parses_server_title_and_realm`: mixed-case headers, `<TITLE>\n Example &amp; Co </TITLE>` becomes `Example & Co`, `WWW-Authenticate: Basic realm="Example"` gives `Example`; non-HTTP bytes are `None`.
  - `redirects_are_recorded_not_followed`: a loopback server returns 302 and sees exactly one request.
  - `banner_strips_telnet_negotiation`: `FF FD 18` + `login: ` becomes `login: `; empty input is `None`; output is capped at 512 characters.
  - `legacy_hello_is_well_formed`: record and handshake lengths match the buffer, version bytes are `03 01` and `03 02`.
  - `server_hello_must_match_the_requested_version`: matching ServerHello is `Some(true)`; alert is `Some(false)`; garbage is `None`.
  - `certificate_names_and_expiry_are_read`: a checked-in self-signed DER fixture for `device.example`, generated with `openssl req -x509`; its private key is not kept.
- [ ] **Step 2:** `cargo nextest run -p defenderemus-core fingerprint::http fingerprint::tls fingerprint::banner` fails.
- [ ] **Step 3: Implement.** Use HTTP/1.0 with `Connection: close`. The certificate verifier accepts any certificate, is private to `tls.rs`, and has a comment saying it inspects and never trusts. When modern TLS fails but a legacy hello succeeds, still return `TlsInfo` with the legacy versions. Try legacy versions 1.0 and 1.1 on separate connections.
- [ ] **Step 4:** Rerun, then `cargo deny --locked check`; both pass.
- [ ] **Step 5:** Commit `feat(lan): read HTTP, TLS and banner details`.

### Task 4: UDP queries

**Files:** Create `fingerprint/udp.rs`.

**Interfaces produced:**
- `pub struct UdpInfo { pub netbios_names: Vec<String>, pub mdns_services: Vec<String>, pub ssdp: Option<SsdpInfo>, pub snmp_enterprise: Option<u32> }` (`Default`)
- `pub struct SsdpInfo { pub server, pub location, pub friendly_name, pub manufacturer, pub model: Option<String> }`
- `udp::probe(&Dialer, Ipv4Addr) -> UdpInfo`; `udp::local_url(&str, Ipv4Addr) -> Option<(SocketAddrV4, String)>`

- [ ] **Step 1: Write failing tests**
  - `reads_names_services_and_engine_id`: one fixture each for a NetBIOS node status reply, an mDNS PTR reply for `_ipp._tcp.local`, and an SNMPv3 report with enterprise 8072.
  - `dns_pointer_loops_end`: a self-referencing compression pointer returns no services.
  - `ssdp_urls_must_match_the_target`: for target 192.0.2.10, `http://192.0.2.10:80/d.xml` is accepted; another host, a hostname, `https`, and `http://192.0.2.10@198.51.100.1/` are `None`.
  - `replies_from_other_hosts_are_ignored`: a loopback reply from an unexpected source address yields nothing.
  - `every_truncation_is_safe`: as in Task 2.
- [ ] **Step 2:** `cargo nextest run -p defenderemus-core fingerprint::udp` fails.
- [ ] **Step 3: Implement** from RFC 1002, 6762, and 3414, and UPnP 1.1. Send unicast to ports 137, 5353, 1900, and 161, all from one thread per protocol, waiting 1.5 s each. Extract the three SSDP description fields by tag search with a 64 KiB limit; do not add an XML parser. SNMP sends only the empty discovery message.
- [ ] **Step 4:** Rerun; all pass.
- [ ] **Step 5:** Commit `feat(lan): query UDP discovery services`.

### Task 5: Classification and exposure rules

**Files:** Create `fingerprint/classify.rs`, `fingerprint/exposure.rs`. Modify `fingerprint.rs` (types).

**Interfaces:**
- Consumes the reply types from Tasks 1-4.
- Produces, in `fingerprint.rs`:
  - `pub struct Service { pub port: u16, pub label: Option<&'static str>, pub reply: Reply, pub error: Option<String> }`
  - `pub enum Reply { None, Banner(String), Http(HttpInfo), Tls { tls: TlsInfo, http: Option<HttpInfo> }, Smb(SmbInfo), Rdp(RdpInfo) }`
  - `pub enum Platform { Windows, Linux, Apple, Android, Bsd, NetworkEquipment, Printer, Camera, Nas, Embedded, Unknown }`
  - `pub enum Confidence { High, Medium, Low, Unknown }`; `pub enum Severity { High, Medium, Low }`
  - `pub struct Clue { pub platform: Platform, pub strength: Strength, pub source: String, pub detail: String }`; `pub enum Strength { Port, Banner, Direct }`
  - `pub struct Identity { pub platform: Platform, pub description: String, pub name: Option<String>, pub confidence: Confidence, pub evidence: Vec<Clue>, pub conflicts: Vec<Clue> }`
  - `pub struct Exposure { pub rule: &'static str, pub severity: Severity, pub port: u16, pub evidence: String, pub mitigation: &'static str }`
- `classify::classify(&[Service], &UdpInfo, vendor: Option<&str>) -> Identity`; `classify::windows_release(build: u16) -> Option<&'static str>`; `exposure::assess(&[Service], now_unix_seconds: i64) -> Vec<Exposure>`

- [ ] **Step 1: Write failing classification tests**
  - `windows_build_is_high_confidence`: SMB (10, 0, 26100) plus `Microsoft-HTTPAPI/2.0` is Windows, `High`, description `Windows 11 24H2 or Windows Server 2025`.
  - `samba_is_not_windows`: SMB (6, 1, 0) plus `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13` is Linux; the description contains `Ubuntu`.
  - `printer_and_router_are_recognized`: ports 631 and 9100 with an SSDP or HTTP printer model is Printer; RouterOS on 8291 with a `MikroTik` banner is NetworkEquipment.
  - `ports_alone_are_low_confidence`: 135 and 445 open with no replies is Windows, `Low`.
  - `conflicting_direct_clues_are_unknown`: a Windows SMB build and an SSDP model naming a camera give `Unknown`, with both listed.
  - `no_evidence_is_unknown`.
- [ ] **Step 2: Write failing exposure tests:** a table test that each rule fires on its trigger and stays silent on the safe counterpart.

| Rule | Severity | Trigger |
| --- | --- | --- |
| `smb1-accepted` | High | `smb1 == Some(true)` |
| `telnet-open` | High | 23 or 2323 open with a banner |
| `docker-api-plaintext` | High | 2375 answers HTTP |
| `adb-reachable` | High | 5555 open and no other service recognized |
| `smb-signing-not-required` | Medium | `signing_required == Some(false)` |
| `rdp-without-nla` | Medium | `nla_required == Some(false)` |
| `ftp-open` | Medium | 21 open with a `220` banner |
| `vnc-reachable` | Medium | banner starts `RFB ` |
| `tls-legacy-version` | Medium | `legacy_versions` not empty |
| `database-reachable` | Medium | 1433, 1521, 3306, 5432, 6379, 9200, 11211, or 27017 open |
| `netbios-reachable` | Low | 139 open |
| `smb-reachable`, `rpc-reachable` | Low | 445 open; 135 open |
| `certificate-expired` | Low | `not_after < now` |
| `http-admin-plaintext` | Low | plain HTTP with a `realm`, or a title containing `login` or `admin` |

- [ ] **Step 3:** `cargo nextest run -p defenderemus-core fingerprint::classify fingerprint::exposure` fails.
- [ ] **Step 4: Implement.** SMB version (6, 1, 0) is Samba's fixed value and counts as a Linux/Unix banner clue; any other version is direct Windows evidence unless a banner names Samba. Confidence follows the spec. Clues from the same port count once. Name order: SMB DNS, SMB NetBIOS, NetBIOS query, SSDP friendly name. Builds: 7601, 9200, 9600, 10240, 14393, 17763, 19041-19045, 20348, 22000, 22621, 22631, 26100, 26200; each text names both client and server where they share a build. Unlisted builds print `Windows build N`. Verify the table against Microsoft's release pages and cite them in `docs/sources.md`. Evidence for `adb-reachable` and `database-reachable` says the port is reachable and the service was inferred from its number.
- [ ] **Step 5:** Rerun; all pass.
- [ ] **Step 6:** Commit `feat(lan): classify devices and assess exposed services`.

### Task 6: Command, output, and documentation

**Files:** Modify `fingerprint.rs`. Create `crates/defenderemus/src/lan_fingerprint.rs`. Modify `crates/defenderemus/src/{lib,cli}.rs`, `crates/defenderemus/tests/cli.rs`, `AGENTS.md`, `README.md`, `docs/usage.md`, `docs/research/lan-investigation.md`, `docs/sources.md`.

**Interfaces produced:**
- `pub struct Options { pub ports: Vec<u16>, pub timeout: Duration }`
- `pub struct FingerprintReport { pub scanned_at_unix_seconds: u64, pub interface: String, pub subnet: String, pub target: Ipv4Addr, pub status: CheckStatus, pub mac: Option<NeighborClue>, pub identity: Identity, pub services: Vec<Service>, pub udp: UdpInfo, pub closed: usize, pub no_reply: Vec<u16>, pub findings: Vec<Exposure>, pub notes: Vec<String> }`
- `fingerprint::fingerprint(&Lan, Ipv4Addr, &Options) -> io::Result<FingerprintReport>`
- `fn status(before: Option<&str>, after: Option<&str>, answered: bool) -> (CheckStatus, Vec<String>)`

- [ ] **Step 1: Write failing core tests**
  - `silence_is_inconclusive`: `status(None, None, false)` is `Inconclusive`, with a note that no reply does not mean nothing is exposed.
  - `changed_mac_is_inconclusive`: two different MACs give `Inconclusive` and a note naming both.
  - `steady_answers_complete`: the same MAC and `answered` give `Completed`.
- [ ] **Step 2: Write failing CLI tests**
  - Extend `rejects_invalid_lan_limits_before_collection` with `lan-fingerprint` cases `--timeout-ms 99` and `--ports 0`, each with target `192.0.2.1`.
  - `all_ports_conflicts_with_ports`: exit code 2.
  - Unit test `text_output_escapes_remote_strings`: a banner with `\x1b[2J` prints no raw escape byte.
- [ ] **Step 3:** `cargo nextest run --workspace fingerprint lan_limits all_ports text_output` fails.
- [ ] **Step 4: Implement.** Order: route check, MAC via `identity::identify`, TCP scan, service and UDP probes (at most 16 at once), MAC again, classify, assess. Dispatch: 445 SMB; 139 label only; 3389 RDP; `linux::conventional_tls_port` ports TLS first; 9100 label only, since bytes sent there can print; everything else banner, HTTP, then TLS, stopping at the first reply. Probe errors go in `Service::error`. `--ports` limits the scan to its list; an SSDP description URL on the target may add one HTTP request. Save with method `fingerprint` through `save_lan_report`. Text follows the spec's example, prints `Coverage:` notes as `lan-crypto` does, and suggests `lan-crypto` for SSH and TLS ports.
- [ ] **Step 5:** Rerun; all pass.
- [ ] **Step 6: Document.** Usage section with example, options, and limits; one README sentence; research notes on evidence strength; the `AGENTS.md` rule becomes: "Limit LAN discovery, fingerprinting, and explicitly targeted LAN cryptography checks to a directly connected subnet. Fingerprint one explicit target per run and never send credentials."
- [ ] **Step 7:** `just ci` passes.
- [ ] **Step 8: Live check.** Run against the model device with a temporary `--report-dir`. Expect Windows, high confidence, build 26100, `smb-signing-not-required`, and about 30 seconds or less. Keep its name and addresses out of commits.
- [ ] **Step 9:** Commit `feat(lan): add the lan-fingerprint command`.
