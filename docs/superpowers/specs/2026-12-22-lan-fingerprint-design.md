# `lan-fingerprint`: identify a LAN device and report what it exposes

Status: approved 2026-12-22

## Intent

Given one IPv4 address on a directly connected subnet, answer two questions:
what is this device, and what should be done about the services it exposes?
The model case is a laptop that ignored ping and used a randomized MAC
address, so `lan-identify` could not say what it was.

Decided by the owner: identify unknown devices **and** act on exposure; broad
coverage; IPS alerts caused by the scan are acceptable; native Rust, with Nmap
as a pattern and not a dependency.

## Goals

- Work without root and without a ping reply.
- Show the evidence for every conclusion, with a confidence level.
- Give a mitigation for each exposure finding.
- Finish the default scan of a responsive host in about 30 seconds.

## Non-goals

- Subnet-wide or routed scanning. One on-link target per run.
- Raw-packet TCP/IP stack fingerprinting, which needs root.
- CVE matching. A build number is reported, not mapped to vulnerabilities.
- A scan form in the desktop app. Saved reports still appear in its search.

## Anti-goals

- No logins, password or community-string guesses, or exploit requests.
- No confident answer from thin evidence. "Unknown" is a valid result.
- No code or data copied from Nmap. Its license (NPSL) adds terms beyond the
  GPL. Signatures are written from protocol specifications and our own captures.

## Approaches

1. **Native Rust (chosen by the owner).** Fast, no external scanner, and full
   control of evidence. We maintain the probes and signatures, and recognize
   fewer products than Nmap at first.
2. **Run Nmap and interpret its XML.** Widest coverage for least code, but adds
   a dependency. In a live test it took 31 s and missed the name and build
   that a small native SMB probe returned in 0.2 s.
3. **Native scan, optional Nmap enrichment.** Two code paths and results that
   vary by machine.

## Command

    defenderemus lan-fingerprint --interface enp39s0 192.0.2.20

Existing link options apply (`--interface`, `--source`, `--json`), plus:

- `--ports 22,80,8000-8100` replaces the default TCP list.
- `--all-ports` scans TCP 1-65535. Conflicts with `--ports`.
- `--timeout-ms` sets the connection timeout (default 1000, range 100-10000).

Example output (illustrative):

    192.0.2.20 — Windows 11 24H2 or Windows Server 2025 (high confidence)
      Name: EXAMPLE-PC   MAC: 02:00:5e:00:53:01 (locally administered)
    Evidence
      445/tcp   SMB reports Windows 10.0 build 26100
      5357/tcp  HTTP Server: Microsoft-HTTPAPI/2.0
    Open ports
      135 msrpc  139 netbios-ssn  445 smb  5357 http
    Findings
      smb-signing-not-required (medium) 445/tcp
        Mitigation: Require SMB signing ...

## How it works

1. **Scope.** Reuse `Lan::check_peer_route` before sending anything. Bind
   sockets to the selected source address.
2. **TCP connect scan.** Bounded worker pool using `std::net`, at most 64
   connections at once. One retry after a timeout. Record open, closed, and no reply.
   The default list has a few hundred ports covering Windows, Linux/Unix,
   macOS, mobile, printers, cameras, NAS, media, IoT, routers, databases, and
   remote access. It includes 49664-49675.
3. **Service queries.** Each open port gets the probe for its usual service.
   Unrecognized ports get a banner read, then HTTP, then TLS.
4. **UDP queries.** Send valid requests to NetBIOS name service, mDNS, SSDP,
   and SNMPv3 engine discovery. Silence is recorded as no reply, never closed.
5. **Classify, assess, save.**

| Probe | Learns |
| --- | --- |
| SMB2 negotiate and NTLM challenge | Build, computer and domain name, dialects, signing |
| SMB1 negotiate | Whether SMBv1 is accepted |
| RDP negotiation | Whether Network Level Authentication is required |
| SSH, FTP, SMTP, Telnet and similar banners | Product, often the distribution |
| HTTP and HTTPS `GET /` | Status, `Server`, title, authentication realm |
| TLS | Certificate names, issuer, expiry; accepted versions |
| NetBIOS, mDNS, SSDP, SNMPv3 | Names, model, advertised services, vendor ID |

The NTLM exchange stops at the server's challenge. No credentials are sent.
SSDP description URLs are fetched only when they point back to the target.

## Identification

Each observation adds weight to a platform: Windows, Linux, Apple, Android,
BSD, network equipment, printer, camera, NAS, or other embedded. Direct
statements (an SMB build, an SSDP model) outweigh banners, which outweigh open
ports alone.

- **High:** a direct statement with no strong conflict.
- **Medium:** two independent agreeing clues.
- **Low:** port patterns or one weak clue.
- **Unknown:** nothing useful, or an unresolved conflict.

Conflicts are shown, since they may mean a proxy, a virtual machine, or Samba.
Samba also answers SMB and can report a Windows-style version, so an SMB
version counts as direct Windows evidence only when other clues do not suggest
Samba. Client and server editions that share a build are both named.

## Exposure findings

Each has a stable rule name, severity, port, evidence, and mitigation:

- **High:** SMBv1 accepted; Telnet; Docker API without TLS; Android debugging (ADB).
- **Medium:** SMB signing not required; RDP without NLA; FTP; VNC; TLS 1.0/1.1;
  database ports reachable.
- **Low:** NetBIOS; SMB or RPC reachable; expired certificate; admin page over
  plain HTTP.

Wording states what was observed. A reachable database is "reachable", not
"unauthenticated". `lan-crypto` remains the detailed SSH and TLS policy check,
and the report suggests it for those ports.

## Safety and reliability

- The target is untrusted. Every reply has a size cap and a deadline, all
  offsets are bounds-checked, and terminal output is escaped.
- One failed probe is recorded in the report and does not stop the others.
- A target with no replies gives an inconclusive report, not "no exposure".
- The MAC is read before and after. A change marks the report inconclusive,
  since the address may have moved to another device.

## Code and storage

- `defenderemus-core/src/lan/fingerprint.rs` with submodules for scanning,
  each protocol family, classification, and exposure rules. Parsers are
  functions over byte slices, separate from sockets.
- `defenderemus/src/lan_fingerprint.rs` for arguments and output.
- Saved in the existing `lan_scans` table with method `fingerprint`. No migration.
- TLS uses `rustls`, already the preferred library in `deny.toml`. The probe
  accepts any certificate because it only inspects them. Old TLS versions,
  which `rustls` lacks, are checked with a minimal ClientHello. A small X.509
  parser crate is allowed. `socket2` binds the source address before connecting,
  which `std` cannot do. Everything else uses `std`.
- Core keeps its Rust 1.85 minimum.

## Testing

- Fixtures for every parser, including truncated, oversized, and hostile input.
  Fixtures use invented names and documentation addresses.
- Table tests for classification: Windows, Linux with Samba, a printer, a
  router, conflicting clues, and no evidence.
- Loopback listeners for scan states, timeouts, and slow replies.
- `just ci`, then one live run on the model device with a temporary report
  directory.

## Documentation

Update `docs/usage.md`, `README.md`, and the LAN research notes. Extend the
`AGENTS.md` LAN rule, which currently permits only discovery and cryptography
checks, to cover fingerprinting of one explicit on-link target.

## Left to the builder

Exact port list, evidence weights, crate versions, and text layout.
