# Defenderemus guide

Defenderemus is a toolkit for network defenders to identify and track software
updates and configuration changes. The Cargo workspace contains three crates.

- `defenderemus` provides the command-line interface.
- `defenderemus-core` exposes the audit and its structured report types.
- `defenderemus-desktop` provides the Slint desktop application.

## Use the desktop application

```sh
cargo run --locked -p defenderemus-desktop
cargo run --locked -p defenderemus-desktop -- --report-dir /path/to/reports
```

The desktop opens the CLI database at `~/.defenderemus/defenderemus.sqlite3`
by default. It upgrades older databases to schema 7 and backfills a SQLite
FTS5 index. CLI writes and desktop scans update the index in the same
transaction as the report. Use current CLI and desktop builds with the upgraded
database.

- **Overview** shows record totals, check coverage, recent host finding counts,
  and outcomes from the latest saved Kubernetes scan. Compare two audit IDs
  from the same host to review changes in findings and installed packages.
- **Explore records** searches findings, checks, package snapshots, triage,
  LAN and investigation reports, exploitability scans and findings, and
  individual Kubernetes observations.
  Filter by record type or by host audit ID. Enable **FTS5 syntax** for
  expressions such as `"key exchange" OR openssh*`. Open a match to inspect
  its JSON. Export the filtered results as CSV or the selected record as JSON
  to a new local file.
- **Run a scan** starts a localhost audit, Kubernetes audit, LAN discovery,
  passive LAN capture, targeted LAN cryptography check, or on-link
  exploitability assessment in the background. The CLI and desktop share scan
  validation and limits. Desktop Kubernetes scans are stored as investigation
  reports and can be opened with `investigation-show` in the CLI.

The desktop uses Slint's Winit backend with software rendering. Native scan
collection requires Linux and the same tools and privileges as the CLI.

## Audit Git repositories

The repository scanners use Rust libraries and read-only HTTP APIs. Set
`GITHUB_TOKEN` for private GitHub repositories and security endpoints; set
`FORGEJO_TOKEN` for private Forgejo repositories. The desktop application inherits
these variables when it starts. Choose the corresponding scan in **Run a scan**,
then review the saved report under **Explore records → Investigations**.

```sh
cargo run --locked -- github-audit OWNER
cargo run --locked -- forgejo-audit https://code.kerryhatcher.com OWNER
cargo run --locked -- forgejo-audit --organization https://code.kerryhatcher.com OWNER
cargo run --locked -- repos-local /home/USER
```

Append `--json` to export the report. Reports are also saved in the SQLite
database and can contain sensitive information about private repositories.
GitHub scans collect repository security advisories, Dependabot alerts and pull
requests, security-related issues, and code and secret scanning alerts when the
token has access. Forgejo scans collect security-related issues. API failures
are reported as coverage gaps.

All three scan types read supported dependency lockfiles and send package names,
versions, and ecosystems to the public OSV service for vulnerability matching.
The report identifies advisories and fixed versions when OSV provides them.
Current coverage includes crates.io packages in `Cargo.lock`, npm
`package-lock.json` and `npm-shrinkwrap.json`, `go.sum`, registry packages in
`uv.lock` from PyPI, and pinned entries in `requirements.txt`, `requirements-*.txt`,
`requirements_*.txt`, and `.txt` files inside a `requirements` directory.
Requirements includes and constraints are reported but not resolved; unpinned
requirements and Git or URL dependencies are not checked. uv lockfiles can
include packages for multiple platforms, all of which are checked. Other
lockfile formats are not checked. A missing or unsupported lockfile is not proof
that the project is free of vulnerable dependencies. Package names and versions
from private repositories are disclosed to OSV during a scan. Local discovery
skips symbolic links and reports inaccessible directories.

The GitHub Dependabot configuration review checks for common manifest ecosystems
and required fields. It does not fully validate directory coverage, ignored
dependencies, or successful update runs. Dependabot security updates and alerts
are configured separately from version-update configuration.

## Audit Kubernetes versions

```sh
cargo run --locked -- k8s-audit
cargo run --locked -- k8s-audit --registry registry.example.com:5000 --json > k8s-report.json
```

Run this on Linux with `kubectl` on `PATH`. The command reads every context
in kubectl's effective kubeconfig, including files loaded through `KUBECONFIG`.
It uses the credentials and auth helpers for each context. It leaves the
current context and cluster resources unchanged. The report goes to stdout.

- The audit compares the control plane and kubelets with the latest stable
  upstream Kubernetes release using `curl`. Managed distributions and
  node pools can have their own version and upgrade policies.
- Image inventory covers Pods and built-in workload templates for Deployments,
  StatefulSets, DaemonSets, ReplicaSets, ReplicationControllers, Jobs, and
  CronJobs, including scaled-to-zero templates. It includes regular, init, and
  ephemeral container references and records where each image is used in JSON.
  On a cluster-wide permission denial, it tries the namespaces it can list,
  or the context's namespace when namespace listing is denied.
- The audit uses `crane ls` with local registry credentials to compare tags.
  It queries Docker Hub, GHCR, GCR, Quay, the Kubernetes registry, Microsoft
  Container Registry, and Amazon ECR Public by default. Add other hosts
  with repeatable `--registry HOST` options. Lookups send repository names
  to their respective registries and retrieve tag metadata.
- Image checks compare numeric release tags with the same number of version
  components, optional `v` prefix, and matching supported variant suffixes
  such as `-alpine` or `-bookworm`. Digest pins, `latest`, and unrecognized
  tag formats remain unchecked. The audit uses declared references, so cached
  or republished tags can differ from what a pod is running. Packages inside
  images and application versions absent from the tag are outside its coverage.

Consult the reported coverage when a context, resource, or registry cannot
be read. A newer upstream version or image tag is a review item. Check upgrade
compatibility for the target environment before acting.

### Service exposure

The exposure inventory covers LoadBalancer, NodePort, and external IP
Services, Ingress, Gateway listeners, and Traefik HTTP and TCP routes.
It records configured TLS and passthrough separately from hints based on
protocol fields, port names, conventional ports, and Traefik entry-point names.
Addresses and hostnames come from Kubernetes resources. The command uses
API reads and does not connect to the listed endpoints or read TLS Secrets.
Reachability, public access, certificate validity, negotiated protocol versions,
and ciphers require a separate check.

## Audit the local host

```sh
cargo run --locked -- audit-localhost
cargo run --locked -- audit-localhost --ssh-port 2222 --tls-port 443 --json
```

The Linux audit follows actions 1, 2, and 5 of
[NSA advisory PP-26-4956](immediate-actions-to-push-toward-post-quantum.md).

- It uses `ss` to flag TCP listeners on common SSH and TLS ports for inventory
  review. The port is a hint. Confirm the service, owner, exposure, and protocol.
- On SSH port 22 by default, it records the running server's advertised
  software version, key exchanges, host-key algorithms, ciphers, and MACs on
  IPv4 and IPv6 loopback. Use repeatable `--ssh-port` options for other ports.
  The OpenSSH client stops before user authentication. The audit flags selected
  legacy algorithms and offers without a recognized hybrid post-quantum key
  exchange for review. Version banners are inventory evidence and can differ
  from package versions. SSH offers cover settings visible to the loopback
  client, including available host-key types. Authentication policy and host
  certificate trust are outside the check.
- It inventories installed packages using RPM on Fedora, dpkg on Ubuntu and
  Debian, and pacman on SteamOS. Each snapshot records the distro ID and
  release, package manager, and package names, native versions, and
  architectures. Package update checks run separately. Fedora uses cached
  DNF5 metadata, and Ubuntu and Debian use an APT upgrade simulation. Cache age,
  excluded packages, and APT dependency changes can affect coverage.
  SteamOS inventories installed crypto packages through pacman and directs
  operators to Steam's Software Updates screen for image update status.
  Other Linux distributions still get listener and protocol checks.
- With `--tls-port`, it uses OpenSSL to attempt TLS 1.3 on IPv4 and IPv6 loopback
  and tries TLS 1.2 if TLS 1.3 was not observed. Only a positive TLS 1.2
  negotiation paired with an unobserved TLS 1.3 negotiation produces a finding.
  The probe uses the default virtual host and does not validate certificate
  trust, verify a PQC profile, or test every supported protocol.

The audit requires no elevated privileges. It uses `/usr/bin/timeout` to bound
external checks and records unavailable or inconclusive checks in the report.
It neither installs updates nor refreshes package metadata.

Each run saves an audit, its package snapshot, findings, and check outcomes to
`~/.defenderemus/defenderemus.sqlite3`. Use `--report-dir` to put the database
in another directory. `--json` still prints the current report to stdout.
Compare finding IDs across audits for the same host. A missing finding can
reflect a coverage gap, so confirm mitigation before closing it. A completed
audit exits successfully even if it contains findings.

The JSON report includes `package_inventory` with the snapshot or `null` when
the inventory cannot run. Check the `installed_package_inventory` outcome
before comparing snapshots. A partial collection is reported as inconclusive.
Snapshots cover the native package database. Repository origin, manually
installed binaries, application dependency scans, and CVE matching are outside
this inventory. The next audit upgrades an existing SQLite database to the current
schema and preserves its history. Earlier audits have no package snapshot. Back up
the database before upgrading if you need to keep using a CLI that expects
schema 1.

To see a package's recorded versions across audits, query the SQLite database.

```sh
sqlite3 "$HOME/.defenderemus/defenderemus.sqlite3" \
  "SELECT audit_id, name, version, architecture FROM installed_packages
   WHERE name = 'openssh-server' ORDER BY audit_id;"
```

`~/.defenderemus/config.toml` is reserved for future settings.


### Audit history

List recent audits and their finding counts with `defenderemus audit-list`.
Use `--limit` to set the number of rows and `--json` for structured output.
Export a saved audit as JSON with `defenderemus audit-show [AUDIT_ID]`.
Omit the ID to export the latest audit.
Browse installed packages with `defenderemus package-list --name-prefix openssh`.
Use `--audit-id` to select an earlier snapshot.
Compare two complete snapshots with `defenderemus package-diff OLD_ID NEW_ID`.
The command requires matching host and inventory scope and preserves parallel
installed versions of a package.
Export inventory and its collection status with `defenderemus package-export --audit-id AUDIT_ID > packages.csv`.
Review saved findings and suggested mitigations with `defenderemus finding-list`.
Use `--kind update-available` to focus on candidate updates.
Use `defenderemus finding-diff OLD_ID NEW_ID` to see new, changed, and
unobserved findings alongside gaps in the later audit. An unobserved finding
still needs verification before you close it.

Record a decision with `defenderemus finding-triage FINDING_ID --status in-progress --note "Patch scheduled"`.
Use `--audit-id` to reference an earlier observation. Each decision is appended
with its note, time, and source audit. Historical observations are preserved.
Review those decisions with `defenderemus triage-history [FINDING_ID]`. Use
`--latest-only` for current decisions or `--audit-id` to select a stored host.
Check the SQLite database and its audit references with `defenderemus verify-db`.
A failed verification exits with status 1. Use `--json` for structured results.

## Verify on each distribution

Run the same `audit-localhost --json` command on each target OS and check the
`distro`, package, and `loopback_ssh` results. These fixture tests can also run
on any build host, without the target distribution or its package manager.

```sh
cargo test --locked -p defenderemus-core fedora
cargo test --locked -p defenderemus-core ubuntu
cargo test --locked -p defenderemus-core steamos
cargo test --locked -p defenderemus-core linux::ssh
```

See [sources](sources.md) for the advisory, platform references, and
threat intelligence links.

## Discover local Ethernet peers

Select an interface shown by `ip -4 address show` and run these commands on a
LAN you manage. Replace `enp39s0` with the interface name.

```sh
cargo run --locked -- lan-discover --interface enp39s0
cargo run --locked -- lan-capture --interface enp39s0 --seconds 30 --pcap lan-headers.pcap
```

- `lan-discover` sends one ICMP echo request per usable peer on the selected
  interface's directly connected IPv4 subnet. It excludes local addresses,
  skips subnet broadcast addresses, and runs up to 16 probes concurrently.
  The default limit is 1,024 peers. Raise `--max-hosts` deliberately on a
  larger subnet, and pass `--source` when the interface has multiple IPv4
  addresses. The Linux iputils `ping` utility is required.
- `lan-capture` uses `tcpdump` with the caller's existing capture permissions.
  It transmits no packets and observes inbound Ethernet ARP and IPv4 traffic
  visible to the interface without requesting promiscuous mode. It can find
  senders that ignore ping. Quiet peers and unicast between other switch ports
  may be invisible. IPv6 and tagged Ethernet frames are outside this check.
- `--pcap` creates a new Wireshark-readable file containing Ethernet and
  ARP or base IPv4 headers for observed peers. Application and transport
  payloads are excluded. A capture stops at its time limit or packet limit.

Both commands accept `--json` and save a summary to the `lan_scans` table in
the usual report database. The database stores addresses and observations.
Packet bytes are kept only in an explicitly requested PCAP export.

## Fingerprint a LAN device

Identify one device on a directly connected IPv4 subnet you manage, and list
the services it exposes with suggested fixes. Replace the example interface
and address.

```sh
cargo run --locked -- lan-fingerprint --interface enp39s0 192.0.2.20
cargo run --locked -- lan-fingerprint --interface enp39s0 --ports 22,80,8000-8100 192.0.2.20
cargo run --locked -- lan-fingerprint --interface enp39s0 --all-ports --json 192.0.2.20
```

- The default list has a few hundred TCP ports used by computers, phones,
  printers, cameras, storage, and network equipment. `--ports` replaces it
  and `--all-ports` scans 1 to 65535. The scan needs neither root nor a ping
  reply. Raise `--timeout-ms` for a slow wireless device. The default scan
  usually takes under 30 seconds. `--all-ports` can take over half an hour
  when the device silently drops connections. Service queries stop starting
  after 60 seconds, and the report counts any that were missed. Silent ports
  are tried again at the end, which helps when a device wakes from sleep.
- Open ports are asked what they are using SMB, RDP, TLS, HTTP, or the
  service's own banner. NetBIOS, mDNS, SSDP, and SNMPv3 discovery are asked
  over UDP. The command never logs in, guesses passwords, or sends exploit
  requests. Raw printer ports 9100 to 9107 receive no data because they can
  print it.
- The identity is a best guess with its evidence. High confidence means the
  device described itself. Low confidence means only port patterns or one
  weak clue. Clues that disagree are listed as conflicting evidence. Any
  device can send false information about itself.
- Findings state what was observed. "Reachable" means the port accepts
  connections from this host. It does not mean the service lacks a password.
  A Windows build is not checked for missing updates.
- UDP silence and TCP ports without a reply leave exposure unknown. If the
  address moves to another MAC during the scan, the report is inconclusive.
- A port scan can trigger alerts in an IDS or IPS, or be blocked by it.

Reports are saved in SQLite's `lan_scans` table with the method `fingerprint`.
Use `lan-crypto` for a detailed check of the SSH and TLS services it finds.

## Check LAN service cryptography

Choose an open TCP endpoint on a directly connected IPv4 subnet you manage.
Replace the example address, interface, port, and optional TLS server name.

```sh
cargo run --locked -- lan-crypto --interface enp39s0 --protocol ssh 192.0.2.2:22
cargo run --locked -- lan-crypto --interface enp39s0 --protocol tls \
  --server-name service.example --json 192.0.2.2:443
```

- SSH uses OpenSSH to record the banner and pre-authentication proposal,
  including key exchange, host signatures, ciphers, and MACs. The algorithms
  in the proposal are the server's advertised choices. The probe does not
  log in or verify the host key's size or trust.
- Direct TLS uses OpenSSL to attempt TLS 1.0 through 1.3 and selectively test
  ciphers and groups after a successful TLS 1.2 or 1.3 handshake. Omit
  `--server-name` to check the default virtual host. HTTPS and other direct
  TLS services work on any TCP port. STARTTLS, DTLS, QUIC, and certificate
  trust checks are outside the scope of this command.
- Each successful TLS handshake confirms support for its negotiated settings.
  Unsuccessful probes leave support unverified. Local OpenSSL capabilities,
  client crypto policy, and virtual-host selection can affect coverage.

Findings link evidence to actions in [NSA PP-26-4956](immediate-actions-to-push-toward-post-quantum.md).
Review legacy algorithms and protocol versions alongside the applicable
cryptographic requirements for each system. Observations outside the advisory's
CNSA profile need policy review. A sampled report cannot establish compliance.

The CLI saves the endpoint observations and findings as JSON in SQLite's
`lan_scans` table under `crypto_ssh` or `crypto_tls`. Set `--source` if the
interface has multiple IPv4 addresses. Use `--report-dir` to store the report
in a different database.

## Assess exploitability on an on-link network

```sh
cargo run --locked -- exploitability-rules --json
cargo run --locked -- exploitability-scan --interface enp5s0 \
  --target 192.0.2.10 --ports 80,443 --profile safe --dry-run --json
cargo run --locked -- exploitability-scan --interface enp5s0 \
  --from-scan 12 --profile safe
cargo run --locked -- exploitability-list --json
cargo run --locked -- exploitability-show 7
```

`exploitability-scan` validates declarative JSON rules and produces an
evidence-backed report. It never ships or executes payloads or exploit code.
The `inventory` profile sends no packets and uses saved or imported evidence.
The `fingerprint` profile collects bounded TCP, TLS, SSH, and HTTP headers.
The `safe` profile executes reviewed read-only HTTP checks and protocol probes.
Active profiles validate every target with the selected Ethernet interface's
directly connected subnet check and reject off-link addresses. Limits bound
hosts, ports, concurrency, requests, response bytes, and per-connection
timeouts. Redirects
are not followed, and response bodies are not retained; reports keep bounded
redacted snippets, hashes, and provenance.

Use `--profile proof --allow-proof` only for the bundled read-only proof checks.
They stay non-destructive and opt-in. Do not treat a `not_indicated` result as
proof that a host is secure; consult the coverage counts and failures.

### Offline rules, enrichment, and imported evidence

```sh
cargo run --locked -- exploitability-import-nuclei \
  --input ./curated-nuclei --output ./core-nuclei.json --json
cargo run --locked -- exploitability-import-metasploit \
  --source ./metasploit-framework --output ./msf-metadata.json --json
cargo run --locked -- exploitability-enrich --rulepack ./core-nuclei.json \
  --kev kev.json --epss epss.csv --nvd nvd.json --osv osv.json \
  --metasploit-index ./msf-metadata.json --output ./enriched.json --json
cargo run --locked -- exploitability-import-observations \
  --format nuclei-jsonl --input findings.jsonl --json
cargo run --locked -- exploitability-diff 7 8 --json
```

The Nuclei importer accepts only a reviewed HTTP subset (GET, HEAD, or OPTIONS,
body/status matchers, and bounded extractors) from MIT templates. The
Metasploit importer extracts factual metadata only from files with an explicit
`MSF_LICENSE` or BSD declaration; it copies no Ruby code, payloads, or exploit
implementations. Enrichment uses local snapshots and never calls external
services during a scan.

Data-only importers accept Nmap XML, Nuclei JSONL, OpenVAS report XML, Trivy
JSON, and Grype JSON (`--format nmap-xml|nuclei-jsonl|openvas-xml|trivy-json|grype-json`).
Imported findings are saved as reports and can be compared and triaged.

### Triage and external validation

```sh
cargo run --locked -- exploitability-triage 7 <finding-id> \
  --status in-progress --note "checking with the service owner"
cargo run --locked -- exploitability-triage-history --scan-id 7 --json
cargo run --locked -- exploitability-import-validation --file validations.json
```

The validation file contains a `validations` array with `scan_id`,
`finding_id`, `source`, optional `reference`, `confirmed`, and `evidence`.
Imported confirmations are shown with the saved report and upgrade the displayed
assessment to `confirmed_exploitable`; the original scan record remains
unchanged. The tool never performs the external validation itself.

## Trace a route and check private IPv4 reachability

Use `route-trace` to see the matching kernel route and a numeric UDP trace to
one IPv4 address. Use `route-discover` to send one ICMP echo request per
address in an explicitly selected RFC 1918 range you manage.

```sh
cargo run --locked -- route-trace --max-hops 3 172.16.20.2
cargo run --locked -- route-discover --ttl 2 172.16.20.0/24
```

- `route-trace` uses Linux `ip` and iputils `tracepath`. It records the
  matched route and any hops that reply within the configured hop count and
  20-second deadline. A default route identifies the system's fallback
  next hop. It supplies no evidence about the destination's subnet mask.
- `route-discover` uses the system routing table and accepts aligned
  `/24` through `/32` ranges. It defaults to TTL 4 and a one-second ping
  deadline. TTL 2 allows a target to reply through one forwarding router.
  A missing echo reply may reflect firewall rules, a routing or TTL limit,
  or an offline host.
- `lan-discover` still restricts its checks to the directly connected subnet
  on the selected interface. Use `route-discover` when you need a routed
  reachability check.

Both routing commands accept `--json` and save their reports in SQLite.
Use `investigation-show REPORT_ID` to retrieve a report.

## Investigate a LAN device

Run these commands from the checkout. Replace the example interface and
addresses with the peer and Linux host you want to investigate.

```sh
cargo run --locked -- lan-identify --interface enp39s0
cargo run --locked -- lan-identify --interface enp39s0 192.0.2.20 --p0f-log p0f.log
cargo run --locked -- ssh-review --hours 24 --source 192.0.2.20
cargo run --locked -- ssh-review --hours 24 --source 192.0.2.20 --fail2ban-jail sshd
cargo run --locked -- ids-review eve.json --target 192.0.2.10 --source 192.0.2.20
cargo run --locked -- investigation-show
```

- `lan-identify` reads Linux's IPv4 neighbor cache. It uses the table from
  `tshark -G manuf` when available. Use `--manuf FILE` to supply a Wireshark
  manufacturer table. Locally administered addresses have no vendor
  attribution. The cache state helps distinguish recently reachable peers
  from old entries.
- Supply a p0f log previously written with `p0f -o` to add TCP-based OS hints
  and their original observation times. A running p0f sensor needs visibility
  into the peer's connections, for example from the receiving Linux host or a
  switch mirror. Defenderemus's `lan-capture --pcap` export omits the TCP
  headers p0f would need. Match the sensor's times against DHCP leases before
  treating an IP as a stable device identity.
- Run `ssh-review` on each Linux host under investigation. It reads the
  accessible system journal for OpenSSH and lists failed, invalid-user, and
  accepted records separately. An invalid-user record can precede a failed
  authentication in the same connection. The default cap is the latest 5,000
  matching journal entries before IP filtering. Use `--limit` to increase it
  to 10,000 or shorten `--hours` around the time of interest. A full view
  requires access to the host's system journal and appropriate retention.
  Syslog-only installations are outside this check.
- `--fail2ban-jail` reads the jail's current bans if the caller can access
  Fail2ban's control socket. Ban status is unknown unless that query succeeds.
  The command makes no changes to the jail or firewall.
- `ids-review` reads existing Suricata EVE records for alerts addressed to
  `--target`. Use an export covering the incident interval. The report keeps
  alert timestamps, addresses, signature metadata, and flow IDs without
  retaining packet payloads. Files supplied to these commands must be regular
  files no larger than 32 MiB.

The three collection commands accept `--json` and save reports in
`investigation_reports` in the usual SQLite database. Use
`investigation-show REPORT_ID` to retrieve a saved report or omit the ID for
the newest. The SSH report keeps IP counts and times without storing usernames
or key fingerprints. Treat an unexpected successful login as a distinct lead
and compare it with approved access. An OS hint or rule match alone does not
establish an intrusion. See the [research notes](research/lan-investigation.md).

## Development and CI

The project targets [Rusty Dev maturity level 2](https://github.com/kerryhatcher/rusty-dev).
The development toolchain is pinned in `rust-toolchain.toml`. The CLI and
desktop support Rust 1.98 and newer, following the N−2 policy. The shared library supports Rust
1.85 and newer, the Edition 2024 minimum. CI tests those minimums separately.
Runtime audits require Linux. The test matrix also checks builds and
platform-independent behavior on macOS and Windows.

Install `just`, `cargo-nextest`, `cargo-deny`, `cargo-audit`, `actionlint`,
`zizmor`, and `bessemer` to run the local checks.

```sh
rustup toolchain install 1.85.0 1.98.0 --profile minimal
just ci
```

Use the pinned development Cargo for dependency updates. It enforces the
seven-day minimum publication age in `.cargo/config.toml`. The older MSRV
jobs build from the committed lockfile.

## Repository and release setup

In GitHub, enable private vulnerability reporting and require the CI, SemVer,
and PR title checks on `main` before enabling release automation. Configure
squash merges to use the pull request title as the default commit message.
If you use a merge queue, require checks on the pull request before queueing.

The Release workflow is opt-in. Configure the GitHub App with Contents and
Pull requests write access and set `RELEASE_APP_CLIENT_ID` and
`RELEASE_APP_PRIVATE_KEY`. Register `release.yml` as a crates.io Trusted
Publisher for the CLI and core crates with the GitHub environment `release`. After
configuring the environment and branch rules, set the repository variable
`RELEASE_ENABLED` to `true`. Release-plz then opens version and changelog
pull requests and publishes after those pull requests merge.

## License

Copyright (c) 2026 Kerry Hatcher.

Defenderemus is licensed under the [GNU Affero General Public License, version 3](../LICENSE).
