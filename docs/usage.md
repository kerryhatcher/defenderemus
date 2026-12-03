# Defenderemus guide

Defenderemus is a toolkit for network defenders to identify and track software
updates and configuration changes. The Cargo workspace contains two crates.

- `defenderemus` provides the command-line interface.
- `defenderemus-core` exposes the audit and its structured report types.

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

## Development and CI

The project targets [Rusty Dev maturity level 2](https://github.com/kerryhatcher/rusty-dev).
The development toolchain is pinned in `rust-toolchain.toml`. The CLI supports
Rust 1.98 and newer, following the N−2 policy. The shared library supports Rust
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
Publisher for both crates with the GitHub environment `release`. After
configuring the environment and branch rules, set the repository variable
`RELEASE_ENABLED` to `true`. Release-plz then opens version and changelog
pull requests and publishes after those pull requests merge.

## License

Copyright (c) 2026 Kerry Hatcher.

Defenderemus is licensed under the [GNU Affero General Public License, version 3](../LICENSE).
