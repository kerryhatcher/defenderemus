![Defenderemus](assets/header.svg)

[![CI](https://github.com/kerryhatcher/defenderemus/actions/workflows/ci.yml/badge.svg)](https://github.com/kerryhatcher/defenderemus/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/defenderemus?color=4338ca)](https://crates.io/crates/defenderemus)

Defenderemus helps network defenders find outdated software, review SSH and TLS
settings, and track fixes in a local SQLite database.

## Quick start

From this checkout on Linux, use the pinned Rust toolchain to run an audit and
review its findings.

```sh
cargo run --locked -- audit-localhost
cargo run --locked -- finding-list
```

Reports are stored in `~/.defenderemus/defenderemus.sqlite3`.

## Usage

Run `cargo run --locked -p defenderemus-desktop` to launch the Slint desktop
application and explore the same SQLite database. See the
[desktop guide](docs/usage.md#use-the-desktop-application).

Use `github-audit OWNER`, `forgejo-audit`, and `repos-local` to review repository
security and dependency vulnerabilities. The same scans are available in the
desktop application. See the [Git repository audit guide](docs/usage.md#audit-git-repositories).

Use `k8s-audit` to check Kubernetes versions, workload image tags, and service
exposure across the contexts in your local kubeconfig. See the
[Kubernetes audit guide](docs/usage.md#audit-kubernetes-versions).

Use `lan-discover` and `lan-capture` to find IPv4 peers. Use
[`lan-fingerprint`](docs/usage.md#fingerprint-a-lan-device) to identify one
device from its open ports and review what it exposes. Use `lan-crypto` to
check SSH or direct TLS on a selected endpoint against NSA advisory PP-26-4956.
See the [LAN cryptography examples](docs/usage.md#check-lan-service-cryptography).

Use the [LAN investigation commands](docs/usage.md#investigate-a-lan-device) to
look up peers, review SSH login activity, and import Suricata alerts.

[Usage and development](docs/usage.md) · [Research](docs/research/README.md) ·
[Sources](docs/sources.md) · [Security policy](SECURITY.md)

## License

[GNU Affero General Public License v3.0 only](LICENSE).
