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

Use `lan-discover` and `lan-capture` to find IPv4 peers. Use `lan-crypto` to
check SSH or direct TLS on a selected endpoint against NSA advisory PP-26-4956.
See the [LAN cryptography examples](docs/usage.md#check-lan-service-cryptography).

[Usage and development](docs/usage.md) · [Research](docs/research/README.md) ·
[Sources](docs/sources.md) · [Security policy](SECURITY.md)

## License

[GNU Affero General Public License v3.0 only](LICENSE).
