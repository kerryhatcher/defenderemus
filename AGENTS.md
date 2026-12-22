# Defenderemus development

- Keep the CLI in `crates/defenderemus` and reusable audit logic in
  `crates/defenderemus-core`. Preserve AGPL-3.0-only licensing.
- Run `just ci` before proposing a change. Use the toolchain pinned in
  `rust-toolchain.toml` for dependency updates and commit `Cargo.lock`.
- Keep package checks read-only and host audit probes loopback-only. Limit LAN discovery,
  fingerprinting, and explicitly targeted LAN cryptography checks to a directly connected
  subnet. Fingerprint one explicit target per run and never send credentials.
  Exercise parsing with fixtures. Use a temporary report directory for live test audits.
- Keep the MSRV in Cargo metadata, the CI workflow, and the usage guide in sync.
- Use Conventional Commit titles for pull requests. Use `!` for intentional
  breaking changes to the shared library.
