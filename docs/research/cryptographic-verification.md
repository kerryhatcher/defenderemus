# Cryptographic inventory and verification

[Back to comparison](README.md)

## ssh-audit

ssh-audit is a Python auditing tool for SSH clients and servers. It reads handshake information such as the version banner, key exchanges, host keys, ciphers, MACs, and compression. It compares the observed settings with built-in algorithm knowledge and can evaluate a named or custom policy. JSON output supports automated comparisons. Its bundled data includes compatibility history for implementations such as OpenSSH, Dropbear, and libssh. [ssh-audit upstream README](https://github.com/jtesta/ssh-audit#features)

The useful comparison is policy evaluation against a live offer. An offer shows what a particular connection could agree to, while the negotiated suite shows what both peers selected. Evidence for a selected algorithm should carry endpoint, direction where appropriate, scanner version, and policy revision. A version banner and algorithm review cannot determine the distro package patch level. [ssh-audit policy and reporting](https://github.com/jtesta/ssh-audit#usage) · [Trivy vendor backport guidance](https://trivy.dev/docs/latest/guide/scanner/vulnerability/)

## pqcutils

Anvil Secure's BSD-licensed Rust toolkit splits active and passive PQC auditing into two programs. The active scanner, `pqcscan`, queries live SSH and TLS endpoints for PQC support and can consolidate observations into HTML, CSV, JSON, or XML reports. The passive analyzer, `pqcdump`, reads an existing PCAP and reports what was offered or observed in the captured SSH and TLS handshakes. The data comes from connection evidence or captures, with no package-advisory feed involved. Upstream provides binary releases for Linux, macOS, and Windows. [pqcutils tools and output](https://github.com/anvilsecure/pqcutils#tools) · [NIST NCCoE cryptography inventory resources](https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/)

This is the closest Rust comparison for Defenderemus's PQC work. Use its output as a reference for controlled loopback tests, especially to verify that a server offer, a successful negotiation, and traffic already observed have distinct meanings. Record the hostname used for TLS server name indication (SNI) and the client's supported groups when comparing results. A capture only establishes what was visible during the recorded sessions. [pqcutils active and passive modes](https://github.com/anvilsecure/pqcutils#tools)

## testssl.sh

testssl.sh is a Bash command-line program for checking TLS services, including STARTTLS endpoints. It combines socket-based checks with OpenSSL and reports findings such as supported protocols, cipher suites, and certificate observations. It supports JSON, CSV, and HTML output. The upstream documentation calls out checks that cannot run when the client environment lacks a capability. [testssl.sh source](https://github.com/testssl/testssl.sh) · [testssl.sh project documentation](https://testssl.sh/)

Use its protocol and certificate inventory as a reference for the scope of a TLS result. Defenderemus currently tests TLS 1.3 on a requested loopback port and tries TLS 1.2 when TLS 1.3 was not observed. A broader report should distinguish default and named virtual hosts, direct TLS and STARTTLS, protocol negotiation, and certificate validation. Missing probe capabilities should produce a coverage result. [Defenderemus TLS check](../../README.md#audit-the-local-host) · [testssl.sh supported services](https://testssl.sh/)

## CBOMkit

CBOMkit provides related tools for building and analyzing cryptography bills of materials. Its Theia scanner inventories cryptographic artifacts in directories and container images and can enrich a CBOM. The companion Sonar cryptography plugin analyzes source code for cryptographic assets. CycloneDX CBOM models cryptographic assets including algorithms, keys, certificates, and protocols. The source and artifact findings can be kept alongside live protocol evidence when assessing a migration. [CBOMkit Theia](https://github.com/cbomkit/cbomkit-theia) · [CBOMkit source analysis and tools](https://github.com/IBM/CBOM) · [CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/)

Trivy's development documentation also describes experimental cryptographic asset scanning in container images with CycloneDX output. Its asset model illustrates a useful design choice: keep one fingerprinted public asset and record all observed locations. It reports key metadata without including private key values. This capability was documented in the development branch and was not verified in a stable release. [Trivy development documentation for cryptographic assets](https://www.trivy.dev/docs/dev/guide/scanner/crypto/)

For Defenderemus, the first export could represent assets already observed by its collectors and record whether the evidence came from a file, a handshake, or a package inventory. Firmware trust, signing pipelines, and cryptographic hardware need separate collectors before their coverage can be claimed. Do not export private key material or packet payloads as finding evidence. [NSA PP-26-4956](../immediate-actions-to-push-toward-post-quantum.md) · [NIST NCCoE inventory scope](https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/)
