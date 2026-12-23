# Open-source scanning and verification tools

Research date: December 3, 2026. This comparison uses upstream documentation and source repositories. It covers tools that overlap with Defenderemus on host inventory, configuration checks, patch and vulnerability assessment, or cryptographic verification. Behavior and performance were not benchmarked.

## Comparison

| Tool | Best fit | Evidence and data | Deployment and report |
| --- | --- | --- | --- |
| [Lynis](host-auditing.md#lynis) | One-time Unix host hardening audit | Local files, tools, tests, and profiles | Local script, detailed log and findings report |
| [OpenSCAP and ComplianceAsCode](host-auditing.md#openscap-and-complianceascode) | Repeatable compliance checks against a baseline | XCCDF profiles, OVAL definitions, local system state | Local evaluator, XML/ARF and HTML results |
| [osquery and Fleet](host-auditing.md#osquery-and-fleet) | Queryable inventory and change tracking across hosts | OS virtual tables, scheduled SQL, server-side advisories in Fleet | Local shell or agent and server, JSON logs and fleet inventory |
| [Wazuh](host-auditing.md#wazuh) | Continuous endpoint vulnerability and policy monitoring | Agent package and OS inventory, Wazuh CTI, configuration policies | Agent, manager, indexer, dashboard |
| [Trivy](vulnerability-scanning.md#trivy) | Multi-purpose scanning of hosts, images, and projects | Vendor and ecosystem advisories, artifact analyzers | Standalone or client/server, JSON and other formats |
| [Syft and Grype](vulnerability-scanning.md#syft-and-grype) | Reusable software inventories and vulnerability matching | SBOMs, package metadata, versioned vulnerability database | Local tools, portable SBOMs and match reports |
| [OSV-Scanner](vulnerability-scanning.md#osv-scanner) | Application dependency checks | Lockfiles, SBOMs, images, OSV data | Local CLI with API or cached database |
| [ssh-audit](cryptographic-verification.md#ssh-audit) | Inspect SSH algorithm offers against a policy | Live SSH handshake, versioned algorithm knowledge and policy | Local Python program, text and JSON |
| [pqcutils](cryptographic-verification.md#pqcutils) | Check PQC support in SSH and TLS, or analyze captured sessions | Live handshakes or existing packet captures | Rust command-line tools, JSON and combined reports |
| [testssl.sh](cryptographic-verification.md#testsslsh) | Check TLS settings and certificates presented by a service | Live protocol negotiation and certificate evidence | Local Bash tool, JSON/CSV/HTML |
| [CBOMkit](cryptographic-verification.md#cbomkit) | Inventory cryptographic assets in source and artifacts | Code analysis, image and directory contents | Scanner and analysis components producing CycloneDX CBOMs |

For passive OS identification, MAC vendor lookup, intrusion detection, and SSH response, see [LAN device investigation](lan-investigation.md).

## Exploitability assessment

[Exploitability assessment and safe verification](exploitability-assessment.md)
compares Metasploit, Nuclei, OpenVAS/Greenbone, Nmap NSE, RouterSploit, Nikto,
sqlmap, and Exploit-DB, and proposes a Rust-native exploitability assessment
feature. It separates vulnerability evidence, detection confidence,
reachability, prerequisites, and exploit availability. Upstream licences are
recorded as obligations, but Defenderemus's current AGPL-3.0-only licence is
not treated as an immutable constraint. Payloads, exploit code, Nmap NSE
scripts, Nikto databases, and OpenVAS Community Feed VTs remain out of scope
for this first phase. sqlmap is licence-compatible under GPLv2-or-later, but is
excluded from this feature on safety and scope grounds because it automates
active SQL-injection exploitation rather than read-only assessment.

## Implications for Defenderemus

Defenderemus already records individual Linux audits in SQLite, checks cached package updates by distribution, and probes SSH/TLS on loopback. The comparisons suggest three extensions that fit its current scope. [Defenderemus audit behavior](../usage.md#audit-the-local-host)

1. Keep package collection and advisory matching independent. Record the installed package name, full native version, architecture, distribution release, and package origin where available. That inventory can be checked again when an advisory feed changes. Start with vendor advisories for OS packages and use OSV for supported application ecosystems. [Grype matching design](https://oss.anchore.com/docs/architecture/grype/) · [Trivy advisory source selection](https://trivy.dev/docs/latest/guide/scanner/vulnerability/)
2. Preserve the type of evidence. An update candidate, a matched CVE, a policy failure, an offered algorithm, and a negotiated algorithm support different decisions. Store collector version, advisory or rule version, freshness, check coverage, and evidence with each finding. A skipped check or stale feed should leave an existing issue unresolved. [osquery differential reporting](https://osquery.readthedocs.io/en/stable/deployment/logging/) · [OpenSCAP results](https://github.com/OpenSCAP/openscap/blob/main/docs/manual/manual.adoc)
3. Use a focused cryptographic checker as a reference before expanding built-in checks. Compare SSH offers and TLS negotiation on controlled loopback fixtures, including an absent listener, a service requiring a hostname, and a hybrid group that is supported but not selected. Keep CBOM export downstream of verified asset inventory. [Anvil Secure pqcutils](https://github.com/anvilsecure/pqcutils) · [CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/)

For a first comparison on Fedora, Ubuntu, and SteamOS, capture the same package identity, source freshness, and check outcome from each tool. Use a vendor-backported package and a deliberately missing data source as negative controls. Evaluate SteamOS package inventory and Valve image update status separately. An Arch package collector alone establishes only the first of those. [Valve SteamOS update guidance](https://help.steampowered.com/en/faqs/view/7DD4-C618-182E-0E49) · [Valve Desktop Mode package guidance](https://help.steampowered.com/en/faqs/view/671A-4453-E8D2-323C)
