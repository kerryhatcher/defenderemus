# Host inventory and configuration auditing

[Back to comparison](README.md)

## Lynis

Lynis is the closest match to Defenderemus's one-shot host audit. A local shell-based scanner discovers system components and runs applicable hardening tests. Profiles tune which checks run, and plugins add application or platform-specific checks. The community release runs without a central service and supports Linux, macOS, and other Unix systems. Full coverage requires root; a non-root run can still collect accessible information. Its log gives test details and its report data captures findings and configuration observations. [Lynis source and README](https://github.com/CISOfy/lynis) · [Lynis usage and report files](https://cisofy.com/documentation/lynis/)

For Defenderemus, the useful pattern is a stable check ID paired with an explanation of applicability and remediation. Inventory evidence and access failures should be retained even when the check yields no finding. Distro-specific tests can follow the same pattern without giving the CLI elevated privileges by default. [Lynis usage guide](https://cisofy.com/documentation/lynis/)

## OpenSCAP and ComplianceAsCode

OpenSCAP is an evaluator for SCAP content. XCCDF supplies benchmarks, rule selections, and profiles. OVAL definitions express the conditions the scanner evaluates against a system. Content projects such as ComplianceAsCode provide the rules and platform profiles as versioned inputs. OpenSCAP can evaluate local content and emit XCCDF XML, ARF (Asset Reporting Format), or HTML. Profile tailoring lets a team select rules and tune values. The exact profile and content version determine what the result covers. [OpenSCAP manual](https://github.com/OpenSCAP/openscap/blob/main/docs/manual/manual.adoc) · [ComplianceAsCode content](https://github.com/ComplianceAsCode/content)

The evaluator can also use vendor-supplied vulnerability content. Canonical provides separate Ubuntu CVE OVAL and Ubuntu Security Notice OVAL datasets for affected-software assessment and applicable published patches. This is a useful model for keeping check execution, versioned policy, and feed updates independent. A policy result should carry its distribution applicability and selected profile. [Canonical Ubuntu OVAL](https://ubuntu.com/security/oval) · [OpenSCAP manual](https://github.com/OpenSCAP/openscap/blob/main/docs/manual/manual.adoc)

## osquery and Fleet

osquery exposes system state as SQL virtual tables. The interactive shell can collect a snapshot. The daemon can run scheduled queries, cache prior rows in RocksDB, and emit added or removed rows as JSON. Query packs can select by platform or a discovery query. Extensions can register tables or plugins from separate processes. These pieces provide inventory and evidence collection; vulnerability matching can be built on top. [osquery daemon](https://osquery.readthedocs.io/en/stable/introduction/using-osqueryd/) · [Scheduling and packs](https://osquery.readthedocs.io/en/stable/deployment/configuration/) · [Extensions](https://osquery.readthedocs.io/en/stable/development/osquery-sdk/)

Fleet layers an endpoint agent and central server on top of osquery. Its inventory documents RPM and pacman package sources and platform-specific coverage. Its server-side vulnerability processing uses sources including OVAL feeds and NVD, depending on the platform. Fleet documents version-based NVD matching for pacman packages and explicitly notes possible false positives. That makes inventory support distinct from advisory confidence, especially for SteamOS and packages with distro-specific patches. [Fleet agent architecture](https://fleetdm.com/guides/enroll-hosts) · [Fleet software inventory](https://fleetdm.com/software-inventory) · [Fleet vulnerability processing](https://fleetdm.com/guides/vulnerability-processing)

## Wazuh

Wazuh is a continuously running endpoint platform. The agent's Syscollector inventories operating systems, installed software, and Windows hotfixes. Central components correlate the incoming inventory with Wazuh Cyber Threat Intelligence, which aggregates vendor and public vulnerability data. The indexer and dashboard make findings and inventory queryable by endpoint. Separately, Security Configuration Assessment evaluates policy rules for local configuration and reports their results. [Wazuh components](https://documentation.wazuh.com/current/getting-started/components/index.html) · [Vulnerability detection](https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html) · [Configuration assessment](https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/how-it-works.html)

The useful comparison for Defenderemus is the distinction between current inventory, vulnerability matches, and events. An inventory change can trigger a new assessment, and an updated feed can change the result for an unchanged inventory. A local report can record those as separate events before introducing a fleet service. [Wazuh system inventory](https://documentation.wazuh.com/current/user-manual/capabilities/system-inventory/how-it-works.html) · [Wazuh vulnerability detection](https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html)
