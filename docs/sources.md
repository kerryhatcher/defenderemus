# Sources

## Audit guidance and implementation

- [NSA PP-26-4956, Immediate Actions to Push Toward Post-Quantum](immediate-actions-to-push-toward-post-quantum.md)
- [OpenSSH client configuration manual](https://man.openbsd.org/ssh_config.5) and [OpenSSH key exchange implementation](https://github.com/openssh/openssh-portable/blob/master/kex.c)
- [OpenSSL s_client manual](https://docs.openssl.org/3.5/man1/openssl-s_client/)
- [Linux distribution identification with os-release](https://www.freedesktop.org/software/systemd/man/latest/os-release.html)
- [Fedora DNF5 check-upgrade](https://dnf5.readthedocs.io/en/stable/commands/check-upgrade.8.html)
- [APT simulation and upgrade commands](https://manpages.debian.org/unstable/apt/apt-get.8.en.html)
- [Pacman package queries](https://man.archlinux.org/man/pacman.8) and [Valve SteamOS update guidance](https://help.steampowered.com/en/faqs/view/7DD4-C618-182E-0E49)

## Kubernetes audit

- [kubectl context enumeration](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_config/kubectl_config_get-contexts/)
- [kubectl resource listing](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_get/)
- [Upstream Kubernetes stable version source](https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/)
- [Kubernetes container image references](https://kubernetes.io/docs/concepts/containers/images/)
- [Crane registry tag listing](https://github.com/google/go-containerregistry/blob/main/cmd/crane/doc/crane_ls.md)
- [Kubernetes Service exposure and application protocols](https://kubernetes.io/docs/concepts/services-networking/service/)
- [Gateway API TLS configuration](https://gateway-api.sigs.k8s.io/guides/user-guides/tls/)
- [DigitalOcean Kubernetes load balancer TLS annotations](https://docs.digitalocean.com/products/kubernetes/how-to/configure-load-balancers/)
- [Traefik route TLS configuration](https://doc.traefik.io/traefik/routing/providers/kubernetes-crd/) and [Traefik TCP routes](https://doc.traefik.io/traefik-hub/api-gateway/reference/routing/kubernetes/tcp/routers/ref-ingressroutetcp)

## LAN discovery and capture

- [iputils tracepath source](https://github.com/iputils/iputils/blob/master/tracepath.c)
- [Linux iputils ping](https://manpages.debian.org/unstable/iputils-ping/ping.8.en.html)
- [tcpdump options and capture filters](https://man7.org/linux/man-pages/man1/tcpdump.1.html)
- [Libpcap capture file format](https://github.com/the-tcpdump-group/libpcap/blob/master/pcap-savefile.manfile.in)

## LAN investigation

- [IEEE MAC address assignment registries](https://standards.ieee.org/products-programs/regauth/) and [TShark manufacturer table](https://www.wireshark.org/docs/man-pages/tshark.html)
- [p0f passive fingerprints and log format](https://github.com/p0f/p0f/blob/master/docs/README)
- [Windows 11 release and build numbers](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information)
- [Windows 10 release and build numbers](https://learn.microsoft.com/en-us/windows/release-health/release-information)
- [Windows Server release and build numbers](https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info)
- [systemd journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) and [Fail2ban client](https://github.com/fail2ban/fail2ban/blob/master/man/fail2ban-client.1)
- [Suricata EVE JSON format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html) and [Zeek connection log](https://docs.zeek.org/en/current/logs/conn.html)

## Vulnerability and threat references

### Core databases, prioritization, and lifecycle

- [NIST National Vulnerability Database API](https://nvd.nist.gov/developers/vulnerabilities)
- [Official CVE List in CVE JSON 5 format](https://github.com/CVEProject/cvelistv5)
- [Open Source Vulnerabilities (OSV) database and service](https://github.com/google/osv.dev)
- [Wiz Open Cloud Vulnerability and Security Issue Database (Open CVDB)](https://github.com/wiz-sec/open-cvdb) and [Wiz Cloud Threat Landscape RSS feed](https://www.wiz.io/api/feed/cloud-threat-landscape/rss.xml)
- [FIRST Exploit Prediction Scoring System (EPSS) API](https://api.first.org/data/v1/epss)
- [endoflife.date API v1](https://endoflife.date/api/v1/) and [endoflife.date API documentation](https://endoflife.date/docs/api/v1/)

### Government and national CERTs

- [CISA Known Exploited Vulnerabilities (KEV) JSON feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json), [CSV feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.csv), and [GitHub mirror](https://github.com/cisagov/kev-data)
- [CISA Vulnrichment ADP repository](https://github.com/cisagov/vulnrichment)
- [CISA Cybersecurity Advisories and Alerts RSS feed](https://www.cisa.gov/cybersecurity-advisories/all.xml)
- [ENISA European Vulnerability Database (EUVD) search API](https://euvdservices.enisa.europa.eu/api/search), [latest vulnerabilities](https://euvdservices.enisa.europa.eu/api/lastvulnerabilities), [critical vulnerabilities](https://euvdservices.enisa.europa.eu/api/criticalvulnerabilities), and [exploited vulnerabilities](https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities)
- [CERT-Bund / BSI CSAF v2.0 advisory tree](https://wid.cert-bund.de/.well-known/csaf/white/) and [security advisories RSS feed](https://wid.cert-bund.de/content/public/securityAdvisory/rss)
- [UK NCSC reports and advisories RSS feed](https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml) and [all-content RSS feed](https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml)
- [CERT/CC Vulnerability Notes database](https://www.kb.cert.org/vuls/) and [VINCE API documentation](https://certcc.github.io/VINCE-docs/VINCE-API/)
- [JVNDB / MyJVN API (JPCERT/CC and IPA)](https://jvndb.jvn.jp/myjvn)

### Package ecosystems and supply chain

- [Rust crates.io blog RSS feed](https://blog.rust-lang.org/tags/crates-io/feed.xml), [Rust security blog RSS feed](https://blog.rust-lang.org/tags/security/feed.xml), and [RustSec Advisory Database](https://github.com/rustsec/advisory-db)
- [GitHub Advisory Database (GHSA)](https://github.com/github/advisory-database)
- [OpenSSF Malicious Packages database](https://github.com/ossf/malicious-packages)
- [Go Vulnerability Database](https://vuln.go.dev)
- [PyPA Advisory Database](https://github.com/pypa/advisory-database) and [PyPI blog](https://blog.pypi.org)
- [RubySec Advisory Database](https://github.com/rubysec/ruby-advisory-db)

### Linux distributions and core infrastructure

- [Linux Kernel CNA vulnerability repository (vulns.git)](https://git.kernel.org/pub/scm/linux/security/vulns.git)
- [Kubernetes official CVE JSON feed](https://k8s.io/docs/reference/issues-security/official-cve-feed/index.json) and [RSS feed](https://k8s.io/docs/reference/issues-security/official-cve-feed/feed.xml)
- [OpenSSL Vulnerabilities XML feed](https://openssl-library.org/news/vulnerabilities.xml)
- [Debian Security Tracker JSON feed](https://security-tracker.debian.org/tracker/data/json)
- [Canonical Ubuntu Security Notices RSS feed](https://ubuntu.com/security/notices/rss.xml), [OSV/USN GitHub repository](https://github.com/canonical/ubuntu-security-notices), and [Ubuntu CVE Tracker](https://people.canonical.com/~ubuntu-security/cve/)
- [Red Hat Security Data API](https://access.redhat.com/hydra/rest/securitydata/cve.json), [CSAF v2.0 advisories](https://access.redhat.com/security/data/csaf/v2/advisories/), and [CSAF VEX feed](https://security.access.redhat.com/data/csaf/v2/vex/)
- [Fedora Bodhi updates portal](https://bodhi.fedoraproject.org/) and [Bodhi server API documentation](https://bodhi.readthedocs.io/projects/server/en/latest/server_api.html)
- [Arch Linux Security Tracker JSON feed](https://security.archlinux.org/json)
- [Alpine Linux SecDB](https://secdb.alpinelinux.org/) and [Wolfi OS (Chainguard) SecDB JSON feed](https://packages.wolfi.dev/os/security.json)
- [SUSE CSAF and VEX security portal](https://www.suse.com/support/security/csaf/)
- [Openwall oss-security mailing list](https://www.openwall.com/lists/oss-security/)

### Major vendors and cloud providers

- [Microsoft MSRC CVRF/CSAF v3.0 API](https://api.msrc.microsoft.com/cvrf/v3.0)
- [Cisco PSIRT CSAF v2.0 RSS feed](https://sec.cloudapps.cisco.com/security/center/csaf_20.xml)
- [AWS Security Bulletins RSS feed](https://aws.amazon.com/security/security-bulletins/feed/)
- [Google Cloud product security bulletin XML feeds (example: Confidential Space)](https://docs.cloud.google.com/feeds/confidential-space-security-bulletins.xml)
- [Apple Security Releases](https://support.apple.com/en-us/HT201222)
