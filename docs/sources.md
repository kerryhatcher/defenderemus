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
- [systemd journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) and [Fail2ban client](https://github.com/fail2ban/fail2ban/blob/master/man/fail2ban-client.1)
- [Suricata EVE JSON format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html) and [Zeek connection log](https://docs.zeek.org/en/current/logs/conn.html)

## Vulnerability and threat references

- [Wiz Open Cloud Vulnerability and Security Issue Database (Open CVDB)](https://github.com/wiz-sec/open-cvdb)
- [Wiz Cloud Threat Landscape RSS feed](https://www.wiz.io/api/feed/cloud-threat-landscape/rss.xml)
- [Rust crates.io blog RSS feed](https://blog.rust-lang.org/tags/crates-io/feed.xml)
- [NIST National Vulnerability Database API](https://nvd.nist.gov/developers/vulnerabilities)
- [Official CVE List in CVE JSON 5 format](https://github.com/CVEProject/cvelistv5)
- [Open Source Vulnerabilities (OSV) database and service](https://github.com/google/osv.dev)
