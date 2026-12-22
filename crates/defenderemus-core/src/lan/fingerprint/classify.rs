//! Combine service replies into one platform with its evidence.

use super::{
    Clue, Confidence, HttpInfo, Identity, Platform, Reply, Service, Strength, UdpInfo, has_word,
};
use Platform::{
    Android, Apple, Bsd, Camera, Embedded, Linux, Nas, NetworkEquipment, Printer, Unknown, Windows,
};
use std::collections::{BTreeMap, BTreeSet};

const SAMBA: &str = "Linux or Unix with Samba";

/// Lowercase product text, its platform and a display name. Device types come
/// before operating systems because many devices run Linux or a BSD.
const PRODUCTS: &[(&str, Platform, &str)] = &[
    ("mikrotik", NetworkEquipment, "MikroTik device"),
    ("routeros", NetworkEquipment, "MikroTik device"),
    ("ubiquiti", NetworkEquipment, "Ubiquiti device"),
    ("unifi", NetworkEquipment, "UniFi device"),
    ("openwrt", NetworkEquipment, "OpenWrt router"),
    ("dd-wrt", NetworkEquipment, "DD-WRT router"),
    ("asuswrt", NetworkEquipment, "ASUS router"),
    ("cisco", NetworkEquipment, "Cisco device"),
    ("juniper", NetworkEquipment, "Juniper device"),
    ("fortigate", NetworkEquipment, "FortiGate firewall"),
    ("pfsense", NetworkEquipment, "pfSense firewall"),
    ("opnsense", NetworkEquipment, "OPNsense firewall"),
    ("netgear", NetworkEquipment, "NETGEAR device"),
    ("tp-link", NetworkEquipment, "TP-Link device"),
    ("synology", Nas, "Synology NAS"),
    ("diskstation", Nas, "Synology NAS"),
    ("qnap", Nas, "QNAP NAS"),
    ("truenas", Nas, "TrueNAS storage"),
    ("freenas", Nas, "FreeNAS storage"),
    ("hikvision", Camera, "Hikvision camera"),
    ("dahua", Camera, "Dahua camera"),
    ("network camera", Camera, "Network camera"),
    ("ip camera", Camera, "IP camera"),
    ("ipcam", Camera, "IP camera"),
    ("laserjet", Printer, "HP printer"),
    ("officejet", Printer, "HP printer"),
    ("jetdirect", Printer, "HP printer"),
    ("hp http server", Printer, "HP printer"),
    ("epson", Printer, "Epson printer"),
    ("brother", Printer, "Brother printer"),
    ("lexmark", Printer, "Lexmark printer"),
    ("printer", Printer, "Printer"),
    ("chromecast", Embedded, "Chromecast"),
    ("roku", Embedded, "Roku"),
    ("sonos", Embedded, "Sonos speaker"),
    ("esp8266", Embedded, "ESP8266 device"),
    ("esp32", Embedded, "ESP32 device"),
    ("android", Android, "Android device"),
    ("microsoft-httpapi", Windows, "Windows"),
    ("microsoft-iis", Windows, "Windows"),
    ("microsoft ftp", Windows, "Windows"),
    ("microsoft esmtp", Windows, "Windows"),
    ("openssh_for_windows", Windows, "Windows"),
    ("win32", Windows, "Windows"),
    ("airtunes", Apple, "Apple device"),
    ("darwin", Apple, "Apple device"),
    ("macos", Apple, "Apple Mac"),
    ("mac os", Apple, "Apple Mac"),
    ("apple", Apple, "Apple device"),
    ("freebsd", Bsd, "FreeBSD"),
    ("openbsd", Bsd, "OpenBSD"),
    ("netbsd", Bsd, "NetBSD"),
    ("raspbian", Linux, "Raspberry Pi OS (Linux)"),
    ("ubuntu", Linux, "Ubuntu Linux"),
    ("debian", Linux, "Debian Linux"),
    ("fedora", Linux, "Fedora Linux"),
    ("centos", Linux, "CentOS Linux"),
    ("red hat", Linux, "Red Hat Linux"),
    ("rocky linux", Linux, "Rocky Linux"),
    ("almalinux", Linux, "AlmaLinux"),
    ("alpine", Linux, "Alpine Linux"),
    ("samba", Linux, SAMBA),
    ("linux", Linux, "Linux"),
];

/// IANA enterprise numbers that identify a platform.
const ENTERPRISES: &[(u32, Platform, &str)] = &[
    (9, NetworkEquipment, "Cisco device"),
    (311, Windows, "Windows"),
    (1248, Printer, "Epson printer"),
    (1602, Printer, "Canon printer"),
    (2435, Printer, "Brother printer"),
    (2636, NetworkEquipment, "Juniper device"),
    (6574, Nas, "Synology NAS"),
    (14988, NetworkEquipment, "MikroTik device"),
    (24681, Nas, "QNAP NAS"),
    (41112, NetworkEquipment, "Ubiquiti device"),
];

/// Advertised service types that point to a platform.
const ADVERTISED: &[(&str, Platform, &str)] = &[
    ("_pdl-datastream._tcp", Printer, "Printer"),
    ("_googlecast._tcp", Embedded, "Google Cast device"),
    ("_companion-link._tcp", Apple, "Apple device"),
    ("_workstation._tcp", Linux, "Linux"),
    ("_adb._tcp", Android, "Android device"),
];

/// Client and server releases that report this SMB build.
///
/// Releases delivered as enablement packages may keep reporting the base
/// build, so shared bases name the range.
fn windows_release(build: u16) -> Option<&'static str> {
    Some(match build {
        7601 => "Windows 7 SP1 or Windows Server 2008 R2 SP1",
        9200 => "Windows 8 or Windows Server 2012",
        9600 => "Windows 8.1 or Windows Server 2012 R2",
        10240 => "Windows 10 1507",
        14393 => "Windows 10 1607 or Windows Server 2016",
        17763 => "Windows 10 1809 or Windows Server 2019",
        19041..=19045 => "Windows 10 2004 to 22H2",
        20348 => "Windows Server 2022",
        22000 => "Windows 11 21H2",
        22621 => "Windows 11 22H2 or 23H2",
        22631 => "Windows 11 23H2",
        26100 => "Windows 11 24H2 or later, or Windows Server 2025",
        26200 => "Windows 11 25H2",
        26300 => "Windows 11 26H2",
        28000 => "Windows 11 26H1",
        _ => return None,
    })
}

/// A clue with the description to use if its platform wins.
struct Lead {
    clue: Clue,
    description: String,
}

struct Leads(Vec<Lead>);

impl Leads {
    fn add(
        &mut self,
        platform: Platform,
        strength: Strength,
        source: &str,
        detail: String,
        description: &str,
    ) {
        self.0.push(Lead {
            clue: Clue {
                platform,
                strength,
                source: source.to_owned(),
                detail,
            },
            description: description.to_owned(),
        });
    }

    fn text(&mut self, strength: Strength, source: &str, field: &str, text: &str) {
        let lower = text.to_ascii_lowercase();
        if let Some((_, platform, name)) = PRODUCTS.iter().find(|(part, ..)| has_word(&lower, part))
        {
            // A device's own model text is more useful than our generic name.
            let description = if strength == Strength::Direct {
                text
            } else {
                *name
            };
            self.add(
                *platform,
                strength,
                source,
                format!("{field}: {text}"),
                description,
            );
        }
    }

    fn http(&mut self, source: &str, http: &HttpInfo) {
        for (field, value) in [
            ("HTTP Server", &http.server),
            ("Page title", &http.title),
            ("HTTP realm", &http.realm),
        ] {
            if let Some(value) = value {
                self.text(Strength::Banner, source, field, value);
            }
        }
    }

    fn port_patterns(&mut self, open: &BTreeSet<u16>) {
        const PATTERNS: &[(&[u16], Platform, &str)] = &[
            (&[135], Windows, "Windows"),
            (&[62078], Apple, "Apple mobile device"),
            (&[9100], Printer, "Printer"),
            (&[515, 631], Printer, "Printer"),
            (&[5555], Android, "Android device"),
            (&[8291], NetworkEquipment, "MikroTik device"),
            (&[8009], Embedded, "Google Cast device"),
        ];
        for (ports, platform, name) in PATTERNS {
            if ports.iter().all(|port| open.contains(port)) {
                let list = ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                self.add(
                    *platform,
                    Strength::Port,
                    "open ports",
                    format!("Open port pattern: {list}"),
                    name,
                );
            }
        }
    }
}

fn mentions_samba(services: &[Service]) -> bool {
    services.iter().any(|service| {
        matches!(&service.reply, Reply::Banner(text) if text.to_ascii_lowercase().contains("samba"))
    })
}

fn gather(services: &[Service], udp: &UdpInfo, vendor: Option<&str>) -> Leads {
    let mut leads = Leads(Vec::new());
    let samba = mentions_samba(services);
    for service in services {
        let source = format!("{}/tcp", service.port);
        match &service.reply {
            Reply::Banner(text) => leads.text(Strength::Banner, &source, "Banner", text),
            Reply::Http(http) => leads.http(&source, http),
            Reply::Tls { tls, http } => {
                if let Some(subject) = &tls.subject {
                    leads.text(Strength::Banner, &source, "Certificate subject", subject);
                }
                if let Some(http) = http {
                    leads.http(&source, http);
                }
            }
            Reply::Smb(smb) => match smb.version {
                // Samba always reports version 6.1 build 0.
                Some(version) if samba || version == (6, 1, 0) => leads.add(
                    Linux,
                    Strength::Banner,
                    &source,
                    "SMB reply matches Samba".to_owned(),
                    SAMBA,
                ),
                Some((major, minor, build)) => leads.add(
                    Windows,
                    Strength::Direct,
                    &source,
                    format!("SMB reports Windows {major}.{minor} build {build}"),
                    &windows_release(build)
                        .map_or_else(|| format!("Windows build {build}"), str::to_owned),
                ),
                None => {}
            },
            Reply::None | Reply::Rdp(_) => {}
        }
    }
    leads.port_patterns(&services.iter().map(|service| service.port).collect());
    if let Some(ssdp) = &udp.ssdp {
        let model: Vec<_> = [&ssdp.manufacturer, &ssdp.model]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        leads.text(
            Strength::Direct,
            "1900/udp",
            "Device description",
            &model.join(" "),
        );
        if let Some(server) = &ssdp.server {
            leads.text(Strength::Banner, "1900/udp", "SSDP server", server);
        }
    }
    for (kind, platform, name) in ADVERTISED {
        if let Some(found) = udp.mdns_services.iter().find(|item| item.contains(kind)) {
            leads.add(
                *platform,
                Strength::Banner,
                "5353/udp",
                format!("Advertises {found}"),
                name,
            );
        }
    }
    if let Some((number, platform, name)) = ENTERPRISES
        .iter()
        .find(|(number, ..)| udp.snmp_enterprise == Some(*number))
    {
        leads.add(
            *platform,
            Strength::Banner,
            "161/udp",
            format!("SNMP engine ID has enterprise number {number}"),
            name,
        );
    }
    if let Some(vendor) = vendor {
        leads.text(Strength::Port, "MAC address", "Vendor", vendor);
    }
    // Samba runs on any Unix, so it supports a BSD named elsewhere.
    if leads.0.iter().any(|lead| lead.clue.platform == Bsd) {
        for lead in &mut leads.0 {
            if lead.description == SAMBA {
                lead.clue.platform = Bsd;
            }
        }
    }
    leads
}

fn is_general(platform: Platform) -> bool {
    matches!(platform, Linux | Bsd | Embedded)
}

/// A device type and the general system it may run on do not conflict.
fn compatible(left: Platform, right: Platform) -> bool {
    let device = |platform| {
        matches!(
            platform,
            NetworkEquipment | Printer | Camera | Nas | Android | Embedded
        )
    };
    left == right || (device(left) && is_general(right)) || (device(right) && is_general(left))
}

fn undecided(leads: Vec<Lead>, name: Option<String>) -> Identity {
    Identity {
        platform: Unknown,
        description: "Unknown device".to_owned(),
        name,
        confidence: Confidence::Unknown,
        evidence: Vec::new(),
        conflicts: leads.into_iter().map(|lead| lead.clue).collect(),
    }
}

/// Add the strongest clue per source, so one port cannot count twice.
fn scores(leads: &[Lead]) -> BTreeMap<Platform, u32> {
    let mut strongest = BTreeMap::new();
    for Lead { clue, .. } in leads {
        let entry = strongest
            .entry((clue.platform, clue.source.as_str()))
            .or_insert(clue.strength);
        *entry = clue.strength.max(*entry);
    }
    let mut scores = BTreeMap::new();
    for ((platform, _), strength) in strongest {
        *scores.entry(platform).or_default() += match strength {
            Strength::Port => 1,
            Strength::Banner => 3,
            Strength::Direct => 10,
        };
    }
    scores
}

fn choose(leads: &[Lead]) -> Option<Platform> {
    let scores = scores(leads);
    let has = |platform, strength| {
        leads
            .iter()
            .any(|lead| lead.clue.platform == platform && lead.clue.strength >= strength)
    };
    let direct: Vec<_> = scores
        .keys()
        .copied()
        .filter(|platform| has(*platform, Strength::Direct))
        .collect();
    if direct
        .iter()
        .any(|left| direct.iter().any(|right| !compatible(*left, *right)))
    {
        return None;
    }
    // The device's own statement decides, however many hosted services differ.
    let scores: BTreeMap<_, _> = scores
        .into_iter()
        .filter(|(platform, _)| direct.is_empty() || direct.contains(platform))
        .collect();
    let (&leader, &best) = scores.iter().max_by_key(|(_, score)| **score)?;
    // Prefer a supported device type over the system it runs on.
    let device = scores
        .iter()
        .filter(|(platform, _)| {
            is_general(leader)
                && !is_general(**platform)
                && compatible(leader, **platform)
                && has(**platform, Strength::Banner)
        })
        .max_by_key(|(_, score)| **score);
    if let Some((&device, _)) = device {
        return Some(device);
    }
    let tied = scores
        .iter()
        .any(|(&platform, &score)| score == best && !compatible(leader, platform));
    (!tied).then_some(leader)
}

fn device_name(services: &[Service], udp: &UdpInfo) -> Option<String> {
    let smb = services.iter().find_map(|service| match &service.reply {
        Reply::Smb(smb) => Some(smb),
        _ => None,
    });
    smb.and_then(|smb| smb.dns_name.clone().or_else(|| smb.netbios_name.clone()))
        .or_else(|| udp.netbios_names.first().cloned())
        .or_else(|| udp.ssdp.as_ref()?.friendly_name.clone())
}

/// Choose the best supported platform and list the evidence on both sides.
pub(super) fn classify(services: &[Service], udp: &UdpInfo, vendor: Option<&str>) -> Identity {
    let name = device_name(services, udp);
    let mut leads = gather(services, udp, vendor).0;
    leads.sort_by_key(|lead| std::cmp::Reverse(lead.clue.strength));
    let Some(platform) = choose(&leads) else {
        return undecided(leads, name);
    };
    let (support, against): (Vec<_>, Vec<_>) = leads
        .into_iter()
        .partition(|lead| compatible(platform, lead.clue.platform));
    let own = || support.iter().filter(|lead| lead.clue.platform == platform);
    let strength = own().map(|lead| lead.clue.strength).max();
    let sources: BTreeSet<_> = own().map(|lead| lead.clue.source.as_str()).collect();
    let disputed = against
        .iter()
        .any(|lead| lead.clue.strength >= Strength::Banner);
    let confidence = match strength {
        Some(Strength::Direct) if !disputed => Confidence::High,
        Some(Strength::Direct) => Confidence::Medium,
        Some(Strength::Banner) if sources.len() > 1 && !disputed => Confidence::Medium,
        _ => Confidence::Low,
    };
    // Prefer a named distribution to the generic Samba description.
    let description = own()
        .filter(|lead| Some(lead.clue.strength) == strength)
        .max_by_key(|lead| !lead.description.contains("Samba"))
        .map_or_else(
            || "Unknown device".to_owned(),
            |lead| lead.description.clone(),
        );
    Identity {
        platform,
        description,
        name,
        confidence,
        evidence: support.into_iter().map(|lead| lead.clue).collect(),
        conflicts: against.into_iter().map(|lead| lead.clue).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{HttpInfo, SmbInfo, SsdpInfo};
    use super::*;

    fn service(port: u16, reply: Reply) -> Service {
        Service {
            port,
            label: None,
            reply,
            error: None,
        }
    }

    fn smb(version: (u8, u8, u16)) -> Service {
        service(
            445,
            Reply::Smb(SmbInfo {
                version: Some(version),
                netbios_name: Some("EXAMPLE-PC".into()),
                ..SmbInfo::default()
            }),
        )
    }

    fn web(port: u16, server: &str) -> Service {
        service(
            port,
            Reply::Http(HttpInfo {
                status: 200,
                server: Some(server.into()),
                ..HttpInfo::default()
            }),
        )
    }

    fn model(name: &str) -> UdpInfo {
        UdpInfo {
            ssdp: Some(SsdpInfo {
                model: Some(name.into()),
                ..SsdpInfo::default()
            }),
            ..UdpInfo::default()
        }
    }

    #[test]
    fn windows_build_is_high_confidence() {
        let services = [smb((10, 0, 26100)), web(5357, "Microsoft-HTTPAPI/2.0")];
        let identity = classify(&services, &UdpInfo::default(), None);
        assert_eq!(identity.platform, Platform::Windows);
        assert_eq!(identity.confidence, Confidence::High);
        assert_eq!(
            identity.description,
            "Windows 11 24H2 or later, or Windows Server 2025"
        );
        assert_eq!(identity.name.as_deref(), Some("EXAMPLE-PC"));
        assert!(identity.evidence[0].detail.contains("build 26100"));
        let other = classify(&[smb((10, 0, 64000))], &UdpInfo::default(), None);
        assert_eq!(other.description, "Windows build 64000");
    }

    #[test]
    fn samba_is_not_windows() {
        let ssh = service(
            22,
            Reply::Banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13".into()),
        );
        let identity = classify(&[ssh, smb((6, 1, 0))], &UdpInfo::default(), None);
        assert_eq!(identity.platform, Platform::Linux);
        assert_eq!(identity.confidence, Confidence::Medium);
        assert!(identity.description.contains("Ubuntu"));
        let named = service(8080, Reply::Banner("Samba 4".into()));
        let identity = classify(&[named, smb((10, 0, 20348))], &UdpInfo::default(), None);
        assert_eq!(identity.platform, Platform::Linux);
    }

    #[test]
    fn printer_and_router_are_recognized() {
        let printer = [service(631, Reply::None), service(9100, Reply::None)];
        let identity = classify(&printer, &model("Example LaserJet 100"), None);
        assert_eq!(identity.platform, Platform::Printer);
        assert_eq!(identity.confidence, Confidence::High);
        assert!(identity.description.contains("LaserJet 100"));

        let router = [
            service(23, Reply::Banner("MikroTik v7".into())),
            service(8291, Reply::None),
        ];
        let identity = classify(&router, &UdpInfo::default(), None);
        assert_eq!(identity.platform, Platform::NetworkEquipment);
        assert_eq!(identity.confidence, Confidence::Medium);
    }

    #[test]
    fn hosted_services_do_not_outvote_a_direct_statement() {
        let mut services = vec![smb((10, 0, 26100))];
        services.extend([8081, 8082, 8083, 8084].map(|port| web(port, "Apache (Debian)")));
        let identity = classify(&services, &UdpInfo::default(), None);
        assert_eq!(identity.platform, Platform::Windows);
        assert_eq!(identity.confidence, Confidence::Medium);
        assert_eq!(identity.conflicts.len(), 4);
    }

    #[test]
    fn samba_on_bsd_is_bsd() {
        let ssh = service(22, Reply::Banner("SSH-2.0-OpenSSH_9.6 FreeBSD-1".into()));
        let identity = classify(&[ssh, smb((6, 1, 0))], &UdpInfo::default(), None);
        assert_eq!(identity.platform, Platform::Bsd);
        assert_eq!(identity.description, "FreeBSD");
        assert_eq!(identity.confidence, Confidence::Medium);
    }

    #[test]
    fn a_device_running_linux_keeps_its_device_type() {
        let services = [
            web(80, "Linux/5.10 lighttpd"),
            service(22, Reply::Banner("SSH-2.0-dropbear Debian".into())),
        ];
        let identity = classify(&services, &model("Example Network Camera"), None);
        assert_eq!(identity.platform, Platform::Camera);
        assert_eq!(identity.conflicts, []);
    }

    #[test]
    fn ports_alone_are_low_confidence() {
        let services = [service(135, Reply::None), service(445, Reply::None)];
        let identity = classify(&services, &UdpInfo::default(), None);
        assert_eq!(identity.platform, Platform::Windows);
        assert_eq!(identity.confidence, Confidence::Low);
    }

    #[test]
    fn the_rpc_port_alone_suggests_windows() {
        let services = [service(135, Reply::None), service(5357, Reply::None)];
        let identity = classify(&services, &UdpInfo::default(), None);
        assert_eq!(identity.platform, Platform::Windows);
        assert_eq!(identity.confidence, Confidence::Low);
    }

    #[test]
    fn conflicting_direct_clues_are_unknown() {
        let identity = classify(
            &[smb((10, 0, 26100))],
            &model("Example Network Camera"),
            None,
        );
        assert_eq!(identity.platform, Platform::Unknown);
        assert_eq!(identity.confidence, Confidence::Unknown);
        assert_eq!(identity.conflicts.len(), 2);
    }

    #[test]
    fn no_evidence_is_unknown() {
        let identity = classify(&[service(80, Reply::None)], &UdpInfo::default(), None);
        assert_eq!(identity.platform, Platform::Unknown);
        assert_eq!(identity.description, "Unknown device");
        assert_eq!(identity.evidence, []);
    }
}
