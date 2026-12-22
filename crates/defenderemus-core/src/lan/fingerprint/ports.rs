//! Default TCP ports, their usual services and port-list parsing.

/// Ports used by computers, phones, printers, cameras, storage, media and
/// network equipment, plus common databases and remote access tools.
#[rustfmt::skip]
pub const DEFAULT_TCP: &[u16] = &[
    7, 9, 13, 17, 19, 20, 21, 22, 23, 25, 26, 37, 49, 53, 70, 79, 80, 81, 82, 83, 84, 85, 87,
    88, 89, 90, 99, 106, 110, 111, 113, 119, 129, 135, 137, 138, 139, 143, 144, 161, 179, 199,
    222, 264, 311, 389, 407, 427, 443, 444, 445, 464, 465, 491, 497, 500, 512, 513, 514, 515,
    543, 544, 548, 554, 587, 593, 623, 631, 636, 646, 660, 705, 783, 800, 808, 843, 853, 873,
    880, 888, 898, 900, 902, 903, 981, 987, 990, 992, 993, 995, 1000, 1022, 1024, 1025, 1026,
    1027, 1028, 1029, 1080, 1099, 1110, 1194, 1234, 1311, 1352, 1433, 1434, 1494, 1500, 1521,
    1688, 1700, 1720, 1723, 1755, 1801, 1883, 1900, 1935, 1980, 1990, 2000, 2001, 2002, 2049,
    2082, 2083, 2086, 2087, 2103, 2105, 2107, 2121, 2179, 2181, 2200, 2222, 2323, 2375, 2376,
    2379, 2380, 2404, 2480, 2601, 2869, 3000, 3001, 3128, 3260, 3268, 3269, 3283, 3300, 3306,
    3310, 3333, 3389, 3478, 3493, 3632, 3689, 3690, 3910, 4000, 4040, 4070, 4242, 4369, 4443,
    4444, 4567, 4711, 4786, 4840, 4848, 4899, 5000, 5001, 5003, 5005, 5009, 5040, 5051, 5060,
    5061, 5094, 5100, 5190, 5222, 5223, 5269, 5353, 5357, 5358, 5431, 5432, 5500, 5555, 5601,
    5631, 5666, 5672, 5683, 5700, 5722, 5800, 5801, 5900, 5901, 5902, 5938, 5984, 5985, 5986,
    6000, 6001, 6112, 6129, 6346, 6379, 6443, 6466, 6467, 6566, 6600, 6660, 6667, 6668, 6881,
    6969, 7000, 7001, 7002, 7070, 7077, 7100, 7443, 7474, 7547, 7676, 7680, 7777, 7778, 8000,
    8001, 8002, 8006, 8008, 8009, 8010, 8020, 8060, 8069, 8080, 8081, 8082, 8083, 8086, 8087,
    8088, 8089, 8090, 8096, 8099, 8123, 8161, 8181, 8182, 8200, 8222, 8291, 8333, 8400, 8443,
    8444, 8500, 8554, 8600, 8686, 8728, 8729, 8800, 8834, 8843, 8880, 8883, 8888, 8899, 8920,
    9000, 9001, 9002, 9040, 9050, 9080, 9090, 9091, 9092, 9093, 9100, 9101, 9102, 9112, 9200,
    9220, 9295, 9300, 9418, 9443, 9500, 9600, 9876, 9955, 9981, 9999, 10000, 10001, 10243,
    10250, 10255, 10443, 11211, 11434, 12345, 13131, 15672, 16010, 16992, 16993, 17500, 18080,
    19000, 20000, 20005, 22000, 25565, 27017, 27036, 28017, 30005, 32400, 32469, 32500, 34567,
    37215, 37777, 41800, 44818, 47001, 47808, 49000, 49152, 49153, 49154, 49443, 49664, 49665,
    49666, 49667, 49668, 49669, 49670, 49671, 49672, 49673, 49674, 49675, 50000, 50070, 51413,
    52869, 55443, 57621, 59777, 60000, 61616, 62078,
];

/// The service usually found on a port. The port alone does not prove it.
#[must_use]
pub fn label(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "ftp",
        22 => "ssh",
        23 | 2323 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 | 3000 | 5000 | 8008 | 8080 => "http",
        88 => "kerberos",
        110 => "pop3",
        111 => "rpcbind",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        389 => "ldap",
        443 | 8443 => "https",
        445 => "smb",
        515 => "printer",
        548 => "afp",
        554 => "rtsp",
        631 => "ipp",
        636 => "ldaps",
        873 => "rsync",
        993 => "imaps",
        995 => "pop3s",
        1433 => "mssql",
        1521 => "oracle",
        1723 => "pptp",
        1883 => "mqtt",
        2049 => "nfs",
        2375 => "docker",
        2376 => "docker-tls",
        3306 => "mysql",
        3389 => "rdp",
        5060 => "sip",
        5357 => "wsdapi",
        5432 => "postgresql",
        5555 => "adb",
        5900 => "vnc",
        5985 => "winrm",
        5986 => "winrm-tls",
        6379 => "redis",
        6443 => "kubernetes",
        7000 => "airplay",
        8009 => "cast",
        8291 => "winbox",
        8728 => "routeros-api",
        9100 => "jetdirect",
        9200 => "elasticsearch",
        11211 => "memcached",
        27017 => "mongodb",
        32400 => "plex",
        62078 => "apple-lockdown",
        _ => return None,
    })
}

/// Parse a list such as `22,80,8000-8100` into sorted, unique ports.
///
/// # Errors
///
/// Returns a message for empty items, port 0, numbers above 65535 and
/// ranges that run backwards.
pub fn parse(list: &str) -> Result<Vec<u16>, String> {
    let number = |text: &str| {
        text.parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| format!("invalid port {text:?}"))
    };
    let mut ports = std::collections::BTreeSet::new();
    for entry in list.split(',') {
        let (start, end) = entry.split_once('-').unwrap_or((entry, entry));
        let (start, end) = (number(start)?, number(end)?);
        if start > end {
            return Err(format!("port range {entry:?} runs backwards"));
        }
        ports.extend(start..=end);
    }
    Ok(ports.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ranges_and_rejects_bad_ports() {
        assert_eq!(
            parse("80,22,8000-8002,80"),
            Ok(vec![22, 80, 8000, 8001, 8002])
        );
        for bad in ["", "0", "65536", "90-80", "a", "1,,2", "0-5"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert_eq!(parse("1-65535").map(|ports| ports.len()), Ok(65535));
    }

    #[test]
    fn default_ports_are_sorted_unique_and_cover_platforms() {
        assert!(DEFAULT_TCP.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(
            (200..=500).contains(&DEFAULT_TCP.len()),
            "{}",
            DEFAULT_TCP.len()
        );
        let expected = [
            22, 23, 80, 135, 139, 443, 445, 554, 631, 2375, 3389, 5357, 5555, 5900, 8009, 8291,
            9100, 32400, 62078,
        ];
        for port in expected.into_iter().chain(49664..=49675) {
            assert!(DEFAULT_TCP.contains(&port), "{port}");
        }
        assert_eq!(label(445), Some("smb"));
        assert_eq!(label(1), None);
    }
}
