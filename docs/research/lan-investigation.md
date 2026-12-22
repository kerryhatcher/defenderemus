# LAN device identification and intrusion detection

## OS fingerprinting

| Tool | Evidence and data | Architecture and output |
| --- | --- | --- |
| p0f | TCP SYN and SYN-ACK features such as options and receive window, matched against a local signature file | Passive libpcap sensor or offline capture reader. Outputs text observations and can expose a local query socket. [p0f documentation](https://github.com/p0f/p0f/blob/master/docs/README) |
| Nmap | Replies to active probes, matched against `nmap-os-db` | Active scanner with OS guesses and match quality. Useful when an owner authorizes direct probing and passive evidence is insufficient. [Nmap OS detection](https://nmap.org/book/osdetect.html) |

p0f reports the endpoint it fingerprinted in `subj`. In a client SYN the
subject is the initiator. In a server SYN-ACK the subject is the responder.
Preserve p0f's labels, match modifiers, and observation times. TCP stack
settings, signature age, middleboxes, and shared or reassigned IPs can weaken a
match. A Windows-family hint supports inventory review. It does not identify the
owner, establish the exact Windows build, or explain a connection's intent.
[p0f log format](https://github.com/p0f/p0f/blob/master/docs/README) ·
[p0f TCP matcher](https://github.com/p0f/p0f/blob/master/fp_tcp.c)

Defenderemus imports existing p0f TCP observations. Compare the log timestamps
in the sensor's local time with DHCP lease history and Linux log times before
associating the observations with a device. An ordinary endpoint can see its
own connections and some broadcast traffic. Use a switch mirror, network TAP,
or appropriately placed sensor to observe unicast between other endpoints.
[Zeek sensor placement](https://docs.zeek.org/en/current/monitoring.html)

`lan-fingerprint` uses active evidence that needs no root access: open TCP
ports and replies sent before authentication. An SMB server's NTLM challenge
carries the Windows version, build, and computer name in fields defined by
MS-NLMP. Samba fills the version with 6.1 build 0, so that value is read as
Samba. Windows releases delivered as enablement packages can keep the build
of the release they extend, so shared builds name a range. The signatures are
our own because Nmap's data files are covered by the Nmap Public Source
License. [MS-NLMP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/) ·
[MS-SMB2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/)

## MAC address registries

The IEEE Registration Authority publishes MA-L, MA-M, and MA-S assignments
with 24-, 28-, and 36-bit prefixes. Wireshark compiles a local manufacturer
table from public sources and exports it as text with `tshark -G manuf`.
The most specific matching prefix is appropriate when multiple ranges match.
The registry names the organization assigned the range, which may differ from
the device brand or operating system. A locally administered bit may reflect
address randomization, virtualization, or manual configuration. Defenderemus
leaves vendor attribution unknown for those addresses.
[IEEE public listings](https://standards.ieee.org/products-programs/regauth/) ·
[TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html) ·
[RFC 9724](https://www.rfc-editor.org/rfc/rfc9724.html)

Linux neighbor entries are local cache evidence. A stale entry can survive
after a device disconnects, and a missing entry can simply mean this Linux
host has not communicated with the peer recently. Compare the observed MAC
and IP with a router lease, access-point association, or managed switch record
for the time in question. [ip-neighbour documentation](https://man7.org/linux/man-pages/man8/ip-neighbour.8.html)

## Intrusion detection and response

| Tool | Evidence and data | Architecture and output |
| --- | --- | --- |
| Suricata | Rule matches, protocol metadata, and flows on traffic seen by the sensor | Passive IDS or inline IPS. EVE JSON can link alerts and related events by `flow_id`. Defenderemus imports selected inbound alert metadata. [Suricata EVE format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html) |
| Zeek | Connection and application protocol events derived from observed traffic | Passive network monitor with scripts and structured logs. `conn.log` can show connection attempts with no observed reply or a rejection, which helps review activity across multiple destination ports. [Zeek connection log](https://docs.zeek.org/en/current/logs/conn.html) |
| Fail2ban | Repeated events matching filters for services such as OpenSSH | Local daemon with jails that combine a log source, filter, and actions. A jail can apply temporary firewall bans. Its current ban list describes current jail state. [Fail2ban jail configuration](https://github.com/fail2ban/fail2ban/blob/master/man/jail.conf.5) · [OpenSSH filter](https://github.com/fail2ban/fail2ban/blob/master/config/filter.d/sshd.conf) |
| Wazuh | Endpoint logs and changes, including file integrity and security events | Endpoint agents send telemetry to a manager for analysis and correlation. The indexer and dashboard support review across multiple Linux hosts. [Wazuh architecture](https://documentation.wazuh.com/current/getting-started/architecture.html) |

An IDS alert identifies a rule match. Review its timestamp, source, destination,
signature, action, and related flow before deciding what occurred. Its absence
can reflect sensor placement, available rules, or retention. An SSH failure
shows rejected authentication and a successful login shows accepted credentials.
Either can have a legitimate explanation. Fail2ban's current ban list omits
expired bans and depends on the jail's filter, thresholds, and visible logs.
[Suricata EVE format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html) ·
[Fail2ban client](https://github.com/fail2ban/fail2ban/blob/master/man/fail2ban-client.1)

Defenderemus uses these tools as evidence sources. Start by establishing the
device's IP and MAC at the relevant time, then review each affected Linux
host's SSH activity. If a sensor saw the relevant traffic, compare the host
records with alerts or connection logs from the same interval.
[Investigation commands](../usage.md#investigate-a-lan-device)
