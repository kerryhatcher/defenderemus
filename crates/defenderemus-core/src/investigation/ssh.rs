//! Summarize observable OpenSSH authentication events and current Fail2ban bans.

use super::now;
use crate::{Check, CheckStatus, linux};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;
use std::{collections::BTreeMap, io, net::IpAddr};

#[derive(Debug, Serialize)]
pub struct Review {
    pub collected_at_unix_seconds: u64,
    pub hostname: Option<String>,
    pub fail2ban_jail: Option<String>,
    pub source_filter: Option<IpAddr>,
    pub hours: u32,
    pub journal_limit: u32,
    pub journal_entries_read: usize,
    pub journal_limit_reached: bool,
    pub unparsed_journal_entries: usize,
    pub checks: Vec<Check>,
    pub sources: BTreeMap<IpAddr, Source>,
}

#[derive(Debug, Default, Serialize)]
pub struct Source {
    pub failed: usize,
    pub accepted: usize,
    pub invalid_user: usize,
    pub first_seen_unix_us: Option<u64>,
    pub last_seen_unix_us: Option<u64>,
    pub last_accepted_unix_us: Option<u64>,
    pub currently_banned: Option<bool>,
}

#[derive(Deserialize)]
struct Entry<'a> {
    #[serde(rename = "MESSAGE")]
    message: std::borrow::Cow<'a, str>,
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    timestamp: &'a str,
}

enum Event {
    Failed,
    Accepted,
    InvalidUser,
}

/// Review the local system journal and optionally read a Fail2ban jail's ban list.
///
/// # Errors
/// Returns an error for invalid limits, a malformed jail name, or clock errors.
pub fn review(
    source: Option<IpAddr>,
    hours: NonZeroU32,
    limit: NonZeroU32,
    jail: Option<&str>,
) -> io::Result<Review> {
    let hours = hours.get();
    let limit = limit.get();
    if hours > 720 || limit > 10_000 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "journal limits exceed 720 hours or 10000 entries",
        ));
    }
    if jail.is_some_and(|name| {
        name.is_empty()
            || name.starts_with('-')
            || name.len() > 64
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Fail2ban jail name",
        ));
    }
    let mut report = Review {
        collected_at_unix_seconds: now()?,
        hostname: crate::linux_hostname(),
        fail2ban_jail: jail.map(str::to_owned),
        source_filter: source.map(|ip| ip.to_canonical()),
        hours,
        journal_limit: limit,
        journal_entries_read: 0,
        journal_limit_reached: false,
        unparsed_journal_entries: 0,
        checks: Vec::new(),
        sources: BTreeMap::new(),
    };
    let journal = linux::run(
        "/usr/bin/journalctl",
        &[
            "--system",
            "--no-pager",
            "--output=json",
            "--output-fields=MESSAGE",
            "--since",
            &format!("{hours} hours ago"),
            "-n",
            &(limit + 1).to_string(),
            "_COMM=sshd",
            "_COMM=sshd-session",
            "_COMM=sshd-auth",
        ],
        "12s",
    );
    let (status, detail) = match journal {
        Ok(output) if output.status.success() => {
            summarize_journal(&String::from_utf8_lossy(&output.stdout), &mut report);
            if report.journal_limit_reached
                || report.unparsed_journal_entries > 0
                || report.journal_entries_read == 0
                || !output.stderr.is_empty()
            {
                (CheckStatus::Inconclusive, "Journal coverage is limited. Check permissions, retention, entry limit, and SSH logging configuration.".to_owned())
            } else {
                (
                    CheckStatus::Completed,
                    "Read accessible system journal records for OpenSSH processes.".to_owned(),
                )
            }
        }
        Ok(output) => (
            CheckStatus::Unavailable,
            format!(
                "Could not read the system journal: {}",
                linux::diagnostic(&output)
            ),
        ),
        Err(error) => (
            CheckStatus::Unavailable,
            format!("Could not run journalctl: {error}"),
        ),
    };
    report.checks.push(Check {
        name: "ssh_journal",
        status,
        detail,
    });
    if let Some(jail) = jail {
        read_bans(jail, &mut report);
    }
    Ok(report)
}

fn read_bans(jail: &str, report: &mut Review) {
    let (status, detail) = match linux::run("fail2ban-client", &["get", jail, "banip"], "5s") {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout);
            if let Ok(bans) = text
                .split_whitespace()
                .map(str::parse::<IpAddr>)
                .collect::<Result<Vec<_>, _>>()
            {
                for source in report.sources.values_mut() {
                    source.currently_banned = Some(false);
                }
                for ip in bans.into_iter().map(|ip| ip.to_canonical()) {
                    if report.source_filter.is_none_or(|source| source == ip) {
                        report.sources.entry(ip).or_default().currently_banned = Some(true);
                    }
                }
                (
                    CheckStatus::Completed,
                    format!("Read the current ban list for jail {jail}."),
                )
            } else {
                (
                    CheckStatus::Inconclusive,
                    format!("Could not interpret the ban list for jail {jail}."),
                )
            }
        }
        Ok(output) => (
            CheckStatus::Unavailable,
            format!("Could not read jail {jail}: {}", linux::diagnostic(&output)),
        ),
        Err(error) => (
            CheckStatus::Unavailable,
            format!("Could not run fail2ban-client: {error}"),
        ),
    };
    report.checks.push(Check {
        name: "fail2ban_bans",
        status,
        detail,
    });
}

fn summarize_journal(text: &str, report: &mut Review) {
    let mut lines = text.lines().rev().filter(|line| !line.trim().is_empty());
    for line in lines.by_ref().take(report.journal_limit as usize) {
        report.journal_entries_read += 1;
        let Ok(entry) = serde_json::from_str::<Entry<'_>>(line) else {
            report.unparsed_journal_entries += 1;
            continue;
        };
        let Some((event, ip)) = parse_message(&entry.message) else {
            continue;
        };
        if report.source_filter.is_some_and(|source| source != ip) {
            continue;
        }
        let Ok(timestamp) = entry.timestamp.parse::<u64>() else {
            report.unparsed_journal_entries += 1;
            continue;
        };
        let source = report.sources.entry(ip).or_default();
        match event {
            Event::Failed => source.failed += 1,
            Event::Accepted => {
                source.accepted += 1;
                source.last_accepted_unix_us = Some(
                    source
                        .last_accepted_unix_us
                        .map_or(timestamp, |t| t.max(timestamp)),
                );
            }
            Event::InvalidUser => source.invalid_user += 1,
        }
        source.first_seen_unix_us = Some(
            source
                .first_seen_unix_us
                .map_or(timestamp, |t| t.min(timestamp)),
        );
        source.last_seen_unix_us = Some(
            source
                .last_seen_unix_us
                .map_or(timestamp, |t| t.max(timestamp)),
        );
    }
    report.journal_limit_reached = lines.next().is_some();
}

fn parse_message(message: &str) -> Option<(Event, IpAddr)> {
    let event = if message.starts_with("Failed ") {
        Event::Failed
    } else if message.starts_with("Accepted ") {
        Event::Accepted
    } else if message.starts_with("Invalid user ") {
        Event::InvalidUser
    } else {
        return None;
    };
    // Ignore the comment or key material that can follow the remote port.
    let (authentication, _) = message.split_once(" ssh2").unwrap_or((message, ""));
    let (_, remote) = authentication.rsplit_once(" from ")?;
    let (ip, port) = remote.split_once(" port ")?;
    let _: u16 = port.split_whitespace().next()?.parse().ok()?;
    Some((event, ip.parse::<IpAddr>().ok()?.to_canonical()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_authentication_results_and_reports_limit() {
        let ip: IpAddr = "192.0.2.4".parse().unwrap();
        let mut report = Review {
            collected_at_unix_seconds: 0,
            hostname: None,
            fail2ban_jail: None,
            source_filter: Some(ip),
            hours: 24,
            journal_limit: 4,
            journal_entries_read: 0,
            journal_limit_reached: false,
            unparsed_journal_entries: 0,
            checks: Vec::new(),
            sources: BTreeMap::new(),
        };
        summarize_journal(
            concat!(
                "{\"MESSAGE\":\"Accepted publickey for old from 192.0.2.4 port 52 ssh2\",\"__REALTIME_TIMESTAMP\":\"1\"}\n",
                "{\"MESSAGE\":\"Failed password for invalid user me from ::ffff:192.0.2.4 port 52 ssh2\",\"__REALTIME_TIMESTAMP\":\"2\"}\n",
                "{\"MESSAGE\":\"Invalid user me from 192.0.2.4 port 52\",\"__REALTIME_TIMESTAMP\":\"3\"}\n",
                "{\"MESSAGE\":\"Accepted publickey for me from 192.0.2.4 port 52 ssh2: ED25519 SHA256:example\",\"__REALTIME_TIMESTAMP\":\"4\"}\n",
                "{\"MESSAGE\":\"Failed password for me from 192.0.2.5 port 52 ssh2\",\"__REALTIME_TIMESTAMP\":\"5\"}\n",
            ),
            &mut report,
        );
        assert!(report.journal_limit_reached);
        assert_eq!(report.sources.len(), 1);
        let source = &report.sources[&ip];
        assert_eq!(
            (source.failed, source.invalid_user, source.accepted),
            (1, 1, 1)
        );
        assert_eq!(source.first_seen_unix_us, Some(2));
        assert_eq!(source.last_seen_unix_us, Some(4));
        assert_eq!(source.last_accepted_unix_us, Some(4));
    }
}
