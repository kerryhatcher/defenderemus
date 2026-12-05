use clap::Args;
use defenderemus_core::github::{self, Coverage};
use std::io::{self, Write};

#[derive(Args)]
pub(crate) struct AuditArgs {
    /// GitHub user or organization whose owned repositories to inspect.
    pub(crate) owner: String,
    /// Write the complete evidence as JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

fn count<T>(coverage: &Coverage<Vec<T>>) -> String {
    coverage.data.as_ref().map_or_else(
        || {
            format!(
                "unavailable ({})",
                coverage
                    .error
                    .as_deref()
                    .unwrap_or("unknown error")
                    .escape_debug()
            )
        },
        |items| items.len().to_string(),
    )
}

pub(crate) fn print(report: github::GithubReport, stdout: &mut impl Write) -> io::Result<()> {
    writeln!(
        stdout,
        "GitHub security dashboard: {} ({} repositories)",
        report.owner,
        report.repositories.len()
    )?;
    for error in &report.discovery_errors {
        writeln!(stdout, "  Coverage: {}", error.escape_debug())?;
    }
    for repo in report.repositories {
        writeln!(
            stdout,
            "\n{}{} — {}",
            repo.name.escape_debug(),
            if repo.archived { " [archived]" } else { "" },
            repo.url.escape_debug()
        )?;
        crate::repositories::print_scan(&repo.dependency_scan, stdout)?;
        writeln!(
            stdout,
            "  Dependabot alerts: {}; update PRs: {}; security issues: {}",
            count(&repo.dependabot_alerts),
            count(&repo.dependabot_pull_requests),
            count(&repo.security_issues)
        )?;
        writeln!(
            stdout,
            "  Security advisories: {}; code scanning: {}; secret scanning: {}",
            count(&repo.security_advisories),
            count(&repo.code_scanning_alerts),
            count(&repo.secret_scanning_alerts)
        )?;
        writeln!(
            stdout,
            "  Dependabot security updates: {}",
            if repo.dependabot_security_updates.data == Some(true) {
                "enabled"
            } else {
                "unavailable or disabled"
            }
        )?;
        if let Some(alerts) = &repo.dependabot_alerts.data {
            for alert in alerts {
                let package = alert["dependency"]["package"]["name"]
                    .as_str()
                    .unwrap_or("unknown package");
                let severity = alert["security_advisory"]["severity"]
                    .as_str()
                    .unwrap_or("unknown severity");
                let summary = alert["security_advisory"]["summary"]
                    .as_str()
                    .unwrap_or("no summary");
                let url = alert["html_url"].as_str().unwrap_or("");
                writeln!(
                    stdout,
                    "    {} [{}]: {} {}",
                    package.escape_debug(),
                    severity.escape_debug(),
                    summary.escape_debug(),
                    url.escape_debug()
                )?;
            }
        }
        for (label, items) in [
            ("Issue", &repo.security_issues),
            ("Dependabot PR", &repo.dependabot_pull_requests),
        ] {
            if let Some(items) = &items.data {
                for item in items {
                    writeln!(
                        stdout,
                        "    {label}: {} {}",
                        item["title"].as_str().unwrap_or("untitled").escape_debug(),
                        item["html_url"].as_str().unwrap_or("").escape_debug()
                    )?;
                }
            }
        }
        if let Some(config) = repo.dependabot_configuration.data {
            writeln!(
                stdout,
                "  Dependabot configuration: {}; ecosystems: {}",
                if config.present { "present" } else { "missing" },
                config.configured_ecosystems.join(", ").escape_debug()
            )?;
            for note in config.notes {
                writeln!(stdout, "    {}", note.escape_debug())?;
            }
        } else {
            writeln!(
                stdout,
                "  Dependabot configuration: unavailable ({})",
                repo.dependabot_configuration
                    .error
                    .unwrap_or_default()
                    .escape_debug()
            )?;
        }
    }
    Ok(())
}
