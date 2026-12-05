use clap::Args;
use defenderemus_core::{forgejo, repositories};
use serde::Serialize;
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

#[derive(Args)]
pub(crate) struct LocalArgs {
    /// Root directory to search recursively for Git worktrees.
    root: PathBuf,
    /// Write the complete report as JSON.
    #[arg(long)]
    json: bool,
}
#[derive(Args)]
pub(crate) struct ForgejoArgs {
    /// HTTPS origin of the Forgejo server.
    host: String,
    /// User or organization that owns the repositories.
    owner: String,
    /// Treat the owner as an organization.
    #[arg(long)]
    organization: bool,
    /// Write the complete report as JSON.
    #[arg(long)]
    json: bool,
}
fn save(path: &Path, kind: &str, report: &impl Serialize) -> io::Result<i64> {
    let time = UNIX_EPOCH.elapsed().map_err(io::Error::other)?.as_secs();
    crate::storage::save_investigation(path, time, kind, report)
}
pub(crate) fn github(
    args: &crate::github::AuditArgs,
    path: &Path,
    out: &mut impl Write,
) -> io::Result<()> {
    let report = defenderemus_core::github::audit(&args.owner)?;
    let id = save(path, "github", &report)?;
    if args.json {
        crate::write_json(out, &report)
    } else {
        writeln!(out, "Saved GitHub security report {id}")?;
        crate::github::print(report, out)
    }
}
pub(crate) fn local(args: &LocalArgs, path: &Path, out: &mut impl Write) -> io::Result<()> {
    let report = repositories::audit_local(&args.root)?;
    let id = save(path, "repositories-local", &report)?;
    if args.json {
        return crate::write_json(out, &report);
    }
    writeln!(
        out,
        "Saved local repository report {id}: {} repositories",
        report.repositories.len()
    )?;
    for repo in &report.repositories {
        print_scan(repo, out)?;
    }
    for error in report.discovery_errors {
        writeln!(out, "Discovery unavailable: {}", error.escape_debug())?;
    }
    Ok(())
}
pub(crate) fn forgejo(args: &ForgejoArgs, path: &Path, out: &mut impl Write) -> io::Result<()> {
    let report = forgejo::audit(&args.host, &args.owner, args.organization)?;
    let id = save(path, "forgejo", &report)?;
    if args.json {
        return crate::write_json(out, &report);
    }
    writeln!(
        out,
        "Saved Forgejo report {id}: {} repositories",
        report.repositories.len()
    )?;
    for repo in &report.repositories {
        writeln!(
            out,
            "{}: {}",
            repo.name.escape_debug(),
            repo.security_issues.as_ref().map_or_else(
                || "security issues unavailable".into(),
                |items| format!("{} security issues", items.len())
            )
        )?;
        print_scan(&repo.dependency_scan, out)?;
    }
    Ok(())
}
pub(crate) fn print_scan(
    scan: &repositories::RepositoryScan,
    out: &mut impl Write,
) -> io::Result<()> {
    if let Some(result) = &scan.result {
        let groups = result["Results"].as_array().map_or(&[][..], Vec::as_slice);
        let packages: usize = groups
            .iter()
            .map(|group| group["Packages"].as_array().map_or(0, Vec::len))
            .sum();
        let vulnerabilities: usize = groups
            .iter()
            .map(|group| group["Vulnerabilities"].as_array().map_or(0, Vec::len))
            .sum();
        writeln!(
            out,
            "  {}: {packages} packages, {vulnerabilities} vulnerability findings",
            scan.target.escape_debug()
        )?;
        if let Some(gaps) = result["coverage_gaps"].as_array() {
            for gap in gaps {
                if let Some(gap) = gap.as_str() {
                    writeln!(out, "    Coverage: {}", gap.escape_debug())?;
                }
            }
        }
        for group in groups {
            if let Some(items) = group["Vulnerabilities"].as_array() {
                for item in items {
                    writeln!(
                        out,
                        "    {} {} {} → {} ({})",
                        item["VulnerabilityID"]
                            .as_str()
                            .unwrap_or("unknown")
                            .escape_debug(),
                        item["PkgName"].as_str().unwrap_or("unknown").escape_debug(),
                        item["InstalledVersion"]
                            .as_str()
                            .unwrap_or("unknown")
                            .escape_debug(),
                        item["FixedVersion"]
                            .as_str()
                            .filter(|version| !version.is_empty())
                            .unwrap_or("no fix reported")
                            .escape_debug(),
                        item["Severity"]
                            .as_str()
                            .unwrap_or("unknown")
                            .escape_debug()
                    )?;
                }
            }
        }
    } else {
        writeln!(
            out,
            "  {}: scan unavailable ({})",
            scan.target.escape_debug(),
            scan.error
                .as_deref()
                .unwrap_or("unknown error")
                .escape_debug()
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn displays_no_fix_when_advisory_version_is_empty() {
        let scan = repositories::RepositoryScan {
            target: "example".into(),
            result: Some(
                json!({"Results":[{"Vulnerabilities":[{"PkgName":"demo","InstalledVersion":"1.0","VulnerabilityID":"ID-1","FixedVersion":""}]}]}),
            ),
            error: None,
        };
        let mut output = Vec::new();
        print_scan(&scan, &mut output).unwrap();
        assert!(
            String::from_utf8(output)
                .unwrap()
                .contains("no fix reported")
        );
    }
}
