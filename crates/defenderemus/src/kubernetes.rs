use crate::write_json;
use clap::Args;
use defenderemus_core::kubernetes;
use std::io::{self, Write};

#[derive(Args)]
pub(crate) struct AuditArgs {
    /// Also look up image tags on this registry host (repeatable, include any port).
    #[arg(long, value_name = "HOST")]
    registry: Vec<String>,

    /// Write the version and exposure inventory as JSON.
    #[arg(long)]
    json: bool,
}

pub(crate) fn save(args: &AuditArgs, path: &std::path::Path) -> io::Result<i64> {
    let report = kubernetes::audit(&args.registry)?;
    let time = std::time::UNIX_EPOCH
        .elapsed()
        .map_err(io::Error::other)?
        .as_secs();
    crate::storage::save_investigation(path, time, "kubernetes", &report)
}

pub(crate) fn run(args: &AuditArgs, stdout: &mut impl Write) -> io::Result<()> {
    let report = kubernetes::audit(&args.registry)?;
    if args.json {
        return write_json(stdout, &report);
    }

    if let Some(latest) = &report.latest_upstream_kubernetes {
        writeln!(stdout, "Latest upstream Kubernetes release {latest}")?;
    }
    for check in report.checks {
        writeln!(
            stdout,
            "{} ({:?}) — {}",
            check.name,
            check.status,
            check.detail.escape_debug()
        )?;
    }
    for context in report.contexts {
        writeln!(stdout, "\nContext {}", context.name.escape_debug())?;
        for component in context.software {
            let node = component
                .node
                .as_ref()
                .map_or_else(String::new, |node| format!(" on {}", node.escape_debug()));
            writeln!(
                stdout,
                "  {}{node} {} — {}",
                component.component,
                component.version.escape_debug(),
                component.status.label(),
            )?;
        }
        for image in context.images {
            let detail = image
                .latest_tag
                .as_deref()
                .or(image.detail)
                .unwrap_or_default();
            writeln!(
                stdout,
                "  {} ({} references) — {} ({})",
                image.reference.escape_debug(),
                image.used_by.len(),
                image.status.label(),
                detail.escape_debug(),
            )?;
        }
        if !context.exposures.is_empty() {
            writeln!(stdout, "  Configured service exposure")?;
        }
        for exposure in &context.exposures {
            print_exposure(exposure, stdout)?;
        }
        for check in context.checks {
            if !matches!(check.status, defenderemus_core::CheckStatus::Completed) {
                writeln!(
                    stdout,
                    "  {} ({:?}) — {}",
                    check.name,
                    check.status,
                    check.detail.escape_debug(),
                )?;
            }
        }
    }
    Ok(())
}

fn print_exposure(exposure: &kubernetes::Exposure, stdout: &mut impl Write) -> io::Result<()> {
    let port = exposure
        .port
        .map_or_else(String::new, |port| format!("/{port}"));
    let endpoints = if exposure.hosts.is_empty() {
        &exposure.addresses
    } else {
        &exposure.hosts
    };
    let location = if endpoints.is_empty() {
        String::new()
    } else {
        format!(" [{}]", endpoints.join(", ").escape_debug())
    };
    writeln!(
        stdout,
        "    {}/{} {} {}{port}{location} — {} ({})",
        exposure.namespace.escape_debug(),
        exposure.name.escape_debug(),
        exposure.method,
        exposure.protocol.escape_debug(),
        exposure.encryption.label(),
        exposure.evidence.escape_debug(),
    )
}
