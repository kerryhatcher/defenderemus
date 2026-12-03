mod storage;

use clap::{Parser, Subcommand};
use defenderemus_core::audit_localhost_with_inventory;
use std::{
    env,
    io::{self, Write},
    num::NonZeroU16,
    path::PathBuf,
    process::ExitCode,
};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: AuditCommand,
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Audit this Linux host and save a mitigation report.
    AuditLocalhost {
        /// Probe TLS on this TCP port on IPv4 and IPv6 loopback. Repeat for multiple ports.
        #[arg(long, value_name = "PORT")]
        tls_port: Vec<NonZeroU16>,

        /// Probe SSH on this TCP port on IPv4 and IPv6 loopback. Repeat for multiple ports.
        #[arg(long, value_name = "PORT", default_value = "22")]
        ssh_port: Vec<NonZeroU16>,

        /// Directory for the SQLite database. Defaults to ~/.defenderemus.
        #[arg(long, value_name = "DIRECTORY")]
        report_dir: Option<PathBuf>,

        /// Also write the full report as JSON to stdout.
        #[arg(long)]
        json: bool,
    },
}

fn default_report_dir() -> io::Result<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .map(|path| path.join(".defenderemus"))
        .ok_or_else(|| io::Error::other("cannot determine the home directory; pass --report-dir"))
}

fn execute(cli: Cli) -> io::Result<()> {
    let AuditCommand::AuditLocalhost {
        tls_port,
        ssh_port,
        report_dir,
        json,
    } = cli.command;
    let directory = report_dir.map_or_else(default_report_dir, Ok)?;
    let audit = audit_localhost_with_inventory(&tls_port, &ssh_port)?;
    let path = directory.join("defenderemus.sqlite3");
    let audit_id = storage::save_audit(&path, &audit).map_err(|error| {
        io::Error::other(format!(
            "could not save audit to {}: {error}",
            path.display()
        ))
    })?;
    let mut stdout = io::stdout().lock();
    if json {
        serde_json::to_writer_pretty(&mut stdout, &audit)?;
        writeln!(stdout)?;
    } else {
        let report = audit.report;
        writeln!(
            stdout,
            "Saved {} findings in audit {audit_id} to {}",
            report.findings.len(),
            path.display()
        )?;
        for check in &report.checks {
            writeln!(
                stdout,
                "{} ({:?}) — {}",
                check.name,
                check.status,
                check.detail.escape_debug()
            )?;
        }
        for finding in &report.findings {
            writeln!(
                stdout,
                "{} — {}",
                finding.id.escape_debug(),
                finding.evidence.escape_debug()
            )?;
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match execute(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("defenderemus: {error}");
            ExitCode::FAILURE
        }
    }
}
