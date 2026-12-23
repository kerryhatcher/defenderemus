//! Shared database and scan operations for the desktop application.

mod search;
pub use search::{Document, Page, Query, Summary, Trend, document, export_csv, search, summary};

use crate::{cli, history, storage};
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

/// Return the same database path used by the CLI.
///
/// # Errors
/// Returns an error when the home directory cannot be determined.
pub fn database_path(report_dir: Option<PathBuf>) -> io::Result<PathBuf> {
    Ok(report_dir
        .map_or_else(cli::default_report_dir, Ok)?
        .join("defenderemus.sqlite3"))
}

/// Create or upgrade the report database and backfill its search index.
///
/// # Errors
/// Returns an error when the database cannot be opened or migrated.
pub fn initialize(path: &Path) -> io::Result<()> {
    storage::initialize(path)
}

/// Scan parameters validated by the existing command-line parsers.
pub enum Scan {
    Localhost {
        ssh_ports: String,
        tls_ports: String,
    },
    Kubernetes {
        registries: String,
    },
    Github {
        owner: String,
    },
    Forgejo {
        host: String,
        owner: String,
        organization: bool,
    },
    LocalRepositories {
        root: String,
    },
    LanDiscovery {
        interface: String,
        source: String,
    },
    LanCapture {
        interface: String,
        source: String,
    },
    LanCrypto {
        interface: String,
        target: String,
        protocol: String,
        server_name: String,
    },
    Exploitability {
        interface: String,
        target: String,
        ports: String,
        profile: String,
    },
}

/// Run a scan and save its report to the shared database.
///
/// # Errors
/// Returns a validation, collection, or database error.
pub fn scan(path: &Path, scan: Scan) -> io::Result<()> {
    let mut args = Vec::new();
    match scan {
        Scan::Localhost {
            ssh_ports,
            tls_ports,
        } => {
            args.push("audit-localhost".into());
            values(&mut args, "--ssh-port", &ssh_ports);
            values(&mut args, "--tls-port", &tls_ports);
        }
        Scan::Kubernetes { registries } => {
            args.push("k8s-audit".into());
            values(&mut args, "--registry", &registries);
        }
        Scan::Github { owner } => {
            args = vec!["github-audit".into(), "--".into(), owner];
        }
        Scan::Forgejo {
            host,
            owner,
            organization,
        } => {
            args.push("forgejo-audit".into());
            if organization {
                args.push("--organization".into());
            }
            args.extend(["--".into(), host, owner]);
        }
        Scan::LocalRepositories { root } => {
            args = vec!["repos-local".into(), "--".into(), root];
        }
        Scan::LanDiscovery { interface, source } => {
            args = vec!["lan-discover".into(), format!("--interface={interface}")];
            values(&mut args, "--source", &source);
        }
        Scan::LanCapture { interface, source } => {
            args = vec!["lan-capture".into(), format!("--interface={interface}")];
            values(&mut args, "--source", &source);
        }
        Scan::LanCrypto {
            interface,
            target,
            protocol,
            server_name,
        } => {
            args = vec![
                "lan-crypto".into(),
                format!("--interface={interface}"),
                format!("--protocol={protocol}"),
            ];
            values(&mut args, "--server-name", &server_name);
            args.extend(["--".into(), target]);
        }
        Scan::Exploitability {
            interface,
            target,
            ports,
            profile,
        } => {
            args = vec![
                "exploitability-scan".into(),
                format!("--interface={interface}"),
                format!("--profile={profile}"),
                format!("--ports={ports}"),
            ];
            values(&mut args, "--target", &target);
            args.push("--json".into());
        }
    }
    cli::run_scan(path, args)
}

fn values(args: &mut Vec<String>, flag: &str, values: &str) {
    args.extend(
        values
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|value| !value.is_empty())
            .map(|value| format!("{flag}={value}")),
    );
}

/// Compare finding and package changes between two stored audits of the same host.
///
/// # Errors
/// Returns an error if either audit is missing, cannot be read, or is incompatible.
pub fn compare(path: &Path, older: i64, newer: i64) -> io::Result<String> {
    let db = history::open(path)?;
    history::ensure_same_host(&db, older, newer)?;
    let mut packages = Vec::new();
    let mut findings = Vec::new();
    history::mitigation::print_diff(&db, older, newer, false, &mut findings)?;
    let packages = match history::packages::print_diff(&db, older, newer, false, &mut packages) {
        Ok(()) => String::from_utf8(packages).map_err(io::Error::other)?,
        Err(error) => format!("Package comparison unavailable. {error}"),
    };
    let findings = String::from_utf8(findings).map_err(io::Error::other)?;
    Ok(format!(
        "Audit {older} → {newer}\n\nFindings\n{findings}\nPackages\n{packages}"
    ))
}

/// Export the selected document or audit as JSON to a new file.
///
/// # Errors
/// Returns an error if the document cannot be read or the file cannot be created.
pub fn export_json(database: &Path, id: i64, destination: &Path) -> io::Result<()> {
    let document = document(database, id)?;
    writeln!(new_export(destination)?, "{document}")
}

fn new_export(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}
