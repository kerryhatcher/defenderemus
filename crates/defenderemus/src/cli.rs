use crate::{
    exploitability, github, history, investigation, kubernetes, lan, lan_crypto, lan_fingerprint,
    repositories, storage, write_json,
};
use clap::{Args, Parser, Subcommand};
use defenderemus_core::audit_localhost_with_inventory;
use std::{
    io::{self, Write},
    num::{NonZeroI64, NonZeroU16, NonZeroU32},
    path::PathBuf,
    process::ExitCode,
};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Directory for the SQLite database. Defaults to ~/.defenderemus.
    #[arg(long, global = true, value_name = "DIRECTORY")]
    report_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: AuditCommand,
}

#[derive(Subcommand)]
enum AuditCommand {
    /// List stored audits, newest first.
    #[command(name = "audit-list")]
    List {
        /// Maximum number of audits to display.
        #[arg(long, default_value = "20")]
        limit: NonZeroU32,

        /// Write the audit list as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Export a stored audit, including findings, checks, and inventory, as JSON.
    #[command(name = "audit-show")]
    Show {
        /// Stored audit ID. Defaults to the newest audit.
        audit_id: Option<NonZeroI64>,
    },

    /// List installed packages in a saved audit.
    PackageList {
        /// Stored audit ID. Defaults to the newest audit.
        #[arg(long)]
        audit_id: Option<NonZeroI64>,

        /// Show only packages whose names begin with this prefix.
        #[arg(long)]
        name_prefix: Option<String>,

        /// Write the inventory as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Compare installed package versions between two complete snapshots.
    PackageDiff {
        /// Older audit ID.
        from: NonZeroI64,
        /// Newer audit ID.
        to: NonZeroI64,

        /// Write the changes as JSON.
        #[arg(long)]
        json: bool,
    },

    /// List saved findings and their mitigations.
    FindingList {
        /// Stored audit ID. Defaults to the newest audit.
        #[arg(long)]
        audit_id: Option<NonZeroI64>,

        /// Show only findings of this kind.
        #[arg(long, value_enum)]
        kind: Option<history::mitigation::Kind>,

        /// Write the findings as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Compare findings across two audits of the same host.
    FindingDiff {
        /// Older audit ID.
        from: NonZeroI64,
        /// Newer audit ID.
        to: NonZeroI64,

        /// Write findings and coverage gaps as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Export installed packages and inventory provenance as CSV.
    PackageExport {
        /// Stored audit ID. Defaults to the newest audit.
        #[arg(long)]
        audit_id: Option<NonZeroI64>,

        /// Export only packages whose names begin with this prefix.
        #[arg(long)]
        name_prefix: Option<String>,
    },

    /// Record a mitigation decision for a saved finding.
    FindingTriage {
        /// Finding ID displayed by finding-list.
        finding_id: String,

        /// Stored audit ID where the finding was observed. Defaults to the newest audit.
        #[arg(long)]
        audit_id: Option<NonZeroI64>,

        /// Decision to record for the finding.
        #[arg(long, value_enum)]
        status: history::triage::Status,

        /// Why this decision was made.
        #[arg(long)]
        note: String,
    },

    /// Read mitigation decisions for a recorded host.
    TriageHistory {
        /// Finding ID to filter on. Defaults to all findings.
        finding_id: Option<String>,

        /// Audit ID identifying the host. Defaults to the newest audit.
        #[arg(long)]
        audit_id: Option<NonZeroI64>,

        /// Show only the latest decision per finding.
        #[arg(long)]
        latest_only: bool,

        /// Write triage decisions as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Verify that the audit database is intact and correctly linked.
    VerifyDb {
        /// Write verification results as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Find peers that answer ICMP on a directly connected IPv4 subnet.
    LanDiscover(lan::DiscoverArgs),

    /// Passively observe active ARP and IPv4 senders on an Ethernet interface.
    LanCapture(lan::CaptureArgs),

    /// Check a specific LAN endpoint against selected NSA cryptographic guidance.
    LanCrypto(lan_crypto::CryptoArgs),

    /// Identify one LAN device from its open ports and review what it exposes.
    LanFingerprint(lan_fingerprint::FingerprintArgs),

    /// Identify LAN peers using cached MAC addresses and optional passive fingerprints.
    LanIdentify(investigation::IdentityArgs),

    /// Review this Linux host's SSH authentication records and optional Fail2ban bans.
    SshReview(investigation::SshArgs),

    /// Review inbound alerts for an address in an existing Suricata EVE log.
    IdsReview(investigation::IdsArgs),

    /// Trace the system route to one IPv4 address.
    RouteTrace(investigation::TraceArgs),

    /// Check ICMP reachability in one explicitly selected private IPv4 range.
    RouteDiscover(investigation::RouteDiscoverArgs),

    /// Export a saved investigation report as JSON.
    InvestigationShow {
        /// Investigation report ID. Defaults to the newest.
        report_id: Option<NonZeroI64>,
    },

    /// Review security evidence across an owner’s GitHub repositories.
    GithubAudit(github::AuditArgs),

    /// Recursively audit local Git repositories.
    ReposLocal(repositories::LocalArgs),

    /// Audit repositories owned by a Forgejo user or organization.
    ForgejoAudit(repositories::ForgejoArgs),

    /// Check Kubernetes versions, workload images, and exposed services in all kubeconfig contexts.
    K8sAudit(kubernetes::AuditArgs),

    /// Validate and inspect an exploitability rule pack.
    ExploitabilityRules(exploitability::RulesArgs),

    /// Assess on-link systems for known vulnerabilities and exposures.
    ExploitabilityScan(exploitability::ScanArgs),

    /// List saved exploitability assessments.
    ExploitabilityList(exploitability::ListArgs),

    /// Show a saved exploitability assessment as JSON.
    ExploitabilityShow(exploitability::ShowArgs),

    /// Import curated MIT Nuclei HTTP templates into a canonical rule pack.
    ExploitabilityImportNuclei(exploitability::ImportNucleiArgs),

    /// Import BSD-clean Metasploit module metadata without code or payloads.
    ExploitabilityImportMetasploit(exploitability::ImportMetasploitArgs),

    /// Enrich a rule pack from local KEV/EPSS/NVD/OSV/Metasploit snapshots.
    ExploitabilityEnrich(exploitability::EnrichArgs),

    /// Compare findings between two saved exploitability scans.
    ExploitabilityDiff(exploitability::DiffArgs),

    /// Record a triage decision for an exploitability finding.
    ExploitabilityTriage(exploitability::TriageArgs),

    /// List exploitability triage decisions.
    ExploitabilityTriageHistory(exploitability::TriageHistoryArgs),

    /// Import external validation records for saved findings.
    ExploitabilityImportValidation(exploitability::ImportValidationArgs),

    /// Import Nmap, Nuclei, `OpenVAS`, Trivy, or Grype results without probing.
    ExploitabilityImportObservations(exploitability::ImportObservationsArgs),

    /// Audit this Linux host and save a mitigation report.
    #[command(name = "audit-localhost")]
    Run(AuditArgs),
}

#[derive(Args)]
struct AuditArgs {
    /// Probe TLS on this TCP port on IPv4 and IPv6 loopback. Repeat for multiple ports.
    #[arg(long, value_name = "PORT")]
    tls_port: Vec<NonZeroU16>,

    /// Probe SSH on this TCP port on IPv4 and IPv6 loopback. Repeat for multiple ports.
    #[arg(long, value_name = "PORT", default_value = "22")]
    ssh_port: Vec<NonZeroU16>,

    /// Also write the full report as JSON to stdout.
    #[arg(long)]
    json: bool,
}

pub(super) fn default_report_dir() -> io::Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .map(|path| path.join(".defenderemus"))
        .ok_or_else(|| io::Error::other("cannot determine the home directory; pass --report-dir"))
}

fn execute(cli: Cli) -> io::Result<()> {
    let path = || {
        cli.report_dir
            .map_or_else(default_report_dir, Ok)
            .map(|directory| directory.join("defenderemus.sqlite3"))
    };
    execute_command(cli.command, path, &mut io::stdout().lock())
}

pub(super) fn run_scan(path: &std::path::Path, args: Vec<String>) -> io::Result<()> {
    let command = Cli::try_parse_from(std::iter::once("defenderemus".into()).chain(args))
        .map_err(io::Error::other)?
        .command;
    if let AuditCommand::K8sAudit(args) = command {
        return kubernetes::save(&args, path).map(|_| ());
    }
    execute_command(command, || Ok(path.to_path_buf()), &mut io::sink())
}

#[expect(
    clippy::too_many_lines,
    reason = "flat command dispatch maps every CLI subcommand directly to its module"
)]
fn execute_command(
    command: AuditCommand,
    path: impl FnOnce() -> io::Result<PathBuf>,
    stdout: &mut impl Write,
) -> io::Result<()> {
    match command {
        AuditCommand::List { limit, json } => {
            history::print_list(&history::open(&path()?)?, limit.get(), json, stdout)
        }
        AuditCommand::Show { audit_id } => {
            let db = history::open(&path()?)?;
            write_json(stdout, &history::show(&db, audit_id.map(NonZeroI64::get))?)
        }
        AuditCommand::PackageList {
            audit_id,
            name_prefix,
            json,
        } => {
            let db = history::open(&path()?)?;
            history::packages::print_list(
                &db,
                audit_id.map(NonZeroI64::get),
                name_prefix.as_deref(),
                json,
                stdout,
            )
        }
        AuditCommand::PackageDiff { from, to, json } => {
            let db = history::open(&path()?)?;
            history::packages::print_diff(&db, from.get(), to.get(), json, stdout)
        }
        AuditCommand::FindingList {
            audit_id,
            kind,
            json,
        } => {
            let db = history::open(&path()?)?;
            history::mitigation::print_list(&db, audit_id.map(NonZeroI64::get), kind, json, stdout)
        }
        AuditCommand::FindingDiff { from, to, json } => {
            let db = history::open(&path()?)?;
            history::mitigation::print_diff(&db, from.get(), to.get(), json, stdout)
        }
        AuditCommand::PackageExport {
            audit_id,
            name_prefix,
        } => {
            let db = history::open(&path()?)?;
            history::packages::export_csv(
                &db,
                audit_id.map(NonZeroI64::get),
                name_prefix.as_deref(),
                stdout,
            )
        }
        AuditCommand::FindingTriage {
            finding_id,
            audit_id,
            status,
            note,
        } => history::triage::print_record(
            &path()?,
            audit_id.map(NonZeroI64::get),
            &finding_id,
            status,
            &note,
            stdout,
        ),
        AuditCommand::TriageHistory {
            finding_id,
            audit_id,
            latest_only,
            json,
        } => {
            let db = history::open(&path()?)?;
            history::triage::print_history(
                &db,
                audit_id.map(NonZeroI64::get),
                finding_id.as_deref(),
                latest_only,
                json,
                stdout,
            )
        }
        AuditCommand::VerifyDb { json } => {
            history::verify::print(&history::open(&path()?)?, json, stdout)
        }
        AuditCommand::LanDiscover(args) => lan::discover(&args, &path()?, stdout),
        AuditCommand::LanCapture(args) => lan::capture(args, &path()?, stdout),
        AuditCommand::LanCrypto(args) => lan_crypto::run(&args, &path()?, stdout),
        AuditCommand::LanFingerprint(args) => lan_fingerprint::run(&args, &path()?, stdout),
        AuditCommand::LanIdentify(args) => investigation::identify(&args, &path()?, stdout),
        AuditCommand::SshReview(args) => investigation::ssh(&args, &path()?, stdout),
        AuditCommand::IdsReview(args) => investigation::ids(&args, &path()?, stdout),
        AuditCommand::RouteTrace(args) => investigation::trace(&args, &path()?, stdout),
        AuditCommand::RouteDiscover(args) => investigation::route_discover(&args, &path()?, stdout),
        AuditCommand::InvestigationShow { report_id } => {
            investigation::show(&path()?, report_id.map(NonZeroI64::get), stdout)
        }
        AuditCommand::K8sAudit(args) => kubernetes::run(&args, stdout),
        AuditCommand::GithubAudit(args) => repositories::github(&args, &path()?, stdout),
        AuditCommand::ReposLocal(args) => repositories::local(&args, &path()?, stdout),
        AuditCommand::ForgejoAudit(args) => repositories::forgejo(&args, &path()?, stdout),
        AuditCommand::ExploitabilityRules(args) => exploitability::rules(&args, stdout),
        AuditCommand::ExploitabilityScan(args) => exploitability::scan(&args, &path()?, stdout),
        AuditCommand::ExploitabilityList(args) => exploitability::list(&args, &path()?, stdout),
        AuditCommand::ExploitabilityShow(args) => exploitability::show(&args, &path()?, stdout),
        AuditCommand::ExploitabilityImportNuclei(args) => {
            exploitability::import_nuclei(&args, stdout)
        }
        AuditCommand::ExploitabilityImportMetasploit(args) => {
            exploitability::import_metasploit(&args, stdout)
        }
        AuditCommand::ExploitabilityEnrich(args) => exploitability::enrich(&args, stdout),
        AuditCommand::ExploitabilityDiff(args) => exploitability::diff(&args, &path()?, stdout),
        AuditCommand::ExploitabilityTriage(args) => exploitability::triage(&args, &path()?, stdout),
        AuditCommand::ExploitabilityTriageHistory(args) => {
            exploitability::triage_history(&args, &path()?, stdout)
        }
        AuditCommand::ExploitabilityImportValidation(args) => {
            exploitability::import_validation(&args, &path()?, stdout)
        }
        AuditCommand::ExploitabilityImportObservations(args) => {
            exploitability::import_observations(&args, &path()?, stdout)
        }
        AuditCommand::Run(args) => run_audit(&path()?, &args, stdout),
    }
}

fn run_audit(path: &std::path::Path, args: &AuditArgs, stdout: &mut impl Write) -> io::Result<()> {
    let audit = audit_localhost_with_inventory(&args.tls_port, &args.ssh_port)?;
    let audit_id = storage::save_audit(path, &audit).map_err(|error| {
        io::Error::other(format!(
            "could not save audit to {}: {error}",
            path.display()
        ))
    })?;
    if args.json {
        write_json(stdout, &audit)?;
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

pub(super) fn main() -> ExitCode {
    match execute(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("defenderemus: {error}");
            ExitCode::FAILURE
        }
    }
}
