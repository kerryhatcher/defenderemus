//! Read-only Kubernetes version and service exposure inventory from the local kubeconfig.

mod exposure;
mod images;

pub use exposure::{Encryption, Exposure};
#[cfg(test)]
mod tests;

use crate::{Check, CheckStatus, linux};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, io};

/// Version inventory and coverage for all configured contexts.
#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub latest_upstream_kubernetes: Option<String>,
    pub checks: Vec<Check>,
    pub contexts: Vec<Context>,
}

/// Kubernetes versions and workload images visible to one kubeconfig context.
#[derive(Debug, Serialize)]
pub struct Context {
    pub name: String,
    pub checks: Vec<Check>,
    pub software: Vec<Software>,
    pub images: Vec<Image>,
    pub exposures: Vec<Exposure>,
}

#[derive(Debug, Serialize)]
pub struct Software {
    pub component: &'static str,
    pub node: Option<String>,
    pub version: String,
    pub status: VersionStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionStatus {
    UpdateAvailable,
    NoNewerVersionFound,
    Unchecked,
}

impl VersionStatus {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::UpdateAvailable => "update available",
            Self::NoNewerVersionFound => "no newer version found",
            Self::Unchecked => "unchecked",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Image {
    pub reference: String,
    pub used_by: Vec<ImageUse>,
    pub latest_tag: Option<String>,
    pub status: VersionStatus,
    pub detail: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct ImageUse {
    pub resource: &'static str,
    pub namespace: String,
    pub name: String,
    pub container_type: &'static str,
    pub container: String,
}

#[derive(Deserialize)]
struct List<T> {
    items: Vec<T>,
}

#[derive(Deserialize)]
struct Metadata {
    name: String,
    #[serde(default)]
    namespace: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VersionInfo {
    git_version: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NodeInfo {
    kubelet_version: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NodeStatus {
    node_info: NodeInfo,
}

#[derive(Deserialize)]
struct Node {
    metadata: Metadata,
    status: NodeStatus,
}

#[derive(Deserialize)]
struct Container {
    name: String,
    image: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PodSpec {
    containers: Vec<Container>,
    #[serde(default)]
    init_containers: Vec<Container>,
    #[serde(default)]
    ephemeral_containers: Vec<Container>,
}

#[derive(Deserialize)]
struct Workload {
    metadata: Metadata,
    spec: serde_json::Value,
}

const WORKLOADS: &[(&str, &str)] = &[
    ("pods", ""),
    ("deployments.apps", "/template/spec"),
    ("statefulsets.apps", "/template/spec"),
    ("daemonsets.apps", "/template/spec"),
    ("replicasets.apps", "/template/spec"),
    ("replicationcontrollers", "/template/spec"),
    ("jobs.batch", "/template/spec"),
    ("cronjobs.batch", "/jobTemplate/spec/template/spec"),
];

/// Query every context in the effective kubeconfig. Additional registry hosts
/// (with port if applicable) may be supplied for image tag lookups.
///
/// # Errors
/// Returns an error when the local kubeconfig contexts cannot be enumerated.
/// Individual cluster and version-source failures are recorded in the report.
pub fn audit(additional_registries: &[String]) -> io::Result<Report> {
    collect(&command, additional_registries)
}

fn collect(
    run: &impl Fn(&str, &[&str]) -> io::Result<String>,
    additional_registries: &[String],
) -> io::Result<Report> {
    let names = run("kubectl", &["config", "get-contexts", "-o", "name"])?;
    let names: std::collections::BTreeSet<_> = names.lines().filter(|s| !s.is_empty()).collect();
    let mut report = Report {
        schema_version: 2,
        latest_upstream_kubernetes: None,
        checks: vec![],
        contexts: vec![],
    };
    if names.is_empty() {
        report.checks.push(Check {
            name: "kubeconfig",
            status: CheckStatus::Skipped,
            detail: "No Kubernetes contexts in the effective kubeconfig.".into(),
        });
        return Ok(report);
    }

    let stable = run(
        "curl",
        &[
            "--disable",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "https://dl.k8s.io/release/stable.txt",
        ],
    )
    .and_then(|output| {
        let version = output.trim();
        upstream_version(version)
            .filter(|_| !version.contains(['-', '+']))
            .map(|_| version.to_owned())
            .ok_or_else(|| io::Error::other("Unexpected upstream release version"))
    });
    report.latest_upstream_kubernetes = record(&mut report.checks, "upstream_kubernetes", stable);

    let mut registries = images::Registries::new(run, additional_registries);
    for name in names {
        let kubectl = |args: &[&str]| {
            let context = format!("--context={name}");
            let mut command_args = vec![context.as_str(), "--request-timeout=10s"];
            command_args.extend_from_slice(args);
            run("kubectl", &command_args)
        };
        let mut context = Context {
            name: name.into(),
            checks: vec![],
            software: vec![],
            images: vec![],
            exposures: vec![],
        };
        software(
            &kubectl,
            report.latest_upstream_kubernetes.as_deref(),
            &mut context,
        );
        let mut namespaces = None;
        context.exposures = exposure::collect(&kubectl, &mut context.checks, &mut namespaces);
        context.images = workloads(&kubectl, &mut context.checks, &mut namespaces)
            .into_iter()
            .map(|(reference, used_by)| registries.check(reference, used_by))
            .collect();
        report.contexts.push(context);
    }
    Ok(report)
}

fn command(program: &str, args: &[&str]) -> io::Result<String> {
    let output = linux::run(program, args, "20s").map_err(|error| {
        io::Error::new(error.kind(), format!("Could not run {program}: {error}"))
    })?;
    match output.status.code() {
        Some(0) => String::from_utf8(output.stdout).map_err(io::Error::other),
        Some(124 | 137) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{program} timed out"),
        )),
        _ => Err(if program == "kubectl" {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("Error from server (Forbidden)") {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Kubernetes API denied access (Forbidden)",
                )
            } else if stderr.contains("the server doesn't have a resource type") {
                io::Error::new(io::ErrorKind::Unsupported, "API resource type not served")
            } else {
                io::Error::other(format!("{program}: {}", output.status))
            }
        } else {
            io::Error::other(format!("{program}: {}", output.status))
        }),
    }
}

fn record<T>(checks: &mut Vec<Check>, name: &'static str, result: io::Result<T>) -> Option<T> {
    let (status, detail) = match &result {
        Ok(_) => (CheckStatus::Completed, "Read successfully.".into()),
        Err(error) => (CheckStatus::Unavailable, error.to_string()),
    };
    checks.push(Check {
        name,
        status,
        detail,
    });
    result.ok()
}

fn json<T: DeserializeOwned>(
    run: &impl Fn(&[&str]) -> io::Result<String>,
    args: &[&str],
) -> io::Result<T> {
    serde_json::from_str(&run(args)?).map_err(|error| {
        io::Error::other(format!(
            "Unexpected Kubernetes JSON at line {}, column {}",
            error.line(),
            error.column()
        ))
    })
}

fn software(
    run: &impl Fn(&[&str]) -> io::Result<String>,
    latest: Option<&str>,
    context: &mut Context,
) {
    let latest = latest.and_then(upstream_version);
    let status = |version: &str| match upstream_version(version).zip(latest) {
        Some((current, latest)) if current < latest => VersionStatus::UpdateAvailable,
        Some(_) => VersionStatus::NoNewerVersionFound,
        None => VersionStatus::Unchecked,
    };
    if let Some(server) = record::<VersionInfo>(
        &mut context.checks,
        "control_plane",
        json(run, &["get", "--raw=/version"]),
    ) {
        context.software.push(Software {
            component: "kube-apiserver",
            node: None,
            status: status(&server.git_version),
            version: server.git_version,
        });
    }
    if let Some(nodes) = record::<List<Node>>(
        &mut context.checks,
        "nodes",
        json(run, &["get", "nodes", "-o", "json"]),
    ) {
        context.software.extend(nodes.items.into_iter().map(|node| {
            let version = node.status.node_info.kubelet_version;
            Software {
                component: "kubelet",
                node: Some(node.metadata.name),
                status: status(&version),
                version,
            }
        }));
    }
}

fn upstream_version(version: &str) -> Option<(u64, u64, u64)> {
    let version = version.strip_prefix('v').unwrap_or(version);
    let (base, suffix) = version.split_once('-').unwrap_or((version, ""));
    if ["alpha", "beta", "rc"]
        .iter()
        .any(|prefix| suffix.starts_with(prefix))
    {
        return None;
    }
    let base = base.split_once('+').map_or(base, |(base, _)| base);
    let [major, minor, patch] = images::numeric_version(base, 3)?;
    Some((major, minor, patch))
}

fn workloads(
    run: &impl Fn(&[&str]) -> io::Result<String>,
    checks: &mut Vec<Check>,
    namespaces: &mut Option<Vec<String>>,
) -> BTreeMap<String, Vec<ImageUse>> {
    let mut images = BTreeMap::new();
    for &(resource, pointer) in WORKLOADS {
        let list = namespaced_items(run, checks, namespaces, resource, false);
        add_images(list, resource, pointer, checks, &mut images);
    }
    images
}

fn namespaced_items<T: DeserializeOwned>(
    run: &impl Fn(&[&str]) -> io::Result<String>,
    checks: &mut Vec<Check>,
    namespaces: &mut Option<Vec<String>>,
    resource: &'static str,
    optional: bool,
) -> Vec<T> {
    let all = json::<List<T>>(run, &["get", resource, "-A", "-o", "json"]);
    let error_kind = all.as_ref().err().map(io::Error::kind);
    if optional && error_kind == Some(io::ErrorKind::Unsupported) {
        checks.push(Check {
            name: resource,
            status: CheckStatus::Skipped,
            detail: "Optional API resource type not served.".into(),
        });
        return vec![];
    }
    if let Some(list) = record(checks, resource, all) {
        return list.items;
    }
    if error_kind != Some(io::ErrorKind::PermissionDenied) {
        return vec![];
    }

    let namespaces = namespaces.get_or_insert_with(|| visible_namespaces(run, checks));
    let mut items = vec![];
    for namespace in namespaces.iter().map(String::as_str) {
        let mut args = vec!["get", resource, "-o", "json"];
        let scope = if namespace.is_empty() {
            "context namespace"
        } else {
            args.extend(["--namespace", namespace]);
            namespace
        };
        let list = record::<List<T>>(checks, resource, json(run, &args));
        if let Some(check) = checks.last_mut() {
            check.detail = format!("{scope}: {}", check.detail);
        }
        if let Some(list) = list {
            items.extend(list.items);
        }
    }
    items
}

fn visible_namespaces(
    run: &impl Fn(&[&str]) -> io::Result<String>,
    checks: &mut Vec<Check>,
) -> Vec<String> {
    #[derive(Deserialize)]
    struct Namespace {
        metadata: Metadata,
    }
    if let Some(list) = record::<List<Namespace>>(
        checks,
        "namespaces",
        json(run, &["get", "namespaces", "-o", "json"]),
    ) {
        return list
            .items
            .into_iter()
            .map(|item| item.metadata.name)
            .collect();
    }
    // With no namespace list, kubectl can still resolve the context namespace.
    // An empty scope leaves namespace selection to kubectl.
    vec![String::new()]
}

fn add_images(
    items: Vec<Workload>,
    resource: &'static str,
    pointer: &str,
    checks: &mut Vec<Check>,
    images: &mut BTreeMap<String, Vec<ImageUse>>,
) {
    let mut skipped = 0;
    for item in items {
        let Some(spec) = item.spec.pointer(pointer) else {
            skipped += 1;
            continue;
        };
        let Ok(spec) = PodSpec::deserialize(spec) else {
            skipped += 1;
            continue;
        };
        for (container_type, containers) in [
            ("container", spec.containers),
            ("init", spec.init_containers),
            ("ephemeral", spec.ephemeral_containers),
        ] {
            for container in containers {
                images.entry(container.image).or_default().push(ImageUse {
                    resource,
                    name: item.metadata.name.clone(),
                    namespace: item.metadata.namespace.clone(),
                    container_type,
                    container: container.name,
                });
            }
        }
    }
    if skipped > 0 {
        checks.push(Check {
            name: resource,
            status: CheckStatus::Inconclusive,
            detail: format!("Could not read container specs from {skipped} objects."),
        });
    }
}
