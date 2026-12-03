use super::{VersionStatus, collect};
use std::{cell::Cell, io};

const PODS: &str = include_str!("fixtures/pods.json");
const CRONJOBS: &str = include_str!("fixtures/cronjobs.json");
const EMPTY_LIST: &str = r#"{"items":[]}"#;

#[test]
fn scans_all_contexts_and_preserves_coverage_and_provenance() -> io::Result<()> {
    let nginx_lookups = Cell::new(0);
    let report = collect(
        &|program, args| {
            let body = match (program, args) {
                ("kubectl", ["config", "get-contexts", "-o", "name"]) => "restricted\nfull\n",
                ("curl", _) => "v1.32.4\n",
                ("crane", ["ls", "--", "docker.io/library/nginx"]) => {
                    nginx_lookups.set(nginx_lookups.get() + 1);
                    "1.9.0-alpine\n1.10.0-alpine\n2.0.0-rc1\n3.0.0\n"
                }
                ("crane", ["ls", "--", "docker.io/library/redis"]) => "7.2\n7.2.5\n",
                (
                    "kubectl",
                    ["--context=restricted", _, "get", "pods", "-A", "-o", "json"]
                    | ["--context=restricted", _, "get", "namespaces", "-o", "json"],
                ) => return Err(io::ErrorKind::PermissionDenied.into()),
                (
                    "kubectl",
                    ["--context=restricted", _, "get", "pods", "-o", "json"]
                    | ["--context=full", _, "get", "pods", "-A", "-o", "json"],
                ) => PODS,
                ("kubectl", [_, _, "get", "cronjobs.batch", "-A", "-o", "json"]) => CRONJOBS,
                (
                    "kubectl",
                    [
                        "--context=restricted",
                        _,
                        "get",
                        "--raw=/version" | "nodes",
                        ..,
                    ],
                ) => {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                ("kubectl", ["--context=full", _, "get", "--raw=/version"]) => {
                    r#"{"gitVersion":"v1.31.8-eks-build"}"#
                }
                ("kubectl", ["--context=full", _, "get", "nodes", "-o", "json"]) => {
                    r#"{"items":[{"metadata":{"name":"worker"},"status":{"nodeInfo":{"kubeletVersion":"v1.32.4+k3s1"}}}]}"#
                }
                ("kubectl", [_, _, "get", _, "-A", "-o", "json"]) => EMPTY_LIST,
                _ => panic!("unexpected command {program} {args:?}"),
            };
            Ok(body.into())
        },
        &[],
    )?;
    assert_eq!(nginx_lookups.get(), 1);
    assert_eq!(report.contexts.len(), 2);
    let full = &report.contexts[0];
    assert_eq!(full.name, "full");
    assert_eq!(full.software[0].status, VersionStatus::UpdateAvailable);
    assert_eq!(full.software[1].status, VersionStatus::NoNewerVersionFound);
    assert_eq!(full.software[1].node.as_deref(), Some("worker"));
    let nginx = &full.images[1];
    assert_eq!(nginx.reference, "nginx:1.9.0-alpine");
    assert_eq!(nginx.latest_tag.as_deref(), Some("1.10.0-alpine"));
    assert_eq!(nginx.used_by.len(), 2);
    assert_eq!(nginx.used_by[0].namespace, "team");
    assert_eq!(nginx.used_by[1].resource, "cronjobs.batch");
    assert_eq!(full.images[0].status, VersionStatus::Unchecked);
    assert_eq!(full.images[0].used_by[0].container_type, "ephemeral");
    assert_eq!(full.images[2].status, VersionStatus::NoNewerVersionFound);
    assert_eq!(full.images[2].used_by[0].container_type, "init");
    assert_eq!(full.images[3].status, VersionStatus::Unchecked);
    let restricted = &report.contexts[1];
    assert_eq!(restricted.name, "restricted");
    assert!(restricted.software.is_empty());
    assert!(restricted.checks.iter().any(|check| {
        check.name == "pods"
            && check
                .detail
                .starts_with("context namespace: Read successfully")
    }));
    assert_eq!(restricted.images.len(), full.images.len());
    Ok(())
}

#[test]
fn empty_kubeconfig_does_not_use_network() -> io::Result<()> {
    let report = collect(
        &|program, args| {
            assert_eq!(program, "kubectl");
            assert_eq!(args, ["config", "get-contexts", "-o", "name"]);
            Ok(String::new())
        },
        &[],
    )?;
    assert!(report.contexts.is_empty());
    assert!(report.latest_upstream_kubernetes.is_none());
    Ok(())
}

#[test]
fn reports_configuration_separately_from_encryption_hints() -> io::Result<()> {
    use super::{Encryption, exposure};
    use crate::CheckStatus;
    use serde_json::Value;

    let fixtures: Value = serde_json::from_str(include_str!("fixtures/exposures.json"))?;
    let mut checks = vec![];
    let report = exposure::collect(
        &|args| match args {
            ["get", "ingressroutes.traefik.io", "-A", "-o", "json"] => {
                Err(io::ErrorKind::Unsupported.into())
            }
            ["get", resource, "-A", "-o", "json"] => Ok(fixtures[resource].to_string()),
            _ => panic!("unexpected command {args:?}"),
        },
        &mut checks,
        &mut None,
    );
    let find = |name, method, port| {
        report
            .iter()
            .find(|item| item.name == name && item.method == method && item.port == port)
    };

    let lb = find("edge", "load_balancer", Some(443)).unwrap();
    assert_eq!(lb.encryption, Encryption::TlsPassthroughConfigured);
    assert_eq!(lb.addresses, ["192.0.2.10"]);
    assert_eq!(
        find("edge", "node_port", Some(30443)).unwrap().encryption,
        Encryption::TlsHint
    );
    assert_eq!(
        find("files", "node_port", Some(32222)).unwrap().encryption,
        Encryption::SshHint
    );
    assert_eq!(
        find("edge", "load_balancer", Some(80)).unwrap().encryption,
        Encryption::Unspecified
    );
    assert!(
        report
            .iter()
            .filter(|item| item.name == "external")
            .all(|item| item.encryption == Encryption::Unspecified)
    );
    assert!(!report.iter().any(|item| item.name == "internal"));
    let web = find("web", "ingress", Some(443)).unwrap();
    assert_eq!(web.encryption, Encryption::TlsConfigured);
    assert_eq!(web.hosts, ["example.test"]);
    assert_eq!(web.backend_services, ["apps/web"]);
    assert_eq!(
        find("plain", "ingress", None).unwrap().encryption,
        Encryption::Unspecified
    );
    assert_eq!(
        find("gateway", "gateway_listener", Some(8443))
            .unwrap()
            .encryption,
        Encryption::TlsPassthroughConfigured
    );
    let git = find("git", "traefik_route", None).unwrap();
    assert_eq!(git.encryption, Encryption::SshHint);
    assert_eq!(git.backend_services, ["apps/git"]);
    assert_eq!(git.entry_points, ["git-ssh"]);
    assert!(
        checks
            .iter()
            .any(|check| check.name == "ingressroutes.traefik.io"
                && matches!(check.status, CheckStatus::Skipped))
    );
    Ok(())
}
