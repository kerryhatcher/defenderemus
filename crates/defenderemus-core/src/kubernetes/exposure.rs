//! Service and route exposure as declared in Kubernetes resources.

use super::namespaced_items;
use crate::{Check, linux::conventional_tls_port};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, io};

/// One configured exposure path or listener.
#[derive(Debug, Serialize)]
pub struct Exposure {
    pub resource: &'static str,
    pub namespace: String,
    pub name: String,
    pub method: &'static str,
    pub port: Option<u16>,
    pub protocol: String,
    pub addresses: Vec<String>,
    pub hosts: Vec<String>,
    pub entry_points: Vec<String>,
    pub route_matches: Vec<String>,
    pub backend_services: Vec<String>,
    pub encryption: Encryption,
    pub evidence: String,
}

/// Strength of the encryption evidence in resource metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Encryption {
    TlsConfigured,
    TlsPassthroughConfigured,
    TlsHint,
    SshHint,
    Unspecified,
}

impl Encryption {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::TlsConfigured => "TLS configured",
            Self::TlsPassthroughConfigured => "TLS passthrough configured",
            Self::TlsHint => "TLS hint",
            Self::SshHint => "SSH hint",
            Self::Unspecified => "encryption unspecified",
        }
    }
}

#[derive(Deserialize)]
struct Object {
    metadata: Metadata,
    spec: Value,
    #[serde(default)]
    status: Value,
}

#[derive(Deserialize)]
struct Metadata {
    namespace: String,
    name: String,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

type Collector = fn(&Object, &'static str, &mut Vec<Exposure>);

pub(super) fn collect(
    run: &impl Fn(&[&str]) -> io::Result<String>,
    checks: &mut Vec<Check>,
    namespaces: &mut Option<Vec<String>>,
) -> Vec<Exposure> {
    let resources: &[(&str, bool, Collector)] = &[
        ("services", false, services),
        ("ingresses.networking.k8s.io", false, ingress),
        ("gateways.gateway.networking.k8s.io", true, gateway),
        ("ingressroutes.traefik.io", true, traefik),
        ("ingressroutetcps.traefik.io", true, traefik),
    ];
    let mut exposures = vec![];
    for &(resource, optional, collect) in resources {
        for object in namespaced_items(run, checks, namespaces, resource, optional) {
            collect(&object, resource, &mut exposures);
        }
    }
    exposures
}

impl Exposure {
    fn new(object: &Object, resource: &'static str, method: &'static str) -> Self {
        Self {
            resource,
            namespace: object.metadata.namespace.clone(),
            name: object.metadata.name.clone(),
            method,
            port: None,
            protocol: "TCP".into(),
            addresses: vec![],
            hosts: vec![],
            entry_points: vec![],
            route_matches: vec![],
            backend_services: vec![],
            encryption: Encryption::Unspecified,
            evidence: "No encryption information in the resource configuration".into(),
        }
    }
}

fn items(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

fn strings(value: &Value) -> Vec<String> {
    unique(items(value).filter_map(Value::as_str))
}

fn unique<'a>(values: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut values: Vec<_> = values
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    values.sort_unstable();
    values.dedup();
    values
}

fn number(value: &Value) -> Option<u16> {
    value
        .as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .filter(|&n| n > 0)
}

fn load_balancer_addresses(object: &Object) -> Vec<String> {
    unique(
        items(&object.status["loadBalancer"]["ingress"]).flat_map(|entry| {
            [entry["ip"].as_str(), entry["hostname"].as_str()]
                .into_iter()
                .flatten()
        }),
    )
}

fn services(object: &Object, resource: &'static str, output: &mut Vec<Exposure>) {
    let external_ips = strings(&object.spec["externalIPs"]);
    let is_lb = object.spec["type"] == "LoadBalancer";
    let addresses = load_balancer_addresses(object);
    for port in items(&object.spec["ports"]) {
        let Some(service_port) = number(&port["port"]) else {
            continue;
        };
        let node_port = number(&port["nodePort"]);
        for (method, exposed_port, addresses) in [
            (
                "load_balancer",
                is_lb.then_some(service_port),
                addresses.as_slice(),
            ),
            (
                "external_ip",
                (!external_ips.is_empty()).then_some(service_port),
                external_ips.as_slice(),
            ),
            ("node_port", node_port, &[]),
        ] {
            let Some(exposed_port) = exposed_port else {
                continue;
            };
            let mut record = Exposure::new(object, resource, method);
            record.port = Some(exposed_port);
            record.protocol = port["protocol"].as_str().unwrap_or("TCP").into();
            record.addresses = addresses.to_vec();
            let load_balancer_tls = if method == "load_balancer" {
                digitalocean_tls(object, service_port)
            } else {
                None
            };
            if let Some(mode) = load_balancer_tls {
                record.encryption = mode;
                record.evidence = "DigitalOcean load balancer TLS annotations".into();
            } else if let Some((hint, evidence)) =
                service_hint(port, &record.protocol, service_port, exposed_port)
            {
                record.encryption = hint;
                record.evidence = evidence;
            }
            output.push(record);
        }
    }
}

fn digitalocean_tls(object: &Object, port: u16) -> Option<Encryption> {
    const PREFIX: &str = "service.beta.kubernetes.io/do-loadbalancer-";
    let annotation = |key| {
        object
            .metadata
            .annotations
            .get(&format!("{PREFIX}{key}"))
            .map(String::as_str)
    };
    let passthrough = annotation("tls-passthrough") == Some("true");
    let certificates =
        annotation("certificate-id").is_some() || annotation("certificate-name").is_some();
    let has_port = |ports: &str| {
        ports
            .split(',')
            .any(|item| item.trim().parse::<u16>() == Ok(port))
    };
    let explicit = annotation("tls-ports");
    let uses_tls = explicit.map_or_else(
        || port == 443 && !annotation("http2-ports").is_some_and(has_port),
        has_port,
    );
    (uses_tls && (passthrough || certificates)).then_some(if passthrough {
        Encryption::TlsPassthroughConfigured
    } else {
        Encryption::TlsConfigured
    })
}

fn service_hint(
    port: &Value,
    transport: &str,
    service_port: u16,
    exposed_port: u16,
) -> Option<(Encryption, String)> {
    let app = port["appProtocol"].as_str();
    if let Some(app) = app {
        if let Some(hint) = protocol_hint(app) {
            return Some((hint, format!("Service appProtocol {app}")));
        }
        if matches!(app, "http" | "kubernetes.io/h2c" | "kubernetes.io/ws") {
            return Some((
                Encryption::Unspecified,
                format!("Service appProtocol {app}"),
            ));
        }
    }
    let named_hint = port["name"]
        .as_str()
        .and_then(|name| Some((name, name.split('-').find_map(protocol_hint)?)));
    if let Some((name, hint)) = named_hint {
        return Some((hint, format!("Service port name {name}")));
    }
    if transport == "TCP" {
        for port in [exposed_port, service_port] {
            let hint = match port {
                22 => Encryption::SshHint,
                p if conventional_tls_port(p) => Encryption::TlsHint,
                _ => continue,
            };
            return Some((hint, format!("Conventional TCP port {port}")));
        }
    }
    None
}

fn protocol_hint(value: &str) -> Option<Encryption> {
    match value {
        "ssh" | "sftp" => Some(Encryption::SshHint),
        "https" | "tls" | "ssl" | "wss" | "kubernetes.io/wss" | "h3" | "ldaps" | "imaps"
        | "pop3s" | "smtps" | "dot" => Some(Encryption::TlsHint),
        _ => None,
    }
}

fn ingress(object: &Object, resource: &'static str, output: &mut Vec<Exposure>) {
    let mut exposure = Exposure::new(object, resource, "ingress");
    exposure.addresses = load_balancer_addresses(object);
    let tls = &object.spec["tls"];
    let tls_annotation = object
        .metadata
        .annotations
        .get("traefik.ingress.kubernetes.io/router.tls")
        .is_some_and(|value| value == "true");
    if items(tls).next().is_some() || tls_annotation {
        exposure.encryption = Encryption::TlsConfigured;
        exposure.port = items(tls).next().is_some().then_some(443);
        exposure.hosts = unique(
            items(tls)
                .flat_map(|config| items(&config["hosts"]))
                .filter_map(Value::as_str),
        );
        exposure.evidence = if items(tls).next().is_some() {
            "Ingress spec.tls"
        } else {
            "Traefik Ingress router.tls annotation"
        }
        .into();
    }
    if exposure.hosts.is_empty() {
        exposure.hosts =
            unique(items(&object.spec["rules"]).filter_map(|rule| rule["host"].as_str()));
    }
    let backends = items(&object.spec["rules"])
        .flat_map(|rule| items(&rule["http"]["paths"]))
        .map(|path| &path["backend"])
        .chain(std::iter::once(&object.spec["defaultBackend"]));
    exposure.backend_services =
        unique(backends.filter_map(|backend| backend["service"]["name"].as_str()))
            .into_iter()
            .map(|name| format!("{}/{name}", object.metadata.namespace))
            .collect();
    output.push(exposure);
}

fn gateway(object: &Object, resource: &'static str, output: &mut Vec<Exposure>) {
    let addresses =
        unique(items(&object.status["addresses"]).filter_map(|entry| entry["value"].as_str()));
    for listener in items(&object.spec["listeners"]) {
        let mut exposure = Exposure::new(object, resource, "gateway_listener");
        exposure.port = number(&listener["port"]);
        exposure.addresses.clone_from(&addresses);
        exposure.hosts = unique(listener["hostname"].as_str().into_iter());
        exposure.entry_points = unique(listener["name"].as_str().into_iter());
        let protocol = listener["protocol"].as_str().unwrap_or("unknown");
        let mode = listener["tls"]["mode"].as_str();
        exposure.protocol = protocol.into();
        exposure.encryption = match mode {
            Some("Passthrough") => Encryption::TlsPassthroughConfigured,
            Some("Terminate") => Encryption::TlsConfigured,
            _ if listener["tls"].is_object() => Encryption::TlsConfigured,
            _ if matches!(protocol, "HTTPS" | "TLS") => Encryption::TlsHint,
            _ => Encryption::Unspecified,
        };
        exposure.evidence = match mode {
            Some(mode) => format!("Gateway listener protocol {protocol}, TLS mode {mode}"),
            None => format!("Gateway listener protocol {protocol}"),
        };
        output.push(exposure);
    }
}

fn traefik(object: &Object, resource: &'static str, output: &mut Vec<Exposure>) {
    let mut exposure = Exposure::new(object, resource, "traefik_route");
    exposure.entry_points = strings(&object.spec["entryPoints"]);
    let routes = &object.spec["routes"];
    exposure.route_matches = unique(items(routes).filter_map(|route| route["match"].as_str()));
    let mut backends: Vec<_> = items(routes)
        .flat_map(|route| items(&route["services"]))
        .filter(|service| matches!(service["kind"].as_str(), None | Some("Service")))
        .filter_map(|service| {
            let name = service["name"].as_str()?;
            let namespace = service["namespace"]
                .as_str()
                .unwrap_or(&object.metadata.namespace);
            Some(format!("{namespace}/{name}"))
        })
        .collect();
    backends.sort_unstable();
    backends.dedup();
    exposure.backend_services = backends;
    let tls = &object.spec["tls"];
    if tls.is_object() {
        exposure.encryption = if tls["passthrough"] == true {
            Encryption::TlsPassthroughConfigured
        } else {
            Encryption::TlsConfigured
        };
        exposure.evidence = "Traefik route spec.tls".into();
    } else if let Some((point, hint)) = exposure.entry_points.iter().find_map(|point| {
        let hint = match point.as_str() {
            "websecure" => Encryption::TlsHint,
            name => name.split('-').find_map(protocol_hint)?,
        };
        Some((point, hint))
    }) {
        exposure.encryption = hint;
        exposure.evidence = format!("Traefik {point} entry point");
    }
    output.push(exposure);
}
