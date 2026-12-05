//! Read-only GitHub security inventory using the GitHub API.

use serde::Serialize;
use serde_json::Value;
use std::{collections::BTreeSet, io};

/// A collector result. Missing access is distinct from an empty result.
#[derive(Debug, Serialize)]
pub struct Coverage<T> {
    pub data: Option<T>,
    pub error: Option<String>,
}

impl<T> Coverage<T> {
    fn from_result(result: io::Result<T>) -> Self {
        match result {
            Ok(data) => Self {
                data: Some(data),
                error: None,
            },
            Err(error) => Self {
                data: None,
                error: Some(error.to_string()),
            },
        }
    }
}

/// Inventory of repositories visible to the authenticated account.
#[derive(Debug, Serialize)]
pub struct GithubReport {
    pub owner: String,
    pub repositories: Vec<Repository>,
    pub discovery_errors: Vec<String>,
}

/// Security evidence for one repository.
#[derive(Debug, Serialize)]
pub struct Repository {
    pub name: String,
    pub url: String,
    pub archived: bool,
    pub languages: Coverage<Value>,
    pub dependency_scan: crate::repositories::RepositoryScan,
    pub dependabot_configuration: Coverage<ConfigReview>,
    pub dependabot_alerts: Coverage<Vec<Value>>,
    pub dependabot_security_updates: Coverage<bool>,
    pub security_advisories: Coverage<Vec<Value>>,
    pub code_scanning_alerts: Coverage<Vec<Value>>,
    pub secret_scanning_alerts: Coverage<Vec<Value>>,
    pub security_issues: Coverage<Vec<Value>>,
    pub dependabot_pull_requests: Coverage<Vec<Value>>,
}

/// A limited structural review of a Dependabot configuration.
#[derive(Debug, Serialize)]
pub struct ConfigReview {
    pub present: bool,
    pub configured_ecosystems: Vec<String>,
    pub detected_manifests: Vec<String>,
    pub notes: Vec<String>,
}

fn api(endpoint: &str, _paginate: bool, raw: bool) -> io::Result<String> {
    let url = format!("https://api.github.com/{endpoint}");
    crate::http::get(
        &url,
        std::env::var("GITHUB_TOKEN").ok().as_deref(),
        if raw {
            "application/vnd.github.raw+json"
        } else {
            "application/vnd.github+json"
        },
    )
}

fn pages(endpoint: &str) -> io::Result<Vec<Value>> {
    let mut output = Vec::new();
    for page in 1..=10_000 {
        let sep = if endpoint.contains('?') { '&' } else { '?' };
        let response = api(
            &format!("{endpoint}{sep}per_page=100&page={page}"),
            false,
            false,
        )?;
        let items: Vec<Value> = serde_json::from_str(&response).map_err(io::Error::other)?;
        let len = items.len();
        output.extend(items);
        if len < 100 {
            return Ok(output);
        }
    }
    Err(io::Error::other("GitHub pagination limit reached"))
}

fn object(endpoint: &str) -> io::Result<Value> {
    serde_json::from_str(&api(endpoint, false, false)?).map_err(io::Error::other)
}

fn config(repo: &str, branch: &str) -> io::Result<ConfigReview> {
    let branch: String = branch
        .bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                char::from(byte).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect();
    let tree = object(&format!("repos/{repo}/git/trees/{branch}?recursive=1"))?;
    if tree["truncated"].as_bool() != Some(false) {
        return Err(io::Error::other(
            "repository tree is truncated or unavailable",
        ));
    }
    let entries = tree["tree"]
        .as_array()
        .ok_or_else(|| io::Error::other("missing repository tree"))?;
    let paths: BTreeSet<&str> = entries.iter().filter_map(|v| v["path"].as_str()).collect();
    let manifests: Vec<String> = paths
        .iter()
        .filter(|path| {
            matches!(
                path.rsplit('/').next(),
                Some(
                    "Cargo.toml"
                        | "package.json"
                        | "go.mod"
                        | "requirements.txt"
                        | "uv.lock"
                        | "pyproject.toml"
                        | "Gemfile"
                        | "pom.xml"
                        | "build.gradle"
                        | "build.gradle.kts"
                        | "composer.json"
                        | "Dockerfile"
                )
            )
        })
        .map(|s| (*s).to_owned())
        .collect();
    let config_path = [".github/dependabot.yml", ".github/dependabot.yaml"]
        .into_iter()
        .find(|p| paths.contains(p));
    let Some(config_path) = config_path else {
        return Ok(ConfigReview { present: false, configured_ecosystems: vec![], detected_manifests: manifests, notes: vec!["No version-update configuration found; security updates are configured separately.".into()] });
    };
    let text = api(&format!("repos/{repo}/contents/{config_path}"), false, true)?;
    review_config(&text, manifests)
}

fn missing(value: &yaml_rust2::Yaml) -> bool {
    value.is_null() || value.is_badvalue()
}

fn review_config(text: &str, manifests: Vec<String>) -> io::Result<ConfigReview> {
    let documents = yaml_rust2::YamlLoader::load_from_str(text).map_err(io::Error::other)?;
    if documents.len() != 1 {
        return Err(io::Error::other("expected one YAML document"));
    }
    let yaml = &documents[0];
    let mut ecosystems = BTreeSet::new();
    let mut notes = vec!["Configuration is a structural review only; GitHub execution, ignored dependencies, and directory coverage are not verified.".into()];
    if yaml["version"].as_i64() != Some(2) {
        notes.push("Expected configuration version 2.".into());
    }
    if let Some(updates) = yaml["updates"].as_vec() {
        for entry in updates {
            if let Some(ecosystem) = entry["package-ecosystem"].as_str() {
                ecosystems.insert(ecosystem.to_owned());
            } else {
                notes.push("An update entry has no package-ecosystem.".into());
            }
            if missing(&entry["directory"]) && missing(&entry["directories"]) {
                notes.push("An update entry has no directory or directories.".into());
            }
            if missing(&entry["schedule"]["interval"]) && missing(&entry["multi-ecosystem-group"]) {
                notes.push(
                    "An update entry has no schedule interval or multi-ecosystem group.".into(),
                );
            }
        }
    } else {
        notes.push("Configuration has no updates list.".into());
    }
    for manifest in &manifests {
        let ecosystem = match manifest.rsplit('/').next().unwrap_or("") {
            "Cargo.toml" => "cargo",
            "package.json" => "npm",
            "go.mod" => "gomod",
            "requirements.txt" | "pyproject.toml" | "uv.lock" => "pip",
            "Gemfile" => "bundler",
            "pom.xml" => "maven",
            "build.gradle" | "build.gradle.kts" => "gradle",
            "composer.json" => "composer",
            "Dockerfile" => "docker",
            _ => continue,
        };
        if !ecosystems.contains(ecosystem) {
            notes.push(format!("{manifest}: no {ecosystem} update entry found."));
        }
    }
    Ok(ConfigReview {
        present: true,
        configured_ecosystems: ecosystems.into_iter().collect(),
        detected_manifests: manifests,
        notes,
    })
}

fn dependency_scan(repo: &str, branch: &str) -> crate::repositories::RepositoryScan {
    let target = format!("https://github.com/{repo}");
    let branch = crate::http::encode_path(branch, false);
    let tree = object(&format!("repos/{repo}/git/trees/{branch}?recursive=1"));
    let mut files = Vec::new();
    let mut gaps = Vec::new();
    match tree {
        Ok(tree) => {
            if tree["truncated"].as_bool() != Some(false) {
                gaps.push("Repository tree is truncated or unavailable".into());
            }
            if let Some(entries) = tree["tree"].as_array() {
                for entry in entries {
                    if let Some(path) = entry["path"]
                        .as_str()
                        .filter(|path| crate::repositories::supported_lockfile(path))
                    {
                        let encoded = crate::http::encode_path(path, true);
                        match api(&format!("repos/{repo}/contents/{encoded}"), false, true) {
                            Ok(content) => files.push((path.into(), content)),
                            Err(error) => gaps.push(format!("{path}: {error}")),
                        }
                    }
                }
            } else {
                gaps.push("Repository tree missing entries".into());
            }
        }
        Err(error) => gaps.push(format!("Repository tree unavailable: {error}")),
    }
    crate::repositories::scan_files(&target, files, gaps)
}

fn inventory(
    owner: &str,
    identity: &Value,
    current: &Value,
    authenticated: bool,
    mut fetch: impl FnMut(&str) -> io::Result<Vec<Value>>,
) -> io::Result<(Vec<Value>, Vec<String>)> {
    if identity["type"] == "Organization" {
        return fetch(&format!("orgs/{owner}/repos?per_page=100&type=all"))
            .map(|repos| (repos, vec![]));
    }
    if current["login"]
        .as_str()
        .is_some_and(|login| login.eq_ignore_ascii_case(owner))
    {
        return fetch("user/repos?per_page=100&affiliation=owner").map(|repos| (repos, vec![]));
    }
    let mut result = fetch(&format!("users/{owner}/repos?per_page=100&type=owner"))?;
    if authenticated {
        let mut seen = BTreeSet::new();
        for repo in &result {
            let name = repo["full_name"]
                .as_str()
                .ok_or_else(|| io::Error::other("repository missing full_name"))?;
            seen.insert(name.to_ascii_lowercase());
        }
        let supplemental = match fetch(
            "user/repos?per_page=100&affiliation=owner,collaborator,organization_member",
        ) {
            Ok(repos) => repos,
            Err(error) => {
                return Ok((
                    result,
                    vec![format!("Private repository discovery incomplete: {error}")],
                ));
            }
        };
        for repo in supplemental {
            if !repo["owner"]["login"]
                .as_str()
                .is_some_and(|login| login.eq_ignore_ascii_case(owner))
            {
                continue;
            }
            let name = repo["full_name"]
                .as_str()
                .ok_or_else(|| io::Error::other("repository missing full_name"))?;
            if seen.insert(name.to_ascii_lowercase()) {
                result.push(repo);
            }
        }
    }
    Ok((result, vec![]))
}

/// Collect security data for repositories owned by a GitHub user or organization.
///
/// # Errors
/// Returns an error when the owner cannot be enumerated or the GitHub API fails.
pub fn audit(owner: &str) -> io::Result<GithubReport> {
    if owner.is_empty()
        || owner.len() > 39
        || !owner
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid GitHub owner",
        ));
    }
    let identity = object(&format!("users/{owner}"))?;
    let current = object("user").unwrap_or(Value::Null);
    let (entries, discovery_errors) = inventory(
        owner,
        &identity,
        &current,
        std::env::var_os("GITHUB_TOKEN").is_some(),
        pages,
    )?;
    let mut repositories = Vec::new();
    for repo in entries {
        let name = repo["full_name"]
            .as_str()
            .ok_or_else(|| io::Error::other("repository missing full_name"))?;
        let branch = repo["default_branch"].as_str().unwrap_or("HEAD");
        let list = |suffix: &str| Coverage::from_result(pages(&format!("repos/{name}/{suffix}")));
        let issues = pages(&format!("repos/{name}/issues?state=open&per_page=100")).map(|items| {
            items
                .into_iter()
                .filter(|v| {
                    v["pull_request"].is_null()
                        && (v["title"]
                            .as_str()
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .contains("security")
                            || v["labels"].as_array().is_some_and(|labels| {
                                labels.iter().any(|l| {
                                    l["name"]
                                        .as_str()
                                        .unwrap_or("")
                                        .to_ascii_lowercase()
                                        .contains("security")
                                })
                            }))
                })
                .collect()
        });
        let pulls = pages(&format!("repos/{name}/pulls?state=open&per_page=100")).map(|items| {
            items
                .into_iter()
                .filter(|v| v["user"]["login"] == "dependabot[bot]")
                .collect()
        });
        repositories.push(Repository {
            name: name.into(),
            url: repo["html_url"].as_str().unwrap_or("").into(),
            archived: repo["archived"].as_bool().unwrap_or(false),
            languages: Coverage::from_result(object(&format!("repos/{name}/languages"))),
            dependency_scan: dependency_scan(name, branch),
            dependabot_configuration: Coverage::from_result(config(name, branch)),
            dependabot_alerts: list("dependabot/alerts?state=open&per_page=100"),
            dependabot_security_updates: Coverage::from_result(
                api(
                    &format!("repos/{name}/automated-security-fixes"),
                    false,
                    false,
                )
                .map(|_| true),
            ),
            security_advisories: list("security-advisories?per_page=100"),
            code_scanning_alerts: list("code-scanning/alerts?state=open&per_page=100"),
            secret_scanning_alerts: list("secret-scanning/alerts?state=open&per_page=100"),
            security_issues: Coverage::from_result(issues),
            dependabot_pull_requests: Coverage::from_result(pulls),
        });
    }
    Ok(GithubReport {
        owner: owner.into(),
        repositories,
        discovery_errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reviews_fixture_and_reports_missing_ecosystems() {
        let review = review_config(
            include_str!("github/fixtures/dependabot.yml"),
            vec![
                "Cargo.toml".into(),
                "web/package.json".into(),
                "go.mod".into(),
            ],
        )
        .unwrap();
        assert_eq!(review.configured_ecosystems, ["cargo", "npm"]);
        assert!(review.notes.iter().any(|note| note.contains("no gomod")));
        assert!(!review.notes.iter().any(|note| note.contains("no cargo")));
    }

    #[test]
    fn rejects_bad_yaml_and_reports_missing_fields() {
        assert!(review_config("updates: [", vec![]).is_err());
        let review = review_config(
            "version: 1\nupdates:\n  - package-ecosystem: cargo\n",
            vec![],
        )
        .unwrap();
        assert!(review.notes.iter().any(|note| note.contains("version 2")));
        assert!(review.notes.iter().any(|note| note.contains("directory")));
        assert!(review.notes.iter().any(|note| note.contains("schedule")));
    }

    #[test]
    fn includes_accessible_private_repositories_and_deduplicates_public_ones() {
        use serde_json::json;
        let mut requests = Vec::new();
        let (repos, errors) = inventory(
            "Alice",
            &json!({"type":"User"}),
            &json!({"login":"Bob"}),
            true,
            |endpoint| {
                requests.push(endpoint.to_owned());
                if endpoint.starts_with("users/") {
                    Ok(vec![
                        json!({"full_name":"Alice/public","owner":{"login":"Alice"}}),
                    ])
                } else {
                    Ok(vec![
                        json!({"full_name":"alice/public","owner":{"login":"alice"}}),
                        json!({"full_name":"Alice/private","owner":{"login":"Alice"}}),
                        json!({"full_name":"Bob/other","owner":{"login":"Bob"}}),
                    ])
                }
            },
        )
        .unwrap();
        assert_eq!(repos.len(), 2);
        assert_eq!(errors, Vec::<String>::new());
        assert!(
            repos
                .iter()
                .any(|repo| repo["full_name"] == "Alice/private")
        );
        assert_eq!(requests.len(), 2);
    }

    #[test]
    fn supplemental_failure_keeps_public_repositories_and_reports_gap() {
        use serde_json::json;
        let (repos, errors) = inventory(
            "Alice",
            &json!({"type":"User"}),
            &json!({"login":"Bob"}),
            true,
            |endpoint| {
                if endpoint.starts_with("users/") {
                    Ok(vec![json!({"full_name":"Alice/public"})])
                } else {
                    Err(io::Error::other("rate limited"))
                }
            },
        )
        .unwrap();
        assert_eq!(repos.len(), 1);
        assert!(errors.iter().any(|error| error.contains("rate limited")));
    }

    #[test]
    fn public_user_inventory_does_not_call_authenticated_endpoint() {
        use serde_json::json;
        let mut calls = 0;
        inventory(
            "Alice",
            &json!({"type":"User"}),
            &Value::Null,
            false,
            |_| {
                calls += 1;
                Ok(vec![])
            },
        )
        .unwrap();
        assert_eq!(calls, 1);
    }

    #[test]
    fn rejects_invalid_owner_before_network_access() {
        assert!(audit("../user").is_err());
    }
}
