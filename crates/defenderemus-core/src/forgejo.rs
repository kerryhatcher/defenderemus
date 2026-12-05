//! Forgejo repository discovery and security inventory.
use crate::repositories;
use serde::Serialize;
use serde_json::Value;
use std::io;

/// Forgejo repository report.
#[derive(Serialize)]
pub struct Repository {
    pub name: String,
    pub security_issues: Option<Vec<Value>>,
    pub issue_error: Option<String>,
    pub dependency_scan: repositories::RepositoryScan,
}
/// Report for a Forgejo owner.
#[derive(Serialize)]
pub struct Report {
    pub host: String,
    pub owner: String,
    pub repositories: Vec<Repository>,
}
fn safe_segment(value: &str) -> bool {
    !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}
fn request(url: &str) -> io::Result<Value> {
    let body = crate::http::get(
        url,
        std::env::var("FORGEJO_TOKEN").ok().as_deref(),
        "application/json",
    )?;
    serde_json::from_str(&body).map_err(io::Error::other)
}

fn pages(url: &str) -> io::Result<Vec<Value>> {
    pages_with(url, request)
}

fn pages_with(
    url: &str,
    mut fetch: impl FnMut(&str) -> io::Result<Value>,
) -> io::Result<Vec<Value>> {
    let mut result = Vec::new();
    for page in 1..=10_000 {
        let data = fetch(&format!(
            "{url}{}limit=50&page={page}",
            if url.contains('?') { '&' } else { '?' }
        ))?;
        let items = data
            .as_array()
            .ok_or_else(|| io::Error::other("Forgejo returned a non-array response"))?;
        result.extend(items.iter().cloned());
        if items.is_empty() {
            return Ok(result);
        }
    }
    Err(io::Error::other("Forgejo pagination limit reached"))
}
fn dependency_scan(
    host: &str,
    owner: &str,
    name: &str,
    branch: &str,
) -> repositories::RepositoryScan {
    let target = format!("{host}/{owner}/{name}");
    let branch = crate::http::encode_path(branch, false);
    let tree = request(&format!(
        "{host}/api/v1/repos/{owner}/{name}/git/trees/{branch}?recursive=true"
    ));
    let mut files = Vec::new();
    let mut gaps = Vec::new();
    match tree {
        Ok(tree) => {
            if tree["truncated"].as_bool() == Some(true) {
                gaps.push("Repository tree is truncated".into());
            }
            if let Some(entries) = tree["tree"].as_array() {
                for entry in entries {
                    if let Some(path) = entry["path"]
                        .as_str()
                        .filter(|path| repositories::supported_lockfile(path))
                    {
                        let encoded = crate::http::encode_path(path, true);
                        let url = format!(
                            "{host}/api/v1/repos/{owner}/{name}/raw/{encoded}?ref={branch}"
                        );
                        match crate::http::get(
                            &url,
                            std::env::var("FORGEJO_TOKEN").ok().as_deref(),
                            "application/octet-stream",
                        ) {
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
    repositories::scan_files(&target, files, gaps)
}

/// Audit an owner's Forgejo repositories. Set `FORGEJO_TOKEN` for API access.
///
/// # Errors
/// Returns an error for invalid inputs or failed repository enumeration.
pub fn audit(host: &str, owner: &str, organization: bool) -> io::Result<Report> {
    let authority = host.strip_prefix("https://").ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "Forgejo host must use HTTPS")
    })?;
    if authority.is_empty()
        || !authority
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b':'))
        || !safe_segment(owner)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Forgejo host or owner",
        ));
    }
    let kind = if organization { "orgs" } else { "users" };
    let entries = pages(&format!("{host}/api/v1/{kind}/{owner}/repos"))?;
    let mut repositories = Vec::new();
    for entry in entries {
        let name = entry["name"]
            .as_str()
            .ok_or_else(|| io::Error::other("repository has no name"))?;
        if !safe_segment(name) {
            return Err(io::Error::other("repository has an invalid name"));
        }
        let issues = pages(&format!(
            "{host}/api/v1/repos/{owner}/{name}/issues?state=open"
        ));
        let (security_issues, issue_error) = match issues {
            Ok(items) => (
                Some(
                    items
                        .into_iter()
                        .filter(|v| {
                            v["title"]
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
                                })
                        })
                        .collect(),
                ),
                None,
            ),
            Err(error) => (None, Some(error.to_string())),
        };
        repositories.push(Repository {
            name: name.into(),
            security_issues,
            issue_error,
            dependency_scan: dependency_scan(
                host,
                owner,
                name,
                entry["default_branch"].as_str().unwrap_or("HEAD"),
            ),
        });
    }
    Ok(Report {
        host: host.into(),
        owner: owner.into(),
        repositories,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pagination_continues_after_short_pages() {
        let mut calls = Vec::new();
        let result = pages_with("https://example.test/api", |url| {
            calls.push(url.to_owned());
            Ok(match calls.len() {
                1 => json!([{"name": "first"}, {"name": "second"}]),
                2 => json!([{"name": "third"}]),
                _ => json!([]),
            })
        })
        .unwrap();
        assert_eq!(result.len(), 3);
        assert_eq!(result[2]["name"], "third");
        assert_eq!(calls.len(), 3);
        assert!(calls[2].ends_with("limit=50&page=3"));
    }
}
