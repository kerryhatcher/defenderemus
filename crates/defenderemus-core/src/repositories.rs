//! Read-only repository discovery and dependency vulnerability checks.
mod python;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Debug, Serialize)]
pub struct RepositoryScan {
    pub target: String,
    pub result: Option<Value>,
    pub error: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct Report {
    pub source: String,
    pub repositories: Vec<RepositoryScan>,
    pub discovery_errors: Vec<String>,
}
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Package {
    ecosystem: String,
    name: String,
    version: String,
    file: String,
}

fn lockfile(path: &str) -> bool {
    matches!(
        path.rsplit('/').next().unwrap_or(""),
        "Cargo.lock" | "package-lock.json" | "npm-shrinkwrap.json" | "go.sum" | "uv.lock"
    ) || python::is_requirements(path)
}
fn parse(path: &str, text: &str, gaps: &mut Vec<String>) -> Result<Vec<Package>, String> {
    if python::is_requirements(path) {
        return Ok(python::requirements(path, text, gaps));
    }
    if path.rsplit('/').next() == Some("uv.lock") {
        return python::uv(path, text, gaps);
    }
    let mut packages = Vec::new();
    let mut add = |ecosystem: &str, name: &str, version: &str| {
        if !name.is_empty() && !version.is_empty() {
            packages.push(Package {
                ecosystem: ecosystem.into(),
                name: name.into(),
                version: version.into(),
                file: path.into(),
            });
        }
    };
    match path.rsplit('/').next().unwrap_or("") {
        "Cargo.lock" => {
            let doc: toml::Value = toml::from_str(text).map_err(|e| format!("{e}"))?;
            for package in doc
                .get("package")
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
            {
                let source = package
                    .get("source")
                    .and_then(toml::Value::as_str)
                    .unwrap_or("");
                if matches!(
                    source,
                    "registry+https://github.com/rust-lang/crates.io-index"
                        | "sparse+https://index.crates.io/"
                ) {
                    if let (Some(name), Some(version)) = (
                        package.get("name").and_then(toml::Value::as_str),
                        package.get("version").and_then(toml::Value::as_str),
                    ) {
                        add("crates.io", name, version);
                    }
                } else if source.starts_with("registry+") || source.starts_with("sparse+") {
                    gaps.push(format!(
                        "{path}: a package from a non-crates.io registry is not checked"
                    ));
                }
            }
        }
        "package-lock.json" | "npm-shrinkwrap.json" => {
            let doc: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
            if let Some(items) = doc["packages"].as_object() {
                for (key, value) in items {
                    if key.is_empty() || value["link"] == true {
                        continue;
                    }
                    let name = value["name"]
                        .as_str()
                        .or_else(|| key.rsplit_once("node_modules/").map(|(_, n)| n));
                    if let (Some(name), Some(version)) = (name, value["version"].as_str()) {
                        add("npm", name, version);
                    }
                }
            } else if let Some(items) = doc["dependencies"].as_object() {
                fn visit(
                    items: &serde_json::Map<String, Value>,
                    add: &mut impl FnMut(&str, &str, &str),
                ) {
                    for (name, item) in items {
                        if let Some(version) = item["version"].as_str() {
                            add("npm", name, version);
                        }
                        if let Some(nested) = item["dependencies"].as_object() {
                            visit(nested, add);
                        }
                    }
                }
                visit(items, &mut add);
            } else {
                return Err("npm lockfile has no package inventory".into());
            }
        }
        "go.sum" => {
            for line in text.lines() {
                let mut fields = line.split_whitespace();
                if let (Some(name), Some(version)) = (fields.next(), fields.next()) {
                    if !version.ends_with("/go.mod") {
                        add("Go", name, version.trim_start_matches('v'));
                    }
                }
            }
        }
        _ => return Err("unsupported lockfile".into()),
    }
    packages.sort();
    packages.dedup();
    Ok(packages)
}

fn analyze(target: &str, files: Vec<(String, String)>, mut gaps: Vec<String>) -> RepositoryScan {
    gaps.push("Coverage: Cargo.lock registry crates, npm lockfiles, go.sum, uv.lock registry packages, and pinned requirements files only; other ecosystems, git dependencies, and unpinned requirements are not checked.".into());
    let mut packages = Vec::new();
    for (path, text) in files {
        match parse(&path, &text, &mut gaps) {
            Ok(items) => packages.extend(items),
            Err(error) => gaps.push(format!("{path}: {error}")),
        }
    }
    packages.sort();
    packages.dedup();
    if packages.is_empty() {
        gaps.push("No supported pinned dependencies found; unpinned and unsupported manifests are not checked.".into());
    }
    let mut vulnerabilities = Vec::new();
    for batch in packages.chunks(1000) {
        vulnerabilities.extend(query_osv(batch, &mut gaps, |body| {
            crate::http::post_json("https://api.osv.dev/v1/querybatch", body)
        }));
    }
    enrich_advisories(&mut vulnerabilities, &mut gaps);
    let result = json!({"Results":[{"Packages":packages,"Vulnerabilities":vulnerabilities}],"coverage_gaps":gaps,"source":"OSV"});
    RepositoryScan {
        target: target.into(),
        result: Some(result),
        error: None,
    }
}

fn query_osv(
    packages: &[Package],
    gaps: &mut Vec<String>,
    mut fetch: impl FnMut(&Value) -> io::Result<Value>,
) -> Vec<Value> {
    let mut pending: Vec<(usize, Option<String>)> =
        (0..packages.len()).map(|i| (i, None)).collect();
    let mut seen = std::collections::BTreeSet::new();
    let mut findings = Vec::new();
    while !pending.is_empty() {
        let queries: Vec<Value> = pending.iter().map(|(index, token)| {
            let package = &packages[*index];
            let mut query = json!({"package":{"ecosystem":package.ecosystem,"name":package.name},"version":package.version});
            if let Some(token) = token { query["page_token"] = json!(token); }
            query
        }).collect();
        let response = match fetch(&json!({"queries": queries})) {
            Ok(value) => value,
            Err(error) => {
                gaps.push(format!("OSV lookup unavailable: {error}"));
                break;
            }
        };
        let Some(results) = response["results"]
            .as_array()
            .filter(|items| items.len() == pending.len())
        else {
            gaps.push("OSV returned an incomplete batch response".into());
            break;
        };
        let mut next = Vec::new();
        for ((index, _), result) in pending.iter().zip(results) {
            let package = &packages[*index];
            if let Some(vulns) = result["vulns"].as_array() {
                for vuln in vulns {
                    findings.push(json!({"VulnerabilityID":vuln["id"],"PkgName":package.name,"InstalledVersion":package.version,"Ecosystem":package.ecosystem,"Manifest":package.file,"Advisory":format!("https://osv.dev/vulnerability/{}",vuln["id"].as_str().unwrap_or(""))}));
                }
            }
            if let Some(token) = result["next_page_token"].as_str().filter(|s| !s.is_empty()) {
                if seen.insert((*index, token.to_owned())) && seen.len() <= 10_000 {
                    next.push((*index, Some(token.to_owned())));
                } else {
                    gaps.push(format!(
                        "OSV pagination incomplete for {} {}",
                        package.name, package.version
                    ));
                }
            }
        }
        pending = next;
    }
    findings
}

fn enrich_advisories(vulnerabilities: &mut [Value], gaps: &mut Vec<String>) {
    let mut details = std::collections::BTreeMap::new();
    for finding in vulnerabilities {
        let Some(id) = finding["VulnerabilityID"].as_str() else {
            continue;
        };
        if !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            gaps.push("OSV returned an invalid advisory ID".into());
            continue;
        }
        if !details.contains_key(id) {
            let response = crate::http::get(
                &format!("https://api.osv.dev/v1/vulns/{id}"),
                None,
                "application/json",
            )
            .and_then(|body| serde_json::from_str::<Value>(&body).map_err(io::Error::other));
            match response {
                Ok(value) => {
                    details.insert(id.to_owned(), value);
                }
                Err(error) => {
                    gaps.push(format!("Advisory {id} details unavailable: {error}"));
                    continue;
                }
            }
        }
        if let Some(detail) = details.get(id) {
            let ecosystem = finding["Ecosystem"].as_str().unwrap_or("");
            let name = finding["PkgName"].as_str().unwrap_or("");
            let fixed_versions = fixed_versions(detail, ecosystem, name);
            finding["FixedVersion"] = json!(fixed_versions.join(", "));
            finding["Summary"] = detail["summary"].clone();
            finding["Severity"] = detail["database_specific"]["severity"].clone();
        }
    }
}

fn fixed_versions(detail: &Value, ecosystem: &str, name: &str) -> Vec<String> {
    let mut fixed_versions = Vec::new();
    if let Some(affected) = detail["affected"].as_array() {
        for item in affected {
            if item["package"]["ecosystem"] != ecosystem || item["package"]["name"] != name {
                continue;
            }
            if let Some(ranges) = item["ranges"].as_array() {
                for range in ranges {
                    if !matches!(range["type"].as_str(), Some("SEMVER" | "ECOSYSTEM")) {
                        continue;
                    }
                    if let Some(events) = range["events"].as_array() {
                        for event in events {
                            if let Some(fixed) = event["fixed"].as_str() {
                                fixed_versions.push(fixed.to_owned());
                            }
                        }
                    }
                }
            }
        }
    }
    fixed_versions.sort();
    fixed_versions.dedup();
    fixed_versions
}

/// Audit lockfile contents collected from a remote repository.
#[must_use]
pub fn scan_files(target: &str, files: Vec<(String, String)>, gaps: Vec<String>) -> RepositoryScan {
    analyze(target, files, gaps)
}
/// Identify supported lockfiles.
#[must_use]
pub fn supported_lockfile(path: &str) -> bool {
    lockfile(path)
}

fn collect(root: &Path, base: &Path, files: &mut Vec<(String, String)>, gaps: &mut Vec<String>) {
    match fs::read_dir(root) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(entry) => {
                        let name = entry.file_name();
                        if matches!(
                            name.to_str(),
                            Some(".git" | "node_modules" | "target" | "vendor")
                        ) {
                            continue;
                        }
                        let path = entry.path();
                        match entry.file_type() {
                            Ok(kind) if kind.is_dir() => {
                                if path != base
                                    && (path.join(".git").is_file() || path.join(".git").is_dir())
                                {
                                    continue;
                                }
                                collect(&path, base, files, gaps);
                            }
                            Ok(kind)
                                if kind.is_file()
                                    && lockfile(
                                        &path.strip_prefix(base).unwrap_or(&path).to_string_lossy(),
                                    ) =>
                            {
                                let label = path
                                    .strip_prefix(base)
                                    .unwrap_or(&path)
                                    .display()
                                    .to_string();
                                match fs::read_to_string(&path) {
                                    Ok(text) => files.push((label, text)),
                                    Err(error) => gaps.push(format!("{}: {error}", path.display())),
                                }
                            }
                            Ok(_) => (),
                            Err(error) => gaps.push(format!("{}: {error}", path.display())),
                        }
                    }
                    Err(error) => gaps.push(format!("{}: {error}", root.display())),
                }
            }
        }
        Err(error) => gaps.push(format!("{}: {error}", root.display())),
    }
}
fn scan_local(path: &Path) -> RepositoryScan {
    let mut files = Vec::new();
    let mut gaps = Vec::new();
    collect(path, path, &mut files, &mut gaps);
    analyze(&path.display().to_string(), files, gaps)
}
/// Recursively discover and audit local Git worktrees, without traversing symlinks.
///
/// # Errors
/// Returns an error if the root is not a directory.
pub fn audit_local(root: &Path) -> io::Result<Report> {
    if !root.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "scan root is not a directory",
        ));
    }
    let mut paths = Vec::new();
    let mut errors = Vec::new();
    discover(root, &mut paths, &mut errors);
    paths.sort();
    let repositories = paths.iter().map(|path| scan_local(path)).collect();
    Ok(Report {
        source: root.display().to_string(),
        repositories,
        discovery_errors: errors,
    })
}
fn discover(root: &Path, paths: &mut Vec<PathBuf>, errors: &mut Vec<String>) {
    if root.join(".git").is_dir() || root.join(".git").is_file() {
        paths.push(root.to_path_buf());
    }
    match fs::read_dir(root) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(entry) => {
                        if entry.file_name() == ".git" {
                            continue;
                        }
                        match entry.file_type() {
                            Ok(kind) if kind.is_dir() => discover(&entry.path(), paths, errors),
                            Ok(_) => (),
                            Err(e) => errors.push(format!("{}: {e}", entry.path().display())),
                        }
                    }
                    Err(e) => errors.push(format!("{}: {e}", root.display())),
                }
            }
        }
        Err(e) => errors.push(format!("{}: {e}", root.display())),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_lockfiles_without_executing_code() {
        let cargo = include_str!("repositories/fixtures/Cargo.lock");
        let packages = parse("Cargo.lock", cargo, &mut vec![]).unwrap();
        assert_eq!(packages[0].name, "serde");
        let npm =
            r#"{"packages":{"":{"name":"root"},"node_modules/@scope/pkg":{"version":"1.2.3"}}}"#;
        assert_eq!(
            parse("package-lock.json", npm, &mut vec![]).unwrap()[0].name,
            "@scope/pkg"
        );
        assert!(parse("package-lock.json", "{", &mut vec![]).is_err());
    }
    #[test]
    fn parses_python_fixtures_and_reports_gaps() {
        let mut gaps = Vec::new();
        let uv = parse(
            "uv.lock",
            include_str!("repositories/fixtures/uv.lock"),
            &mut gaps,
        )
        .unwrap();
        assert_eq!(uv.len(), 2);
        assert!(
            uv.iter()
                .any(|item| item.name == "requests" && item.version == "2.31.0")
        );
        assert!(gaps.iter().any(|gap| gap.contains("Git or URL")));
        gaps.clear();
        let pip = parse(
            "requirements/dev.txt",
            include_str!("repositories/fixtures/requirements.txt"),
            &mut gaps,
        )
        .unwrap();
        assert_eq!(pip.len(), 2);
        assert_eq!(pip[0].name, "requests");
        assert!(gaps.iter().any(|gap| gap.contains("not an exact")));
        assert!(gaps.iter().any(|gap| gap.contains("not resolved")));
        assert!(parse("uv.lock", "version = 999", &mut vec![]).is_err());
        assert!(supported_lockfile("requirements/base.txt"));
        assert!(supported_lockfile("requirements-dev.txt"));
        assert!(supported_lockfile("uv.lock"));
        assert!(!supported_lockfile("README.txt"));
    }
    #[test]
    fn osv_continuations_keep_packages_and_report_failures() {
        let packages = vec![
            Package {
                ecosystem: "PyPI".into(),
                name: "first".into(),
                version: "1.0".into(),
                file: "requirements.txt".into(),
            },
            Package {
                ecosystem: "PyPI".into(),
                name: "second".into(),
                version: "2.0".into(),
                file: "requirements.txt".into(),
            },
        ];
        let mut calls = 0;
        let mut gaps = Vec::new();
        let findings = query_osv(&packages, &mut gaps, |body| {
            calls += 1;
            if calls == 1 {
                Ok(
                    json!({"results":[{"vulns":[{"id":"ONE"}],"next_page_token":"next"},{"vulns":[{"id":"TWO"}]}]}),
                )
            } else {
                assert_eq!(body["queries"][0]["page_token"], "next");
                assert_eq!(body["queries"][0]["package"]["name"], "first");
                Ok(json!({"results":[{"vulns":[{"id":"THREE"}]}]}))
            }
        });
        assert_eq!(calls, 2);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[2]["PkgName"], "first");
        assert_eq!(gaps, Vec::<String>::new());

        let mut calls = 0;
        let mut gaps = Vec::new();
        let findings = query_osv(&packages[..1], &mut gaps, |_| {
            calls += 1;
            if calls == 1 {
                Ok(json!({"results":[{"vulns":[{"id":"ONE"}],"next_page_token":"next"}]}))
            } else {
                Err(io::Error::other("offline"))
            }
        });
        assert_eq!(findings.len(), 1);
        assert!(gaps.iter().any(|gap| gap.contains("offline")));
    }

    #[test]
    fn rejects_private_cargo_registry_identity() {
        let input = "version = 3\n[[package]]\nname = 'private'\nversion = '1.0.0'\nsource = 'registry+https://example.invalid/index'\n";
        let mut gaps = Vec::new();
        let packages = parse("Cargo.lock", input, &mut gaps).unwrap();
        assert_eq!(packages.len(), 0);
        assert!(gaps.iter().any(|gap| gap.contains("non-crates.io")));
    }

    #[test]
    fn pip_accepts_whitespace_after_exact_operator() {
        let mut gaps = Vec::new();
        let packages = parse("requirements.txt", "requests == 2.31.0\n", &mut gaps).unwrap();
        assert_eq!(packages[0].version, "2.31.0");
        assert_eq!(gaps, Vec::<String>::new());
    }

    #[test]
    fn fixed_versions_exclude_git_commit_ids() {
        let detail = json!({"affected":[{"package":{"ecosystem":"npm","name":"demo"},"ranges":[{"type":"GIT","events":[{"fixed":"deadbeef"}]},{"type":"SEMVER","events":[{"fixed":"1.2.3"}]}]}]});
        assert_eq!(fixed_versions(&detail, "npm", "demo"), ["1.2.3"]);
    }

    #[test]
    fn discovers_nested_repos_without_following_symlinks() {
        let root =
            std::env::temp_dir().join(format!("defenderemus-discovery-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("outer/.git")).unwrap();
        fs::create_dir_all(root.join("outer/nested")).unwrap();
        fs::write(root.join("outer/nested/.git"), "gitdir: elsewhere").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("outer"), root.join("link")).unwrap();
        let mut paths = vec![];
        let mut errors = vec![];
        discover(&root, &mut paths, &mut errors);
        assert_eq!(paths.len(), 2);
        assert_eq!(errors, Vec::<String>::new());
        fs::remove_dir_all(root).unwrap();
    }
}
