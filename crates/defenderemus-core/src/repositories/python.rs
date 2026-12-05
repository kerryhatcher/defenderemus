use super::Package;

pub(super) fn is_requirements(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or("");
    std::path::Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"))
        && (name == "requirements.txt"
            || name.starts_with("requirements-")
            || name.starts_with("requirements_")
            || path.split('/').any(|part| part == "requirements"))
}

fn package(path: &str, name: &str, version: &str) -> Option<Package> {
    let name = name.trim().split('[').next()?.trim();
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || version.is_empty()
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+' | b'!'))
    {
        return None;
    }
    let mut normalized = String::new();
    for c in name.chars() {
        if matches!(c, '.' | '_' | '-') {
            if !normalized.ends_with('-') {
                normalized.push('-');
            }
        } else {
            normalized.push(c.to_ascii_lowercase());
        }
    }
    Some(Package {
        ecosystem: "PyPI".into(),
        name: normalized,
        version: version.into(),
        file: path.into(),
    })
}

pub(super) fn uv(path: &str, text: &str, gaps: &mut Vec<String>) -> Result<Vec<Package>, String> {
    let doc: toml::Value = toml::from_str(text).map_err(|error| error.to_string())?;
    if doc.get("version").and_then(toml::Value::as_integer) != Some(1) {
        return Err("unsupported or missing uv.lock schema version".into());
    }
    let entries = doc
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or("uv.lock has no package list")?;
    let mut result = Vec::new();
    for entry in entries {
        let source = entry.get("source");
        if source.and_then(|s| s.get("registry")).is_none() {
            if source.and_then(|s| s.get("git")).is_some()
                || source.and_then(|s| s.get("url")).is_some()
            {
                gaps.push(format!("{path}: a Git or URL package is not checked"));
            }
            continue;
        }
        let registry = source
            .and_then(|s| s.get("registry"))
            .and_then(toml::Value::as_str)
            .unwrap_or("");
        if !matches!(
            registry,
            "https://pypi.org/simple" | "https://pypi.org/simple/"
        ) {
            gaps.push(format!(
                "{path}: a package from a non-PyPI registry is not checked"
            ));
            continue;
        }
        let parsed = entry
            .get("name")
            .and_then(toml::Value::as_str)
            .zip(entry.get("version").and_then(toml::Value::as_str))
            .and_then(|(name, version)| package(path, name, version));
        if let Some(item) = parsed {
            result.push(item);
        } else {
            gaps.push(format!(
                "{path}: a registry package has an invalid name or version"
            ));
        }
    }
    Ok(result)
}

pub(super) fn requirements(path: &str, text: &str, gaps: &mut Vec<String>) -> Vec<Package> {
    let mut result = Vec::new();
    let mut logical = String::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if let Some(part) = line.strip_suffix('\\') {
            logical.push_str(part);
            logical.push(' ');
            continue;
        }
        logical.push_str(line);
        let text = logical.trim();
        let text = text.find(" #").map_or(text, |pos| &text[..pos]).trim();
        if text.is_empty() || text.starts_with('#') {
            logical.clear();
            continue;
        }
        if text.starts_with("-r")
            || text.starts_with("--requirement")
            || text.starts_with("-c")
            || text.starts_with("--constraint")
        {
            gaps.push(format!(
                "{path}:{}: included requirements or constraints are not resolved",
                index + 1
            ));
        } else if text.starts_with("-e ") || text.starts_with("--editable") {
            gaps.push(format!(
                "{path}:{}: editable requirement is not checked",
                index + 1
            ));
        } else if !text.starts_with('-') {
            let spec = text.split(';').next().unwrap_or("").trim();
            let parsed = spec.split_once("==").and_then(|(name, rest)| {
                let version = rest
                    .trim_start()
                    .split(|c: char| c.is_whitespace() || c == ',')
                    .next()
                    .unwrap_or("");
                package(path, name, version)
            });
            if let Some(item) = parsed {
                result.push(item);
            } else {
                gaps.push(format!(
                    "{path}:{}: requirement is not an exact package version",
                    index + 1
                ));
            }
        }
        logical.clear();
    }
    if !logical.is_empty() {
        gaps.push(format!("{path}: incomplete line continuation"));
    }
    result
}
