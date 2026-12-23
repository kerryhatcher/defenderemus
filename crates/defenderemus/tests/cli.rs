use std::{io, process::Command};

#[test]
fn version_matches_package() -> io::Result<()> {
    let result = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
        .arg("--version")
        .output()?;
    assert!(result.status.success());
    let version = format!("defenderemus {}", env!("CARGO_PKG_VERSION"));
    assert_eq!(String::from_utf8_lossy(&result.stdout).trim(), version);
    Ok(())
}

#[test]
fn invalid_ssh_port_returns_a_usage_error() -> io::Result<()> {
    let result = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
        .args(["audit-localhost", "--ssh-port", "0"])
        .output()?;
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(result.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("--ssh-port"), "{stderr}");
    Ok(())
}

#[test]
fn lists_and_validates_bundled_exploitability_rules() -> io::Result<()> {
    let result = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
        .args(["exploitability-rules", "--json"])
        .output()?;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(value["id"], "defenderemus-core");
    assert!(value["rule_count"].as_u64().is_some_and(|count| count >= 4));
    assert_eq!(value["digest_sha256"].as_str().map(str::len), Some(64));
    Ok(())
}

#[test]
fn exploitability_scan_validates_options_before_network_collection() -> io::Result<()> {
    for (args, expected) in [
        (
            vec![
                "exploitability-scan",
                "--interface",
                "unused0",
                "--target",
                "192.0.2.5",
                "--profile",
                "proof",
                "--dry-run",
            ],
            "--allow-proof",
        ),
        (
            vec![
                "exploitability-scan",
                "--interface",
                "unused0",
                "--target",
                "192.0.2.5",
                "--ports",
                "0",
                "--dry-run",
            ],
            "nonzero TCP port",
        ),
        (
            vec![
                "exploitability-scan",
                "--interface",
                "unused0",
                "--target",
                "192.0.2.5",
                "--ports",
                "not-a-port",
                "--dry-run",
            ],
            "invalid TCP port",
        ),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
            .args(&args)
            .output()?;
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(expected), "{stderr}");
    }
    let allowed = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
        .args([
            "exploitability-scan",
            "--interface",
            "unused0",
            "--target",
            "192.0.2.5",
            "--profile",
            "proof",
            "--allow-proof",
            "--dry-run",
        ])
        .output()?;
    let stderr = String::from_utf8_lossy(&allowed.stderr);
    assert_eq!(allowed.status.code(), Some(1), "{stderr}");
    // LAN access is refused off Linux before the interface is looked up.
    let expected = if cfg!(target_os = "linux") {
        "Ethernet interface"
    } else {
        "requires Linux"
    };
    assert!(stderr.contains(expected), "{stderr}");
    assert!(!stderr.contains("--allow-proof"), "{stderr}");
    Ok(())
}

#[test]
fn exploitability_list_works_on_an_initialized_empty_database() -> io::Result<()> {
    let directory = std::env::temp_dir().join(format!(
        "defenderemus-cli-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos())
    ));
    std::fs::create_dir_all(&directory)?;
    let database = directory.join("defenderemus.sqlite3");
    defenderemus::desktop::initialize(&database)?;
    let result = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
        .args([
            "--report-dir",
            directory
                .to_str()
                .ok_or_else(|| io::Error::other("non-UTF-8 temp path"))?,
            "exploitability-list",
            "--json",
        ])
        .output()?;
    let cleanup = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(value.as_array().map(Vec::len), Some(0));
    cleanup?;
    Ok(())
}

fn temp_directory(label: &str) -> io::Result<std::path::PathBuf> {
    let directory = std::env::temp_dir().join(format!(
        "defenderemus-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos())
    ));
    std::fs::create_dir_all(&directory)?;
    Ok(directory)
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one integration test drives the imported-evidence, validation, triage, and diff flow"
)]
fn exploitability_import_validation_triage_and_diff_flow() -> io::Result<()> {
    let directory = temp_directory("flow")?;
    let database = directory.join("defenderemus.sqlite3");
    defenderemus::desktop::initialize(&database)?;
    let report_dir = directory
        .to_str()
        .ok_or_else(|| io::Error::other("non-UTF-8 temp path"))?;
    let nuclei = directory.join("nuclei.jsonl");
    std::fs::write(
        &nuclei,
        r#"{"template-id":"sample-template","info":{"name":"Sample","severity":"medium","classification":{"cve-id":["CVE-2024-0001"]}},"matched-at":"https://192.0.2.8:8443/path"}"#,
    )?;
    let imported = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
        .args([
            "--report-dir",
            report_dir,
            "exploitability-import-observations",
            "--format",
            "nuclei-jsonl",
            "--input",
            nuclei.to_str().ok_or_else(|| io::Error::other("path"))?,
            "--json",
        ])
        .output()?;
    assert!(
        imported.status.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&imported.stdout)?;
    let scan_id = report["scan_id"]
        .as_i64()
        .ok_or_else(|| io::Error::other("missing scan_id"))?;
    let finding_id = report["hosts"][0]["findings"][0]["id"]
        .as_str()
        .ok_or_else(|| io::Error::other("missing finding id"))?
        .to_owned();
    assert_eq!(report["summary"]["needs_validation"], 1);

    let validations = directory.join("validations.json");
    std::fs::write(
        &validations,
        format!(
            r#"{{"validations":[{{"scan_id":{scan_id},"finding_id":{finding_id:?},"source":"lab-check","reference":"ticket-1","confirmed":true,"evidence":"validated in isolated lab"}}]}}"#
        ),
    )?;
    let imported_validation = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
        .args([
            "--report-dir",
            report_dir,
            "exploitability-import-validation",
            "--file",
            validations
                .to_str()
                .ok_or_else(|| io::Error::other("path"))?,
            "--json",
        ])
        .output()?;
    assert!(
        imported_validation.status.success(),
        "{}",
        String::from_utf8_lossy(&imported_validation.stderr)
    );

    let shown = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
        .args([
            "--report-dir",
            report_dir,
            "exploitability-show",
            &scan_id.to_string(),
        ])
        .output()?;
    assert!(shown.status.success());
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout)?;
    assert_eq!(shown["validations"][0]["confirmed"], true);
    assert_eq!(shown["validations"][0]["reference"], "ticket-1");
    assert_eq!(
        shown["hosts"][0]["findings"][0]["assessment"],
        "confirmed_exploitable"
    );
    assert_eq!(shown["summary"]["confirmed_exploitable"], 1);

    let triage = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
        .args([
            "--report-dir",
            report_dir,
            "exploitability-triage",
            &scan_id.to_string(),
            &finding_id,
            "--status",
            "in-progress",
            "--note",
            "checking",
        ])
        .output()?;
    assert!(
        triage.status.success(),
        "{}",
        String::from_utf8_lossy(&triage.stderr)
    );
    let history = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
        .args([
            "--report-dir",
            report_dir,
            "exploitability-triage-history",
            "--scan-id",
            &scan_id.to_string(),
            "--json",
        ])
        .output()?;
    assert!(history.status.success());
    let history: serde_json::Value = serde_json::from_slice(&history.stdout)?;
    assert_eq!(history[0]["status"], "in_progress");

    let diff = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
        .args([
            "--report-dir",
            report_dir,
            "exploitability-diff",
            &scan_id.to_string(),
            &scan_id.to_string(),
            "--json",
        ])
        .output()?;
    assert!(diff.status.success());
    let diff: serde_json::Value = serde_json::from_slice(&diff.stdout)?;
    assert_eq!(diff["added"].as_array().map(Vec::len), Some(0));
    assert_eq!(diff["removed"].as_array().map(Vec::len), Some(0));
    assert_eq!(diff["changed"].as_array().map(Vec::len), Some(0));
    std::fs::remove_dir_all(&directory)?;
    Ok(())
}

#[test]
fn exploitability_import_nuclei_and_enrich_with_local_snapshots() -> io::Result<()> {
    let directory = temp_directory("enrich")?;
    let template = directory.join("template.yaml");
    std::fs::write(
        &template,
        r#"id: sample-template
info:
  name: Sample template
  severity: medium
  reference:
    - CVE-2024-0001
http:
  - method: GET
    path:
      - "{{BaseURL}}/sample"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
      - type: word
        part: body
        words:
          - "marker"
"#,
    )?;
    let pack_path = directory.join("pack.json");
    let imported = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
        .args([
            "exploitability-import-nuclei",
            "--input",
            template.to_str().ok_or_else(|| io::Error::other("path"))?,
            "--output",
            pack_path.to_str().ok_or_else(|| io::Error::other("path"))?,
            "--json",
        ])
        .output()?;
    assert!(
        imported.status.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let kev = directory.join("kev.json");
    std::fs::write(&kev, r#"{"vulnerabilities":[{"cveID":"CVE-2024-0001"}]}"#)?;
    let epss = directory.join("epss.csv");
    std::fs::write(&epss, "cve,epss,percentile\nCVE-2024-0001,0.42,0.9\n")?;
    let nvd = directory.join("nvd.json");
    std::fs::write(
        &nvd,
        r#"{"vulnerabilities":[{"cve":{"id":"CVE-2024-0001","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.5}}]},"configurations":{"nodes":[{"cpeMatch":[{"criteria":"cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"}]}]}}}]}"#,
    )?;
    let osv = directory.join("osv.json");
    std::fs::write(
        &osv,
        r#"{"vulns":[{"id":"GHSA-test","aliases":["CVE-2024-0001"]}]}"#,
    )?;
    let enriched = directory.join("enriched.json");
    let enrich = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
        .args([
            "exploitability-enrich",
            "--rulepack",
            pack_path.to_str().ok_or_else(|| io::Error::other("path"))?,
            "--output",
            enriched.to_str().ok_or_else(|| io::Error::other("path"))?,
            "--kev",
            kev.to_str().ok_or_else(|| io::Error::other("path"))?,
            "--epss",
            epss.to_str().ok_or_else(|| io::Error::other("path"))?,
            "--nvd",
            nvd.to_str().ok_or_else(|| io::Error::other("path"))?,
            "--osv",
            osv.to_str().ok_or_else(|| io::Error::other("path"))?,
            "--json",
        ])
        .output()?;
    assert!(
        enrich.status.success(),
        "{}",
        String::from_utf8_lossy(&enrich.stderr)
    );
    let enriched: serde_json::Value = serde_json::from_slice(&std::fs::read(enriched)?)?;
    let rule = &enriched["rules"][0];
    assert_eq!(rule["exploit_metadata"]["known_exploited"], true);
    assert_eq!(rule["exploit_metadata"]["epss"], 0.42);
    assert_eq!(rule["severity"]["cvss"], 7.5);
    assert_eq!(
        rule["exploit_metadata"]["cpe_matches"][0],
        "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"
    );
    std::fs::remove_dir_all(&directory)?;
    Ok(())
}

#[test]
fn rejects_invalid_lan_limits_before_collection() -> io::Result<()> {
    for (command, flag, value, target) in [
        ("lan-discover", "--max-hosts", "65537", None),
        ("lan-capture", "--seconds", "0", None),
        ("lan-capture", "--max-packets", "65537", None),
        ("lan-fingerprint", "--timeout-ms", "99", Some("192.0.2.1")),
        ("lan-fingerprint", "--ports", "0", Some("192.0.2.1")),
    ] {
        let result = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
            .args([command, "--interface", "unused0", flag, value])
            .args(target)
            .output()?;
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.code(), Some(2), "{stderr}");
        assert!(stderr.contains(flag), "{stderr}");
    }
    Ok(())
}

#[test]
fn all_ports_conflicts_with_ports() -> io::Result<()> {
    let result = Command::new(env!("CARGO_BIN_EXE_defenderemus"))
        .args(["lan-fingerprint", "--interface", "unused0", "--all-ports"])
        .args(["--ports", "22,80", "192.0.2.1"])
        .output()?;
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert_eq!(result.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("cannot be used with"), "{stderr}");
    Ok(())
}
