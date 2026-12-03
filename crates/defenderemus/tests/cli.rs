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
