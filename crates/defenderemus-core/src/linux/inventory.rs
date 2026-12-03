use super::{
    diagnostic,
    distro::{Distro, Profile},
    run,
};
use crate::{CheckStatus, InstalledPackage, PackageInventory};
use std::io;

type ParseRow = fn(&str) -> Result<Option<InstalledPackage>, ()>;

pub(super) fn collect(distro: &Distro<'_>) -> io::Result<(PackageInventory, CheckStatus, String)> {
    let (manager, program, args, parse, separator): (_, _, &[&str], ParseRow, _) =
        match distro.profile {
            Profile::Fedora => (
                "rpm",
                "/usr/bin/rpm",
                &["-qa", "--queryformat", r"%{NAME}\t%{EVR}\t%{ARCH}\n"],
                rpm_row,
                "\n",
            ),
            Profile::Ubuntu => (
                "dpkg",
                "/usr/bin/dpkg-query",
                &[
                    "--show",
                    r"--showformat=${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\n",
                ],
                dpkg_row,
                "\n",
            ),
            Profile::SteamOs => (
                "pacman",
                "/usr/bin/pacman",
                &["--query", "--info", "--color", "never"],
                pacman_record,
                "\n\n",
            ),
            Profile::Unsupported => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "No package inventory profile for this distribution.",
                ));
            }
        };
    let output = run(program, args, "30s")?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{manager}: {}",
            diagnostic(&output)
        )));
    }
    let stdout = std::str::from_utf8(&output.stdout).map_err(io::Error::other)?;
    let mut packages = Vec::new();
    let mut invalid = 0;
    for record in stdout
        .split(separator)
        .filter(|record| !record.trim().is_empty())
    {
        match parse(record) {
            Ok(Some(package)) => packages.push(package),
            Ok(None) => {}
            Err(()) => invalid += 1,
        }
    }
    packages.sort_unstable();
    packages.dedup();
    let warning = !output.stderr.is_empty();
    let status = if invalid > 0 || warning {
        CheckStatus::Inconclusive
    } else {
        CheckStatus::Completed
    };
    let detail = format!(
        "Collected {} installed packages with {manager}; {invalid} unreadable records.{}",
        packages.len(),
        if warning {
            format!(" {}", diagnostic(&output))
        } else {
            String::new()
        }
    );
    Ok((
        PackageInventory {
            distro_id: distro.id.to_owned(),
            distro_version: distro.version.map(str::to_owned),
            package_manager: manager,
            packages,
        },
        status,
        detail,
    ))
}

fn installed(
    name: &str,
    version: &str,
    architecture: &str,
) -> Result<Option<InstalledPackage>, ()> {
    if [name, version, architecture]
        .iter()
        .any(|field| field.is_empty() || field.contains(char::is_whitespace))
    {
        return Err(());
    }
    Ok(Some(InstalledPackage {
        name: name.to_owned(),
        version: version.to_owned(),
        architecture: architecture.to_owned(),
    }))
}

fn rpm_row(row: &str) -> Result<Option<InstalledPackage>, ()> {
    let mut columns = row.split('\t');
    match (
        columns.next(),
        columns.next(),
        columns.next(),
        columns.next(),
    ) {
        (Some("gpg-pubkey"), Some(_), Some(_), None) => Ok(None),
        (Some(name), Some(version), Some(architecture), None) => {
            installed(name, version, architecture)
        }
        _ => Err(()),
    }
}

fn dpkg_row(row: &str) -> Result<Option<InstalledPackage>, ()> {
    let mut columns = row.split('\t');
    match (
        columns.next(),
        columns.next(),
        columns.next(),
        columns.next(),
        columns.next(),
    ) {
        (Some("installed"), Some(name), Some(version), Some(architecture), None) => {
            installed(name, version, architecture)
        }
        (
            Some(
                "not-installed" | "config-files" | "half-installed" | "unpacked"
                | "half-configured" | "triggers-awaited" | "triggers-pending",
            ),
            Some(_),
            Some(_),
            Some(_),
            None,
        ) => Ok(None),
        _ => Err(()),
    }
}

fn pacman_record(record: &str) -> Result<Option<InstalledPackage>, ()> {
    let mut name = None;
    let mut version = None;
    let mut architecture = None;
    for line in record.lines() {
        if line.starts_with(char::is_whitespace) {
            continue;
        }
        if let Some((field, value)) = line.split_once(':') {
            match field.trim_end() {
                "Name" => name = Some(value.trim()),
                "Version" => version = Some(value.trim()),
                "Architecture" => architecture = Some(value.trim()),
                _ => {}
            }
        }
    }
    installed(name.ok_or(())?, version.ok_or(())?, architecture.ok_or(())?)
}

#[cfg(test)]
mod tests {
    use super::{dpkg_row, installed, pacman_record, rpm_row};

    #[test]
    fn fedora_rpm_keeps_epoch_release_and_architecture() {
        assert_eq!(
            rpm_row("openssl-libs\t1:3.5.4-2.fc45\ti686"),
            installed("openssl-libs", "1:3.5.4-2.fc45", "i686")
        );
        assert_eq!(rpm_row("gpg-pubkey\t1234-5678\t(none)"), Ok(None));
        assert_eq!(rpm_row("openssl-libs\t3.5.4-2.fc45\t"), Err(()));
    }

    #[test]
    fn ubuntu_dpkg_keeps_only_installed_packages() {
        assert_eq!(
            dpkg_row("installed\tlibssl3t64\t3.5.4-1ubuntu2.1\tarm64"),
            installed("libssl3t64", "3.5.4-1ubuntu2.1", "arm64")
        );
        assert_eq!(dpkg_row("config-files\topenssl\t3.5.4-1\tamd64"), Ok(None));
        assert_eq!(dpkg_row("installed\topenssl\t3.5.4-1"), Err(()));
    }

    #[test]
    fn steamos_pacman_keeps_version_and_architecture() {
        let record = "Name            : openssh\nVersion         : 1:10.6p1-2\nDescription     : Secure shell\nArchitecture    : x86_64\nDepends On      : openssl\n                  Name : continuation";
        assert_eq!(
            pacman_record(record),
            installed("openssh", "1:10.6p1-2", "x86_64")
        );
        assert_eq!(pacman_record("Name : openssh\nVersion : 10.6p1-2"), Err(()));
    }
}
