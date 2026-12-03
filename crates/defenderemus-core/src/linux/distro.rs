use std::{fs, io};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Profile {
    Fedora,
    Ubuntu,
    SteamOs,
    Unsupported,
}

pub(super) struct Distro<'a> {
    pub(super) id: &'a str,
    pub(super) version: Option<&'a str>,
    pub(super) profile: Profile,
}

pub(super) fn read_os_release() -> io::Result<String> {
    fs::read_to_string("/etc/os-release").or_else(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            fs::read_to_string("/usr/lib/os-release")
        } else {
            Err(error)
        }
    })
}

pub(super) fn parse(contents: &str) -> Distro<'_> {
    let value = |key| {
        contents.lines().rev().find_map(|line| {
            let (name, value) = line.trim().split_once('=')?;
            (name == key).then(|| value.trim().trim_matches(['"', '\'']))
        })
    };
    let id = value("ID").filter(|id| !id.is_empty()).unwrap_or("unknown");
    let profile = match id {
        "fedora" => Profile::Fedora,
        "ubuntu" | "debian" => Profile::Ubuntu,
        "steamos" => Profile::SteamOs,
        _ => Profile::Unsupported,
    };
    Distro {
        id,
        version: value("VERSION_ID"),
        profile,
    }
}

#[cfg(test)]
mod tests {
    use super::{Profile, parse};

    #[test]
    fn fedora_profile_uses_id_instead_of_display_name() {
        let distro = parse("NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=45\n");
        assert_eq!(distro.profile, Profile::Fedora);
        assert_eq!(distro.version, Some("45"));
    }

    #[test]
    fn ubuntu_profile_uses_apt_for_ubuntu_and_debian() {
        assert_eq!(
            parse("ID=\"ubuntu\"\nID_LIKE=debian").profile,
            Profile::Ubuntu
        );
        assert_eq!(parse("ID=debian").profile, Profile::Ubuntu);
    }

    #[test]
    fn steamos_profile_is_distinct_from_generic_arch() {
        let distro = parse("# Distribution info\nID='steamos'\nID_LIKE=arch\nVERSION_ID=3.8");
        assert_eq!(distro.profile, Profile::SteamOs);
        assert_eq!(distro.id, "steamos");
        assert_eq!(parse("ID=arch").profile, Profile::Unsupported);
    }

    #[test]
    fn unknown_distro_does_not_select_an_unrelated_package_manager() {
        assert_eq!(parse("NAME=Linux").profile, Profile::Unsupported);
        assert_eq!(
            parse("ID=unknown\nID_LIKE=fedora").profile,
            Profile::Unsupported
        );
    }
}
