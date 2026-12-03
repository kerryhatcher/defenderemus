use super::{Image, ImageUse, VersionStatus};
use std::{collections::BTreeMap, io};

const PUBLIC_REGISTRIES: &[&str] = &[
    "docker.io",
    "ghcr.io",
    "gcr.io",
    "quay.io",
    "registry.k8s.io",
    "mcr.microsoft.com",
    "public.ecr.aws",
];

pub(super) struct Registries<'a, F> {
    run: &'a F,
    additional: &'a [String],
    tags: BTreeMap<String, Result<Vec<String>, &'static str>>,
}

impl<'a, F: Fn(&str, &[&str]) -> io::Result<String>> Registries<'a, F> {
    pub(super) fn new(run: &'a F, additional: &'a [String]) -> Self {
        Self {
            run,
            additional,
            tags: BTreeMap::new(),
        }
    }

    pub(super) fn check(&mut self, reference: String, used_by: Vec<ImageUse>) -> Image {
        let result = self.latest_tag(&reference);
        let (latest_tag, status, detail) = match result {
            Ok((tag, true)) => (Some(tag), VersionStatus::UpdateAvailable, None),
            Ok((tag, false)) => (Some(tag), VersionStatus::NoNewerVersionFound, None),
            Err(detail) => (None, VersionStatus::Unchecked, Some(detail)),
        };
        Image {
            reference,
            used_by,
            latest_tag,
            status,
            detail,
        }
    }

    fn latest_tag(&mut self, reference: &str) -> Result<(String, bool), &'static str> {
        let (registry, repository, tag) = parse_reference(reference)?;
        let current = Tag::parse(tag).ok_or("No comparable numeric release tag")?;
        if !PUBLIC_REGISTRIES.contains(&registry) && !self.additional.iter().any(|r| r == registry)
        {
            return Err("Registry not enabled for lookup; use --registry HOST");
        }

        let tags = self
            .tags
            .entry(repository)
            .or_insert_with_key(|repository| {
                (self.run)("crane", &["ls", "--", repository])
                .map(|output| output.lines().map(str::to_owned).collect())
                .map_err(|e| {
                    if e.kind() == io::ErrorKind::TimedOut {
                        "Registry tag lookup timed out"
                    } else {
                        "Registry tag lookup failed; check crane, network access, and credentials"
                    }
                })
            });
        let tags = tags.as_ref().map_err(|&detail| detail)?;
        let newest = tags
            .iter()
            .filter_map(|tag| Some((Tag::parse(tag)?, tag)))
            .filter(|(tag, _)| tag.same_channel(&current))
            .max_by_key(|(tag, name)| (tag.version, *name));
        match newest {
            Some((candidate, name)) if candidate.version > current.version => {
                Ok((name.clone(), true))
            }
            _ if tags.iter().any(|candidate| candidate == tag) => Ok((tag.to_owned(), false)),
            _ => Err("Current tag missing from the registry and no comparable newer tag found"),
        }
    }
}

fn parse_reference(reference: &str) -> Result<(&str, String, &str), &'static str> {
    const INVALID: &str = "Invalid image reference";
    if reference.contains('@') {
        return Err("Digest-pinned reference has no verified release version");
    }
    let last_slash = reference.rfind('/').map_or(0, |index| index + 1);
    let tag_start = reference[last_slash..]
        .find(':')
        .map(|index| last_slash + index)
        .ok_or("Implicit latest tag has no comparable release version")?;
    let (name, tag) = (&reference[..tag_start], &reference[tag_start + 1..]);
    let (registry, path) = match name.split_once('/') {
        Some((host, path)) if host.contains(['.', ':']) || host == "localhost" => (host, path),
        _ => ("docker.io", name),
    };
    // Restrict the reference passed to crane to a registry host and repository path.
    let (host, port) = registry.split_once(':').unwrap_or((registry, ""));
    if !host.split('.').all(|label| {
        label.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    }) || (registry.contains(':') && port.parse::<u16>().ok().is_none_or(|port| port == 0))
        || !path.split('/').all(|part| {
            part.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                && part.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                && part
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(&c))
        })
    {
        return Err(INVALID);
    }
    let registry = match registry {
        "index.docker.io" | "registry-1.docker.io" => "docker.io",
        registry => registry,
    };
    let repository = if registry == "docker.io" && !path.contains('/') {
        format!("{registry}/library/{path}")
    } else {
        format!("{registry}/{path}")
    };
    Ok((registry, repository, tag))
}

#[derive(Debug)]
struct Tag<'a> {
    version: [u64; 3],
    precision: usize,
    prefixed: bool,
    variant: &'a str,
}

impl<'a> Tag<'a> {
    fn parse(tag: &'a str) -> Option<Self> {
        let (number, variant) = tag.split_once('-').unwrap_or((tag, ""));
        if tag.ends_with('-')
            || (!variant.is_empty()
                && !variant.split('-').all(|part| {
                    matches!(
                        part,
                        "alpine" | "slim" | "bookworm" | "bullseye" | "trixie" | "jammy" | "noble"
                    )
                }))
        {
            return None;
        }
        let prefixed = number.starts_with('v');
        let number = number.strip_prefix('v').unwrap_or(number);
        let precision = number.split('.').count();
        Some(Self {
            version: numeric_version(number, precision)?,
            precision,
            prefixed,
            variant,
        })
    }

    fn same_channel(&self, other: &Self) -> bool {
        self.precision == other.precision
            && self.prefixed == other.prefixed
            && self.variant == other.variant
    }
}

pub(super) fn numeric_version(value: &str, precision: usize) -> Option<[u64; 3]> {
    if !(1..=3).contains(&precision) {
        return None;
    }
    let mut parts = value.split('.');
    let mut result = [0; 3];
    for number in &mut result[..precision] {
        let part = parts.next()?;
        if !part.bytes().all(|byte| byte.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
        *number = part.parse().ok()?;
    }
    parts.next().is_none().then_some(result)
}
