//! Read-only incident investigation using local sensor and authentication logs.

pub mod ids;
pub mod ssh;

use std::{
    fs::File,
    io::{self, Read},
    path::Path,
    time::SystemTime,
};

const MAX_LOG_BYTES: u64 = 32 * 1024 * 1024;

pub(crate) fn read_log(path: &Path) -> io::Result<String> {
    if !path.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "select a regular log file",
        ));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_LOG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_LOG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "input exceeds 32 MiB; export the incident window to a smaller file",
        ));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(crate) fn now() -> io::Result<u64> {
    SystemTime::UNIX_EPOCH
        .elapsed()
        .map(|elapsed| elapsed.as_secs())
        .map_err(io::Error::other)
}
