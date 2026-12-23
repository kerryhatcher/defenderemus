//! Defenderemus command execution and shared local report storage.

#![forbid(unsafe_code)]

mod cli;
pub mod desktop;
mod exploitability;
mod github;
mod history;
mod investigation;
mod kubernetes;
mod lan;
mod lan_crypto;
mod lan_fingerprint;
mod repositories;
mod storage;

use std::io::{self, Write};

/// Execute the command-line entry point.
pub fn run_cli() -> std::process::ExitCode {
    cli::main()
}

fn write_json(output: &mut impl Write, value: &impl serde::Serialize) -> io::Result<()> {
    serde_json::to_writer_pretty(&mut *output, value)?;
    writeln!(output)
}
