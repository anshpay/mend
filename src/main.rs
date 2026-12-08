//! mend — a patch layer for your whole computer.
//!
//! One binary: `mend daemon` (or invoked as `mendd`) runs the crash watcher,
//! everything else is the CLI.

mod agent;
mod capture;
mod cli;
mod daemon;
mod db;
mod doctor;
mod gc;
mod launch;
mod mcp;
mod patch;
mod paths;
mod pkg;
mod report;
mod signature;
mod symbolize;
mod util;

use clap::Parser;

fn main() -> std::process::ExitCode {
    // Exit quietly when piped into `head` and friends instead of panicking.
    // SAFETY: called before any other threads exist.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    let invoked_as = std::env::args_os()
        .next()
        .and_then(|a| std::path::Path::new(&a).file_name().map(|n| n.to_owned()));
    let result = if invoked_as.as_deref() == Some(std::ffi::OsStr::new("mendd")) {
        daemon::run().map(|_| 0)
    } else {
        cli::run(cli::Cli::parse())
    };
    match result {
        Ok(code) => std::process::ExitCode::from(code.clamp(0, 255) as u8),
        Err(err) => {
            eprintln!("mend: {err:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
