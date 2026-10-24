//! Command-line surface. Each subcommand dispatches into its owning module;
//! this file only parses arguments.

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "mend",
    version,
    about = "A patch layer for your whole computer"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Run the crash-watching daemon (what the systemd user unit starts)
    Daemon,
    /// Show crash history
    Crashes {
        /// Maximum number of rows
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: u32,
    },
    /// Build a context bundle for a crash and launch an agent on it
    Debug {
        id: i64,
        #[arg(long)]
        agent: Option<String>,
        /// Include core-dump-derived data (backtrace) without prompting
        #[arg(long)]
        include_core: bool,
        /// Write the bundle and print its path without launching an agent
        #[arg(long)]
        no_launch: bool,
        /// Start the fix phase using the saved diagnosis
        #[arg(long, conflicts_with = "no_launch")]
        fix: bool,
        /// Wait for the agent and validate/store diagnosis.json when it exits
        #[arg(long)]
        wait: bool,
    },
    /// Show and validate a saved diagnosis (also imports diagnosis.json)
    Diagnoses { id: i64 },
    /// Run a command, recording a crash if it fails (Python/Node tracebacks etc.)
    Run {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        cmd: Vec<String>,
    },
    /// Launch an app with opt-in crash capture
    Launch {
        /// Treat non-zero exits within this many seconds as launch failures
        #[arg(long, default_value_t = 10)]
        launch_failure_seconds: u64,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        cmd: Vec<String>,
    },
    /// Enable or disable capture for a desktop application
    Capture {
        #[command(subcommand)]
        command: CaptureCommand,
    },
    /// Manage patches
    Patch {
        #[command(subcommand)]
        command: PatchCommand,
    },
    /// Re-apply patches (called by the pacman hook after a transaction)
    Reapply {
        /// Only patches for these packages (default: all active patches)
        #[arg(long, num_args = 1..)]
        pkgs: Vec<String>,
        /// Read package names from stdin, one per line (pacman NeedsTargets)
        #[arg(long)]
        stdin: bool,
        /// Internal: apply user-side updates described by a root-created JSON file
        #[arg(long, hide = true)]
        record: Option<String>,
    },
    /// Apply a user-approved patch as root
    #[command(hide = true)]
    PrivilegedApply {
        #[arg(long, required_unless_present = "restore")]
        diff: Option<String>,
        #[arg(long, num_args = 1.., conflicts_with = "restore")]
        target: Vec<String>,
        #[arg(long)]
        archive: Option<String>,
        /// Restore TARGET from the root-owned content-addressed backup SHA
        #[arg(long, value_name = "TARGET=SHA")]
        restore: Option<String>,
        /// Legacy user backup to hash-check when no root backup exists
        #[arg(long, requires = "restore")]
        backup: Option<String>,
    },
    /// Have an agent re-derive a broken patch from its solve.md
    Rebase { id: String },
    /// List configured agents
    Agents {
        /// Write a default agents.toml if none exists
        #[arg(long)]
        init: bool,
    },
}

#[derive(Subcommand)]
pub enum CaptureCommand {
    Enable { desktop_id: String },
    Disable { desktop_id: String },
}

#[derive(Subcommand)]
pub enum PatchCommand {
    /// Snapshot targets, let an agent edit them, capture the result as a patch
    New {
        /// Package name or file path(s) to patch
        #[arg(required = true)]
        targets: Vec<String>,
        /// Patch name (slug); prompted for / derived if omitted
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        agent: Option<String>,
        /// Crash this patch fixes, if any
        #[arg(long)]
        crash: Option<i64>,
        /// Don't launch an agent; edit the files yourself, then press Enter
        #[arg(long)]
        manual: bool,
        /// Application order when several patches target the same files
        #[arg(long)]
        order: Option<i64>,
    },
    /// Create an override patch (env vars / extra flags via a .desktop override)
    Override {
        /// Package or .desktop id the override applies to
        target: String,
        #[arg(long)]
        name: String,
        /// KEY=VALUE environment variables
        #[arg(long = "env")]
        env: Vec<String>,
        /// Extra command-line flags appended to Exec
        #[arg(long = "flag", allow_hyphen_values = true)]
        flags: Vec<String>,
    },
    List,
    Show {
        id: String,
    },
    Disable {
        id: String,
    },
    Enable {
        id: String,
    },
    /// Restore the original files for a patch
    Rollback {
        id: String,
    },
    /// Check active patch targets for applied, original, or drifted content
    Verify {
        id: Option<String>,
    },
}

pub fn run(cli: Cli) -> Result<i32> {
    match cli.command {
        Command::Daemon => crate::daemon::run().map(|_| 0),
        Command::Crashes { limit } => crate::db::print_crashes(limit).map(|_| 0),
        Command::Debug {
            id,
            agent,
            include_core,
            no_launch,
            fix,
            wait,
        } => {
            crate::agent::debug(id, agent.as_deref(), include_core, no_launch, fix, wait).map(|_| 0)
        }
        Command::Diagnoses { id } => crate::agent::show_diagnosis(id).map(|_| 0),
        Command::Run { cmd } => crate::capture::run(&cmd, &crate::capture::Options::RUN),
        Command::Launch {
            launch_failure_seconds,
            cmd,
        } => crate::launch::run(&cmd, launch_failure_seconds),
        Command::Capture { command } => match command {
            CaptureCommand::Enable { desktop_id } => {
                crate::launch::capture_enable(&desktop_id).map(|_| 0)
            }
            CaptureCommand::Disable { desktop_id } => {
                crate::launch::capture_disable(&desktop_id).map(|_| 0)
            }
        },
        Command::Patch { command } => crate::patch::dispatch(command).map(|_| 0),
        Command::Reapply {
            pkgs,
            stdin,
            record,
        } => crate::patch::reapply(pkgs, stdin, record).map(|_| 0),
        Command::PrivilegedApply {
            diff,
            target,
            archive,
            restore,
            backup,
        } => crate::patch::privileged_apply(
            diff.as_deref(),
            &target,
            archive.as_deref(),
            restore.as_deref(),
            backup.as_deref(),
        )
        .map(|_| 0),
        Command::Rebase { id } => crate::patch::rebase(&id).map(|_| 0),
        Command::Agents { init } => crate::agent::list_agents(init).map(|_| 0),
    }
}
