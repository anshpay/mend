//! Command-line surface. Each subcommand dispatches into its owning module;
//! this file only parses arguments and generates shell completions.

use std::fmt::Write as _;
use std::path::PathBuf;

use anyhow::{Result, anyhow, ensure};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Shell {
    Bash,
    Zsh,
    Fish,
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
        /// Filter by exact program name
        #[arg(long)]
        program: Option<String>,
        /// Filter by crash source
        #[arg(
            long,
            value_parser = ["coredump", "crashpad", "oom", "oomd", "gpu", "unit", "wrapper"]
        )]
        source: Option<String>,
        /// Show deduplicated crash groups instead of individual crash rows
        #[arg(long)]
        grouped: bool,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect and manage deduplicated crash groups
    Groups {
        #[command(subcommand)]
        command: GroupsCommand,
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
        /// After read-only diagnosis, automatically build and apply the proposed fix
        #[arg(long, conflicts_with_all = ["no_launch", "fix"])]
        auto_fix: bool,
    },
    /// Show and validate a saved diagnosis (also imports diagnosis.json)
    Diagnoses {
        id: i64,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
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
    /// Customize or fix an annoyance in an app without a crash
    Tweak {
        /// Package name or file path to tweak
        target: String,
        /// Description of the desired change
        intent: String,
        /// Patch name (slug); derived from intent if omitted
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        agent: Option<String>,
        /// Don't launch an agent; edit the files yourself, then press Enter
        #[arg(long, conflicts_with = "agent")]
        manual: bool,
        /// Application order when several patches target the same files
        #[arg(long)]
        order: Option<i64>,
        /// Verification command to run after applying or verifying
        #[arg(long = "verify")]
        verify: Option<String>,
        /// Restrict package file scan to matching paths or globs (repeatable)
        #[arg(long = "file")]
        files: Vec<String>,
    },
    /// Manage patches
    Patch {
        #[command(subcommand)]
        command: PatchCommand,
    },
    /// Re-apply patches (called by the package manager hook after a transaction)
    Reapply {
        /// Only patches for these packages (default: all active patches)
        #[arg(long, num_args = 1..)]
        pkgs: Vec<String>,
        /// Read package names from stdin, one per line (pacman NeedsTargets)
        #[arg(long)]
        stdin: bool,
        /// Report what would happen without modifying files or recording events
        #[arg(long)]
        dry_run: bool,
        /// Internal: apply user-side updates described by a root-created JSON file
        #[arg(long, hide = true, conflicts_with_all = ["pkgs", "stdin", "dry_run", "plan"])]
        record: Option<String>,
        /// Internal: emit a JSON reapply plan as the unprivileged user
        #[arg(long, hide = true, conflicts_with_all = ["record", "stdin", "dry_run"])]
        plan: bool,
    },
    /// Apply a user-approved patch as root
    #[command(hide = true)]
    PrivilegedApply {
        #[arg(long, required_unless_present = "restore")]
        diff: Option<String>,
        #[arg(long, num_args = 1.., conflicts_with = "restore")]
        target: Vec<String>,
        /// Require target device/inode identity (DEV:INO:PATH) before staging and writing
        #[arg(long, value_name = "DEV:INO:PATH", conflicts_with = "restore")]
        expect_identity: Vec<String>,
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
    Rebase {
        id: String,
        #[arg(long)]
        agent: Option<String>,
        /// Don't launch an agent; edit the files yourself, then press Enter
        #[arg(long, conflicts_with = "agent")]
        manual: bool,
    },
    /// List configured agents
    Agents {
        /// Write a default agents.toml if none exists
        #[arg(long)]
        init: bool,
    },
    /// Run system health and configuration checks
    Doctor {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Clean up stale work dirs, old crash artifacts, and unreferenced backups
    Gc {
        /// Remove crash artifacts and unreferenced backups older than this many days
        #[arg(long, default_value_t = 30)]
        days: u64,
        /// Preview what would be removed without deleting anything
        #[arg(long)]
        dry_run: bool,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Generate a redacted Markdown upstream bug report for a crash
    Report {
        id: i64,
        /// Write report to file instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Run the read-only MCP (Model Context Protocol) server over stdio
    Mcp,
    /// Generate shell completion scripts
    Completions {
        /// Target shell
        shell: Shell,
    },
}

#[derive(Subcommand)]
pub enum GroupsCommand {
    /// List deduplicated crash groups
    List {
        /// Maximum number of rows
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: u32,
        /// Filter by group status
        #[arg(long, value_parser = ["open", "muted", "resolved"])]
        status: Option<String>,
        /// Filter by exact program name
        #[arg(long)]
        program: Option<String>,
        /// Filter by crash source
        #[arg(
            long,
            value_parser = ["coredump", "crashpad", "oom", "oomd", "gpu", "unit", "wrapper"]
        )]
        source: Option<String>,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Mute notifications for a crash group
    Mute { id: i64 },
    /// Re-open notifications for a muted or resolved crash group
    Unmute { id: i64 },
    /// Mark a crash group as resolved
    Resolve { id: i64 },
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
        #[arg(long, conflicts_with = "agent")]
        manual: bool,
        /// Application order when several patches target the same files
        #[arg(long)]
        order: Option<i64>,
        /// Verification command to run after applying or verifying
        #[arg(long = "verify")]
        verify: Option<String>,
        /// Restrict package file scan to matching paths or globs (repeatable)
        #[arg(long = "file")]
        files: Vec<String>,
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
    /// List recorded patches
    List {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show metadata, solve.md, diff, and event history for a patch
    Show { id: String },
    /// Print only the unified diff for a patch
    Diff { id: String },
    /// Edit an existing file patch with an agent or manually
    Edit {
        id: String,
        #[arg(long)]
        agent: Option<String>,
        /// Don't launch an agent; edit the files yourself, then press Enter
        #[arg(long, conflicts_with = "agent")]
        manual: bool,
    },
    /// Disable an active patch and restore original files
    Disable { id: String },
    /// Re-enable a disabled patch
    Enable { id: String },
    /// Restore the original files for a patch
    Rollback { id: String },
    /// Roll back (if active) and permanently remove a patch
    Remove { id: String },
    /// Check active patch targets for applied, original, or drifted content
    Verify {
        id: Option<String>,
        /// Run each patch's configured verify_cmd
        #[arg(long)]
        run_checks: bool,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Export a patch directory (solve.md, diff, meta.toml) for sharing
    Export { id: String, out: PathBuf },
    /// Import a shared patch directory in disabled state for review
    Import { path: PathBuf },
}

pub fn run(cli: Cli) -> Result<i32> {
    match cli.command {
        Command::Daemon => crate::daemon::run().map(|_| 0),
        Command::Crashes {
            limit,
            program,
            source,
            grouped,
            json,
        } => {
            let parsed_source = parse_source(source.as_deref())?;
            let filter = crate::db::CrashFilter {
                limit,
                program: program.as_deref(),
                source: parsed_source,
            };
            crate::db::print_crashes_filtered(&filter, grouped, json).map(|_| 0)
        }
        Command::Groups { command } => run_groups(command).map(|_| 0),
        Command::Debug {
            id,
            agent,
            include_core,
            no_launch,
            fix,
            wait,
            auto_fix,
        } => crate::agent::debug(
            id,
            agent.as_deref(),
            include_core,
            no_launch,
            fix,
            wait,
            auto_fix,
        )
        .map(|_| 0),
        Command::Diagnoses { id, json } => crate::agent::show_diagnosis_cmd(id, json).map(|_| 0),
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
        Command::Tweak {
            target,
            intent,
            name,
            agent,
            manual,
            order,
            verify,
            files,
        } => crate::patch::capture_cmd(
            &[target],
            name.as_deref(),
            agent.as_deref(),
            None,
            manual,
            order,
            verify.as_deref(),
            &files,
            Some(&intent),
        )
        .map(|_| 0),
        Command::Patch { command } => crate::patch::dispatch(command),
        Command::Reapply {
            pkgs,
            stdin,
            dry_run,
            record,
            plan,
        } => {
            if plan {
                crate::patch::emit_user_plan(&pkgs).map(|_| 0)
            } else {
                crate::patch::reapply_cmd(pkgs, stdin, record, dry_run)
            }
        }
        Command::PrivilegedApply {
            diff,
            target,
            expect_identity,
            archive,
            restore,
            backup,
        } => crate::patch::privileged_apply(
            diff.as_deref(),
            &target,
            &expect_identity,
            archive.as_deref(),
            restore.as_deref(),
            backup.as_deref(),
        )
        .map(|_| 0),
        Command::Rebase { id, agent, manual } => {
            crate::patch::rebase_cmd(&id, agent.as_deref(), manual).map(|_| 0)
        }
        Command::Agents { init } => crate::agent::list_agents(init).map(|_| 0),
        Command::Doctor { json } => crate::doctor::run(json).map(|ok| if ok { 0 } else { 1 }),
        Command::Gc {
            days,
            dry_run,
            json,
        } => crate::gc::run(days, dry_run, json).map(|_| 0),
        Command::Report { id, output } => crate::report::run(id, output.as_deref()).map(|_| 0),
        Command::Mcp => crate::mcp::serve().map(|_| 0),
        Command::Completions { shell } => {
            print!("{}", generate_completions(shell));
            Ok(0)
        }
    }
}

fn parse_source(source: Option<&str>) -> Result<Option<crate::db::Source>> {
    match source {
        Some(raw) => Ok(Some(crate::db::Source::parse(raw).ok_or_else(|| {
            anyhow!(
                "unknown source {raw:?} (expected coredump, crashpad, oom, oomd, gpu, unit, or wrapper)"
            )
        })?)),
        None => Ok(None),
    }
}

fn run_groups(command: GroupsCommand) -> Result<()> {
    match command {
        GroupsCommand::List {
            limit,
            status,
            program,
            source,
            json,
        } => crate::db::print_groups(
            limit,
            status.as_deref(),
            program.as_deref(),
            parse_source(source.as_deref())?,
            json,
        ),
        GroupsCommand::Mute { id } => update_group_status(id, "muted"),
        GroupsCommand::Unmute { id } => update_group_status(id, "open"),
        GroupsCommand::Resolve { id } => update_group_status(id, "resolved"),
    }
}

fn update_group_status(id: i64, status: &str) -> Result<()> {
    let conn = crate::db::open()?;
    let group =
        crate::db::get_group(&conn, id)?.ok_or_else(|| anyhow!("crash group #{id} not found"))?;
    let updated = crate::db::set_group_status(&conn, id, status)?;
    ensure!(updated, "crash group #{id} not found");
    println!("Group #{} ({}): {status}", group.id, group.program);
    Ok(())
}

// --- Zero-dependency shell completion generator via clap::Command introspection ---

pub fn generate_completions(shell: Shell) -> String {
    let mut cmd = Cli::command();
    cmd.build();
    match shell {
        Shell::Bash => generate_bash(&cmd),
        Shell::Zsh => generate_zsh(&cmd),
        Shell::Fish => generate_fish(&cmd),
    }
}

fn visible_subcommands(cmd: &clap::Command) -> Vec<&clap::Command> {
    cmd.get_subcommands()
        .filter(|sub| !sub.is_hide_set() && sub.get_name() != "help")
        .collect()
}

fn visible_options(cmd: &clap::Command) -> Vec<&clap::Arg> {
    cmd.get_arguments()
        .filter(|arg| !arg.is_hide_set() && (arg.get_short().is_some() || arg.get_long().is_some()))
        .collect()
}

fn visible_positionals(cmd: &clap::Command) -> Vec<&clap::Arg> {
    cmd.get_arguments()
        .filter(|arg| !arg.is_hide_set() && arg.is_positional())
        .collect()
}

fn possible_value_names(arg: &clap::Arg) -> Vec<String> {
    arg.get_possible_values()
        .into_iter()
        .filter(|pv| !pv.is_hide_set())
        .map(|pv| pv.get_name().to_owned())
        .collect()
}

fn first_line_about(text: Option<&clap::builder::StyledStr>) -> String {
    text.map(|s| s.to_string())
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned()
}

fn collect_command_paths<'a>(
    cmd: &'a clap::Command,
    prefix: &mut Vec<String>,
    out: &mut Vec<(Vec<String>, &'a clap::Command)>,
) {
    out.push((prefix.clone(), cmd));
    for sub in visible_subcommands(cmd) {
        prefix.push(sub.get_name().to_owned());
        collect_command_paths(sub, prefix, out);
        prefix.pop();
    }
}

fn generate_bash(root: &clap::Command) -> String {
    let bin = root.get_name();
    let mut all_cmds = Vec::new();
    let mut prefix = vec![bin.to_owned()];
    collect_command_paths(root, &mut prefix, &mut all_cmds);

    let subcmd_transitions: Vec<String> = all_cmds
        .iter()
        .skip(1)
        .map(|(path, _)| path.join("__"))
        .collect();

    let mut out = String::new();
    let _ = writeln!(out, "# Bash completion for {bin}");
    let _ = writeln!(out, "_{bin}() {{");
    out.push_str(
        "    local cur prev cmd i word opt val prefix\n\
         \x20   COMPREPLY=()\n\
         \x20   cur=\"${COMP_WORDS[COMP_CWORD]}\"\n\
         \x20   prev=\"\"\n\
         \x20   if (( COMP_CWORD > 0 )); then\n\
         \x20       prev=\"${COMP_WORDS[COMP_CWORD-1]}\"\n\
         \x20   fi\n\n\
         \x20   opt=\"$prev\"\n\
         \x20   val=\"$cur\"\n\
         \x20   prefix=\"\"\n\
         \x20   if [[ \"$cur\" == --*=* ]]; then\n\
         \x20       opt=\"${cur%%=*}\"\n\
         \x20       val=\"${cur#*=}\"\n\
         \x20       prefix=\"${opt}=\"\n\
         \x20   elif [[ \"$prev\" == \"=\" ]] && (( COMP_CWORD >= 2 )) && [[ \"${COMP_WORDS[COMP_CWORD-2]}\" == --* ]]; then\n\
         \x20       opt=\"${COMP_WORDS[COMP_CWORD-2]}\"\n\
         \x20       val=\"$cur\"\n\
         \x20   elif [[ \"$cur\" == \"=\" ]] && [[ \"$prev\" == --* ]]; then\n\
         \x20       opt=\"$prev\"\n\
         \x20       val=\"\"\n\
         \x20       prefix=\"=\"\n\
         \x20   fi\n\n",
    );
    let _ = writeln!(out, "    cmd=\"{bin}\"");
    out.push_str(
        "    for (( i = 1; i < COMP_CWORD; i++ )); do\n\
         \x20       word=\"${COMP_WORDS[i]}\"\n\
         \x20       case \"$word\" in\n\
         \x20           -*) ;;\n\
         \x20           *)\n\
         \x20               case \"${cmd}__${word}\" in\n",
    );
    if !subcmd_transitions.is_empty() {
        let _ = writeln!(
            out,
            "                    {})\n                        cmd=\"${{cmd}}__${{word}}\"\n                        ;;",
            subcmd_transitions.join("|")
        );
    }
    out.push_str(
        "                esac\n\
         \x20               ;;\n\
         \x20       esac\n\
         \x20   done\n\n\
         \x20   case \"$cmd\" in\n",
    );

    for (path, cmd) in &all_cmds {
        let key = path.join("__");
        let _ = writeln!(out, "        {key})");

        let opts = visible_options(cmd);
        let valued_opts: Vec<(Vec<String>, Vec<String>)> = opts
            .iter()
            .filter_map(|arg| {
                let vals = possible_value_names(arg);
                if vals.is_empty() {
                    return None;
                }
                let mut forms = Vec::new();
                if let Some(s) = arg.get_short() {
                    forms.push(format!("-{s}"));
                }
                if let Some(l) = arg.get_long() {
                    forms.push(format!("--{l}"));
                }
                (!forms.is_empty()).then_some((forms, vals))
            })
            .collect();

        if !valued_opts.is_empty() {
            out.push_str("            case \"$opt\" in\n");
            for (forms, vals) in valued_opts {
                let _ = writeln!(
                    out,
                    "                {})\n                    COMPREPLY=( $(compgen -P \"$prefix\" -W \"{}\" -- \"$val\") )\n                    return 0\n                    ;;",
                    forms.join("|"),
                    vals.join(" ")
                );
            }
            out.push_str("            esac\n");
        }

        let mut flags = Vec::new();
        for arg in &opts {
            if let Some(s) = arg.get_short() {
                flags.push(format!("-{s}"));
            }
            if let Some(l) = arg.get_long() {
                flags.push(format!("--{l}"));
            }
        }
        let mut words: Vec<String> = visible_subcommands(cmd)
            .into_iter()
            .map(|s| s.get_name().to_owned())
            .collect();
        for pos in visible_positionals(cmd) {
            words.extend(possible_value_names(pos));
        }

        if !flags.is_empty() {
            let _ = writeln!(
                out,
                "            if [[ \"$cur\" == -* ]]; then\n                COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") )\n                return 0\n            fi",
                flags.join(" ")
            );
        }
        if !words.is_empty() {
            let _ = writeln!(
                out,
                "            COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") )\n            return 0",
                words.join(" ")
            );
        }
        out.push_str("            ;;\n");
    }

    out.push_str("    esac\n}\n\n");
    let _ = writeln!(out, "complete -F _{bin} -o bashdefault -o default {bin}");
    out
}

fn escape_zsh(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\'', "'\\''")
        .replace(':', "\\:")
        .replace('[', "\\[")
        .replace(']', "\\]")
}

fn zsh_fn_name(path: &[String]) -> String {
    format!(
        "_{}",
        path.iter()
            .map(|s| s.replace('-', "_"))
            .collect::<Vec<_>>()
            .join("_")
    )
}

fn generate_zsh(root: &clap::Command) -> String {
    let bin = root.get_name();
    let mut all_cmds = Vec::new();
    let mut prefix = vec![bin.to_owned()];
    collect_command_paths(root, &mut prefix, &mut all_cmds);

    let mut out = String::new();
    let _ = writeln!(out, "#compdef {bin}\n");

    for (path, cmd) in &all_cmds {
        let fn_name = zsh_fn_name(path);
        let subs = visible_subcommands(cmd);
        let opts = visible_options(cmd);
        let positionals = visible_positionals(cmd);

        let _ = writeln!(out, "{fn_name}() {{");
        if !subs.is_empty() {
            out.push_str(
                "    local context state state_descr line\n\
                 \x20   typeset -A opt_args\n\
                 \x20   _arguments -C \\\n",
            );
            for arg in &opts {
                write_zsh_opt(&mut out, arg);
            }
            out.push_str(
                "        '1:command:->cmd' \\\n\
                 \x20       '*::arg:->args'\n\n\
                 \x20   case \"$state\" in\n\
                 \x20       cmd)\n\
                 \x20           local -a commands\n\
                 \x20           commands=(\n",
            );
            for sub in &subs {
                let desc = escape_zsh(&first_line_about(sub.get_about()));
                let _ = writeln!(out, "                '{}:{desc}'", sub.get_name());
            }
            out.push_str(
                "            )\n\
                 \x20           _describe -t commands 'command' commands\n\
                 \x20           ;;\n\
                 \x20       args)\n\
                 \x20           case \"$line[1]\" in\n",
            );
            for sub in &subs {
                let mut child_path = path.clone();
                child_path.push(sub.get_name().to_owned());
                let _ = writeln!(
                    out,
                    "                {}) {} ;;",
                    sub.get_name(),
                    zsh_fn_name(&child_path)
                );
            }
            out.push_str(
                "            esac\n\
                 \x20           ;;\n\
                 \x20   esac\n",
            );
        } else {
            let mut specs = Vec::new();
            for arg in &opts {
                specs.extend(zsh_opt_specs(arg));
            }
            for (idx, pos) in positionals.iter().enumerate() {
                let name = escape_zsh(pos.get_id().as_str());
                let vals = possible_value_names(pos);
                let is_multi = matches!(pos.get_action(), clap::ArgAction::Append)
                    || pos.get_num_args().is_some_and(|r| r.max_values() > 1);
                let pos_prefix = if is_multi {
                    "*".to_owned()
                } else {
                    (idx + 1).to_string()
                };
                if !vals.is_empty() {
                    specs.push(format!("'{pos_prefix}:{name}:({})'", vals.join(" ")));
                } else if is_path_arg(pos) {
                    specs.push(format!("'{pos_prefix}:{name}:_files'"));
                } else {
                    specs.push(format!("'{pos_prefix}:{name}:'"));
                }
            }
            if specs.is_empty() {
                out.push_str("    _arguments\n");
            } else {
                out.push_str("    _arguments \\\n");
                for (i, spec) in specs.iter().enumerate() {
                    let suffix = if i + 1 < specs.len() { " \\" } else { "" };
                    let _ = writeln!(out, "        {spec}{suffix}");
                }
            }
        }
        out.push_str("}\n\n");
    }

    let _ = writeln!(
        out,
        "if [ \"$funcstack[1]\" = \"_{bin}\" ]; then\n    _{bin} \"$@\"\nelse\n    compdef _{bin} {bin}\nfi"
    );
    out
}

fn is_path_arg(arg: &clap::Arg) -> bool {
    matches!(arg.get_id().as_str(), "out" | "path" | "output" | "targets")
}

fn zsh_opt_specs(arg: &clap::Arg) -> Vec<String> {
    let desc = escape_zsh(&first_line_about(arg.get_help()));
    let takes_val = arg.get_action().takes_values();
    let repeat = if matches!(arg.get_action(), clap::ArgAction::Append) {
        "*"
    } else {
        ""
    };
    let val_spec = if takes_val {
        let vals = possible_value_names(arg);
        if !vals.is_empty() {
            format!(":value:({})", vals.join(" "))
        } else if is_path_arg(arg) {
            ":value:_files".to_owned()
        } else {
            ":value:".to_owned()
        }
    } else {
        String::new()
    };
    let mut specs = Vec::new();
    if let Some(s) = arg.get_short() {
        specs.push(format!("'{repeat}-{s}[{desc}]{val_spec}'"));
    }
    if let Some(l) = arg.get_long() {
        let eq = if takes_val { "=" } else { "" };
        specs.push(format!("'{repeat}--{l}{eq}[{desc}]{val_spec}'"));
    }
    specs
}

fn write_zsh_opt(out: &mut String, arg: &clap::Arg) {
    for spec in zsh_opt_specs(arg) {
        let _ = writeln!(out, "        {spec} \\");
    }
}

fn escape_fish(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

fn generate_fish(root: &clap::Command) -> String {
    let bin = root.get_name();
    let helper = format!("__{}_using_subcommand", bin.replace('-', "_"));
    let mut out = String::new();
    let _ = writeln!(out, "# Fish completions for {bin}");
    let _ = writeln!(
        out,
        "function {helper}\n\
         \x20   set -l cmd (commandline -opc)\n\
         \x20   set -e cmd[1]\n\
         \x20   set -l subcmds\n\
         \x20   set -l seen_dd 0\n\
         \x20   for tok in $cmd\n\
         \x20       if test $seen_dd -eq 1\n\
         \x20           set -a subcmds $tok\n\
         \x20           continue\n\
         \x20       end\n\
         \x20       switch $tok\n\
         \x20           case '--'\n\
         \x20               set seen_dd 1\n\
         \x20           case '-*'\n\
         \x20               continue\n\
         \x20           case '*'\n\
         \x20               set -a subcmds $tok\n\
         \x20       end\n\
         \x20   end\n\
         \x20   set -l exact 0\n\
         \x20   set -l allow_dd 0\n\
         \x20   while test (count $argv) -gt 0\n\
         \x20       switch $argv[1]\n\
         \x20           case '--exact'\n\
         \x20               set exact 1\n\
         \x20               set -e argv[1]\n\
         \x20           case '--positional'\n\
         \x20               set allow_dd 1\n\
         \x20               set -e argv[1]\n\
         \x20           case '*'\n\
         \x20               break\n\
         \x20       end\n\
         \x20   end\n\
         \x20   if test $seen_dd -eq 1; and test $allow_dd -eq 0\n\
         \x20       return 1\n\
         \x20   end\n\
         \x20   set -l want (count $argv)\n\
         \x20   set -l got (count $subcmds)\n\
         \x20   if test $exact -eq 1\n\
         \x20       test $got -eq $want; or return 1\n\
         \x20   else\n\
         \x20       test $got -ge $want; or return 1\n\
         \x20   end\n\
         \x20   set -l i 1\n\
         \x20   while test $i -le $want\n\
         \x20       if test \"$subcmds[$i]\" != \"$argv[$i]\"\n\
         \x20           return 1\n\
         \x20       end\n\
         \x20       set i (math $i + 1)\n\
         \x20   end\n\
         \x20   return 0\n\
         end\n"
    );

    let root_cond = format!("{helper} --exact");

    // Global options
    for arg in visible_options(root) {
        write_fish_opt(&mut out, bin, &root_cond, arg);
    }

    // Top-level subcommands
    let top_subs = visible_subcommands(root);
    for sub in &top_subs {
        let desc = escape_fish(&first_line_about(sub.get_about()));
        let _ = writeln!(
            out,
            "complete -c {bin} -f -n '{root_cond}' -a '{}' -d '{desc}'",
            sub.get_name()
        );
    }

    // Subcommand options and nested subcommands
    for sub in &top_subs {
        let sub_name = sub.get_name();
        let children = visible_subcommands(sub);
        if children.is_empty() {
            let cond = format!("{helper} {sub_name}");
            for arg in visible_options(sub) {
                write_fish_opt(&mut out, bin, &cond, arg);
            }
            for pos in visible_positionals(sub) {
                let vals = possible_value_names(pos);
                if !vals.is_empty() {
                    let val_list = vals.join(" ");
                    let pos_cond = format!("{helper} --exact --positional {sub_name}");
                    let _ = writeln!(out, "complete -c {bin} -f -n '{pos_cond}' -a '{val_list}'");
                }
            }
        } else {
            let sub_cond = format!("{helper} --exact {sub_name}");
            for child in &children {
                let desc = escape_fish(&first_line_about(child.get_about()));
                let _ = writeln!(
                    out,
                    "complete -c {bin} -f -n '{sub_cond}' -a '{}' -d '{desc}'",
                    child.get_name()
                );
            }
            for child in &children {
                let child_cond = format!("{helper} {sub_name} {}", child.get_name());
                for arg in visible_options(child) {
                    write_fish_opt(&mut out, bin, &child_cond, arg);
                }
                for pos in visible_positionals(child) {
                    let vals = possible_value_names(pos);
                    if !vals.is_empty() {
                        let val_list = vals.join(" ");
                        let pos_cond = format!(
                            "{helper} --exact --positional {sub_name} {}",
                            child.get_name()
                        );
                        let _ =
                            writeln!(out, "complete -c {bin} -f -n '{pos_cond}' -a '{val_list}'");
                    }
                }
            }
        }
    }

    out
}

fn write_fish_opt(out: &mut String, bin: &str, cond: &str, arg: &clap::Arg) {
    let mut line = format!("complete -c {bin} -n '{cond}'");
    let vals = possible_value_names(arg);
    if !vals.is_empty() {
        line.push_str(" -f");
    }
    if let Some(s) = arg.get_short() {
        let _ = write!(line, " -s {s}");
    }
    if let Some(l) = arg.get_long() {
        let _ = write!(line, " -l {l}");
    }
    if arg.get_action().takes_values() {
        line.push_str(" -r");
    }
    if !vals.is_empty() {
        let _ = write!(line, " -a '{}'", vals.join(" "));
    }
    let desc = escape_fish(&first_line_about(arg.get_help()));
    if !desc.is_empty() {
        let _ = write!(line, " -d '{desc}'");
    }
    let _ = writeln!(out, "{line}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clap_command_debug_assert_passes() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_new_and_legacy_subcommands() {
        assert!(Cli::try_parse_from(["mend", "crashes", "-n", "10"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "mend",
                "crashes",
                "--program",
                "firefox",
                "--source",
                "coredump",
                "--grouped",
                "--json"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "mend", "groups", "list", "-n", "5", "--status", "muted", "--source", "wrapper",
                "--json"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["mend", "groups", "mute", "1"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "groups", "unmute", "1"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "groups", "resolve", "1"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "diagnoses", "1", "--json"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "mend",
                "tweak",
                "obsidian",
                "hide sidebar",
                "--name",
                "sidebar",
                "--verify",
                "true",
                "--file",
                "*.js",
                "--file",
                "*.css",
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "mend", "patch", "new", "pkg", "--verify", "true", "--file", "*.js"
            ])
            .is_ok()
        );
        assert!(Cli::try_parse_from(["mend", "patch", "list", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "patch", "verify", "--run-checks", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "patch", "remove", "pkg/fix"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "patch", "diff", "pkg/fix"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "patch", "edit", "pkg/fix", "--manual"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "patch", "export", "pkg/fix", "/tmp/out"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "patch", "import", "/tmp/in"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "reapply", "--dry-run"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "reapply", "--plan"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "reapply", "--plan", "--pkgs", "foo", "bar"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "reapply", "--record", "/run/rec.json"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "rebase", "pkg/fix", "--agent", "codex"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "doctor", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "gc", "--days", "7", "--dry-run", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "report", "1", "-o", "/tmp/bug.md"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "mcp"]).is_ok());
        assert!(Cli::try_parse_from(["mend", "completions", "bash"]).is_ok());
    }

    #[test]
    fn rejects_conflicting_flags() {
        // --manual conflicts with --agent on tweak, rebase, patch new, patch edit
        assert!(
            Cli::try_parse_from(["mend", "tweak", "pkg", "intent", "--manual", "--agent", "a"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["mend", "rebase", "pkg/fix", "--manual", "--agent", "a"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["mend", "patch", "new", "pkg", "--manual", "--agent", "a"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "mend", "patch", "edit", "pkg/fix", "--manual", "--agent", "a"
            ])
            .is_err()
        );

        // reapply --record conflicts with --pkgs, --stdin, --dry-run, --plan
        assert!(
            Cli::try_parse_from(["mend", "reapply", "--record", "/tmp/r", "--pkgs", "foo"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["mend", "reapply", "--record", "/tmp/r", "--stdin"]).is_err());
        assert!(
            Cli::try_parse_from(["mend", "reapply", "--record", "/tmp/r", "--dry-run"]).is_err()
        );
        assert!(Cli::try_parse_from(["mend", "reapply", "--record", "/tmp/r", "--plan"]).is_err());

        // reapply --plan conflicts with --record, --stdin, --dry-run (but allows --pkgs)
        assert!(Cli::try_parse_from(["mend", "reapply", "--plan", "--stdin"]).is_err());
        assert!(Cli::try_parse_from(["mend", "reapply", "--plan", "--dry-run"]).is_err());

        // debug --auto-fix conflicts with --no-launch and --fix
        assert!(Cli::try_parse_from(["mend", "debug", "1", "--auto-fix", "--no-launch"]).is_err());
        assert!(Cli::try_parse_from(["mend", "debug", "1", "--auto-fix", "--fix"]).is_err());
    }

    #[test]
    fn generates_completions_for_bash_zsh_and_fish() {
        let bash = generate_completions(Shell::Bash);
        assert!(bash.contains("_mend()"));
        assert!(bash.contains("complete -F _mend"));
        assert!(bash.contains("mend__patch__export"));
        assert!(bash.contains("coredump crashpad oom oomd gpu unit wrapper"));
        assert!(bash.contains("if [[ \"$cur\" == --*=* ]]; then"));
        assert!(bash.contains(
            "compgen -P \"$prefix\" -W \"coredump crashpad oom oomd gpu unit wrapper\" -- \"$val\""
        ));
        assert!(!bash.contains("privileged-apply"));
        assert!(!bash.contains("--plan"));
        assert!(!bash.contains("--record"));

        let zsh = generate_completions(Shell::Zsh);
        assert!(zsh.starts_with("#compdef mend\n"));
        assert!(zsh.contains("_mend_patch()"));
        assert!(zsh.contains("_mend_groups()"));
        assert!(!zsh.contains("privileged-apply"));
        assert!(!zsh.contains("--plan"));
        assert!(!zsh.contains("--record"));
        // Repeatable options get leading '*', long value options get '='.
        assert!(zsh.contains("'*--file="));
        assert!(zsh.contains("'*--env="));
        assert!(zsh.contains("'*--flag="));
        assert!(zsh.contains("'*--pkgs="));
        // Non-path value options use ':value:' instead of ':value:_files'.
        assert!(zsh.contains("'--days=[Remove crash artifacts"));
        assert!(!zsh.contains("--days=[Remove crash artifacts and unreferenced backups older than this many days]:value:_files"));
        assert!(zsh.contains("'--limit=[Maximum number of rows]:value:'"));
        assert!(zsh.contains("'--program=[Filter by exact program name]:value:'"));
        assert!(zsh.contains("'--agent=[]:value:'"));
        // Actual path-taking arguments use '_files'.
        assert!(zsh.contains("'--output=[Write report to file instead of stdout]:value:_files'"));
        assert!(zsh.contains("'2:out:_files'"));
        assert!(zsh.contains("'1:path:_files'"));
        assert!(zsh.contains("'*:targets:_files'"));

        let fish = generate_completions(Shell::Fish);
        assert!(fish.contains("function __mend_using_subcommand"));
        assert!(fish.contains("complete -c mend"));
        assert!(fish.contains("-n '__mend_using_subcommand --exact patch'"));
        assert!(fish.contains("-n '__mend_using_subcommand patch list' -l json"));
        assert!(fish.contains("-n '__mend_using_subcommand --exact groups'"));
        assert!(fish.contains(
            "-n '__mend_using_subcommand --exact --positional completions' -a 'bash zsh fish'"
        ));
        assert!(!fish.contains("__fish_seen_subcommand_from"));
        assert!(!fish.contains("privileged-apply"));
        assert!(!fish.contains(" -l plan"));
        assert!(!fish.contains(" -l record"));
    }
}
