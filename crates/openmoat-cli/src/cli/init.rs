//! Arguments for the native installer.

use std::path::PathBuf;

use clap::Args;
use openmoat_hosts::Host;

use super::{Format, parse_host};

#[derive(Debug, Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "five command-line flags, each of its own: clap reads them as bools"
)]
pub struct InitArgs {
    /// Hosts to install hooks for, without asking. Defaults to every supported host
    /// that is present, each confirmed at the terminal.
    #[arg(long, value_delimiter = ',', value_parser = parse_host())]
    pub hosts: Option<Vec<Host>>,

    /// Set up every agent found without asking (for scripts).
    #[arg(long, short = 'y')]
    pub yes: bool,

    /// Install this policy file as the person's policy in the same transaction
    /// that writes the hooks. A person at a terminal, or the control plane the
    /// release was built for (`OPENMOAT_INSTALLER_ANCHOR`); every other agent
    /// is refused.
    #[arg(long, value_name = "FILE")]
    pub policy: Option<PathBuf>,

    /// Anchored publication: plan the user settings on stdin, apply a plan
    /// digest, or recover an interrupted publication.
    #[cfg(target_os = "linux")]
    #[arg(long, value_name = "plan|SHA256|recover")]
    pub publication: Option<String>,

    /// Print what would change without writing anything.
    #[arg(long)]
    pub dry_run: bool,

    /// Install and pin the agents' hooks only: no agent sandbox, no MCP step
    /// (pinning or wrapping), no opt-in questions. Over a readable lock the
    /// other agents' pins stay as they are; without one, every installed hook
    /// is pinned, as a plain `init` does.
    #[arg(long, conflicts_with_all = ["mcp_proxy", "mcp_no_sandbox"])]
    pub hooks_only: bool,

    /// Output format: `text` (the default), or `json`: one document on stdout
    /// for scripts. `json` asks no question, so it needs `--hosts`, `--yes` or
    /// `--dry-run`.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    pub format: Format,

    /// Also print each file written and its hook entries, the backups and the
    /// files the lock pins.
    #[arg(long)]
    pub verbose: bool,

    /// Over drift: also accept a policy change that loosens the policy (each
    /// loosening is listed first), or one whose previous version is unknown.
    /// Still asked about, and still only from a terminal.
    #[arg(long)]
    pub accept_widening: bool,

    #[command(flatten)]
    pub managed: InitManagedArgs,

    #[command(flatten)]
    pub mcp: InitMcpArgs,
}

/// `init`'s managed hook flag (ADR-098).
#[derive(Debug, Args)]
pub struct InitManagedArgs {
    /// Also write OpenMoat's hook where an administrator's hooks live, for each
    /// agent set up that has such a place (its managed settings, policy or
    /// enterprise hooks), so a repository's settings cannot turn it off. A
    /// person at a terminal only. Where the file needs root, OpenMoat prints
    /// the command that installs it instead.
    #[arg(long)]
    pub managed: bool,
}

/// `init`'s MCP proxy flags.
#[derive(Debug, Args)]
pub struct InitMcpArgs {
    /// Also run every stdio MCP server in the agents' user configuration through
    /// `openmoat mcp proxy` (`openmoat mcp wrap`), which starts only an accepted
    /// definition, pins its tool descriptions and, wherever `openmoat run` can sandbox,
    /// starts it in that sandbox.
    #[arg(long)]
    pub mcp_proxy: bool,

    /// With --mcp-proxy: start the servers without `openmoat run`'s sandbox
    /// (`openmoat mcp wrap --no-sandbox`).
    #[arg(long, requires = "mcp_proxy")]
    pub mcp_no_sandbox: bool,

    /// Do not offer to run the agents' stdio MCP servers through `openmoat mcp
    /// proxy`, and leave them as they are. At a terminal `init` offers it by default;
    /// `openmoat mcp wrap` does it later.
    #[arg(long, conflicts_with = "mcp_proxy")]
    pub no_mcp_proxy: bool,
}

impl InitMcpArgs {
    /// The sandbox choice for `--mcp-proxy`: `None` is the default.
    pub fn sandbox(&self) -> Option<bool> {
        self.mcp_no_sandbox.then_some(false)
    }
}
