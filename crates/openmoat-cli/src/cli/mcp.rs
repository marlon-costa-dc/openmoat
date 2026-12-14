//! `moat mcp …` grammar.

use std::path::PathBuf;

use clap::{Args, Subcommand};

#[derive(Debug, Subcommand)]
pub enum McpCommand {
    /// Show what changed in the agents' MCP server definitions, and in the tools of
    /// servers run through `openmoat mcp proxy`, and ask before accepting it. Until then,
    /// the changed server's tool calls are refused. Refused unless run from an
    /// interactive terminal, and over a drifted lock.
    Accept(McpAcceptArgs),
    /// Run one stdio MCP server through OpenMoat (started by the agent from its
    /// configuration, not by people): start it only when its definition is the one a
    /// person accepted (otherwise answer the agent with an error and start nothing),
    /// pin each tool's whole definition (title,
    /// description, input and output schemas, annotations and every other field), hide a
    /// tool whose definition changed until `openmoat mcp accept`, and record every tool
    /// call in the audit log.
    Proxy(McpProxyArgs),
    /// Run one remote MCP server (Streamable HTTP, or the older HTTP+SSE) through OpenMoat
    /// (preview; started by the agent from its configuration, which `openmoat mcp wrap`
    /// writes, not by people): refuse a URL other than the pinned one, add the pinned
    /// token to each request so the agent never holds it (renewing a signed-in one),
    /// reach only addresses that are not local, private or link-local unless an allow
    /// rule names them, and check every message as `openmoat mcp proxy` does.
    #[command(after_help = "Example (in the agent's MCP configuration):\n  \
        openmoat mcp remote --server linear --url https://mcp.linear.app/mcp\n\
        Docs: docs/USAGE.md \"Remote MCP servers\"")]
    Remote(McpRemoteArgs),
    /// Name a remote MCP server for `openmoat mcp remote` (preview): pin its URL, sign in
    /// through its authorization server (OAuth with PKCE: you open the address OpenMoat
    /// prints) or type a token, and keep the token in OpenMoat's state directory, which
    /// agents cannot read. Asks first. Refused unless run from an interactive terminal,
    /// and over a drifted lock.
    #[command(after_help = "Example:\n  \
        openmoat mcp login linear --url https://mcp.linear.app/mcp\n  \
        openmoat mcp login ci --url https://mcp.example.com/mcp --token   # type an API key\n  \
        openmoat mcp login linear --url https://mcp.linear.app/mcp --forget   # undo\n\
        Docs: docs/USAGE.md \"Remote MCP servers\"")]
    Login(McpLoginArgs),
    /// Point stdio MCP servers in the agents' user configuration at `openmoat mcp proxy`,
    /// and remote ones at `openmoat mcp remote` (pinning their URLs), backing the files up
    /// first. Refused unless run from an interactive terminal.
    Wrap(McpWrapArgs),
    /// Point wrapped MCP servers back at their own command, or remote ones back at their
    /// URL as their entry was. Refused unless run from an interactive terminal.
    Unwrap(McpUnwrapArgs),
}

#[derive(Debug, Args)]
pub struct McpAcceptArgs {
    /// Only this server's changes. Defaults to every change found.
    pub server: Option<String>,
}

#[derive(Debug, Args)]
pub struct McpProxyArgs {
    /// The server's name in the agent's configuration.
    #[arg(long)]
    pub server: String,

    /// The agent whose configuration starts the server: only that agent's hook
    /// decisions let its calls through. `openmoat mcp wrap` writes it.
    #[arg(long, value_parser = super::parse_host())]
    pub host: Option<openmoat_hosts::Host>,

    /// Start the server under `openmoat run`: in a sandbox made from the policy, with
    /// network only through OpenMoat's proxy (macOS, Linux). Not inside `openmoat run`:
    /// sandboxes do not nest.
    #[arg(long)]
    pub sandbox: bool,

    /// With --sandbox: a file or directory the server may also write (`openmoat run --write`).
    #[arg(long = "write", value_name = "PATH", requires = "sandbox")]
    pub writes: Vec<PathBuf>,

    /// The server's command and arguments, after `--`.
    #[arg(required = true, last = true, value_name = "COMMAND")]
    pub command: Vec<std::ffi::OsString>,
}

#[derive(Debug, Args)]
pub struct McpRemoteArgs {
    /// The server's name in the agent's configuration, as `openmoat mcp login` named it.
    #[arg(long)]
    pub server: String,

    /// The agent whose configuration starts the server: only that agent's hook
    /// decisions let its calls through.
    #[arg(long, value_parser = super::parse_host())]
    pub host: Option<openmoat_hosts::Host>,

    /// The server's endpoint: `https://…`, or `http://127.0.0.1:<port>/…` for a server
    /// on this machine that an allow rule names. Must be the URL `openmoat mcp login` or
    /// `openmoat mcp wrap` pinned.
    #[arg(long)]
    pub url: String,
}

#[derive(Debug, Args)]
pub struct McpLoginArgs {
    /// The server's name, as the agent's configuration will give it to `openmoat mcp remote`.
    pub server: String,

    /// The server's Streamable HTTP endpoint (`https://mcp.example.com/mcp`).
    #[arg(long)]
    pub url: String,

    /// The server needs no token: pin the URL alone.
    #[arg(long, conflicts_with = "token")]
    pub no_token: bool,

    /// Type a token (an API key, or an access token you got yourself) instead of
    /// signing in through the server's authorization server.
    #[arg(long)]
    pub token: bool,

    /// The OAuth client id the authorization server issued you, for one that does
    /// not register clients itself.
    #[arg(long, value_name = "ID", conflicts_with_all = ["token", "no_token"])]
    pub client_id: Option<String>,

    /// The OAuth scope to ask for (space-separated), over the scopes the server's
    /// metadata names.
    #[arg(long, value_name = "SCOPES", conflicts_with_all = ["token", "no_token"])]
    pub scope: Option<String>,

    /// Remove the server's token and sign-in, and its pinned URL unless an agent's
    /// entry still starts the gateway for it.
    #[arg(long, conflicts_with_all = ["no_token", "token", "client_id", "scope"])]
    pub forget: bool,
}

#[derive(Debug, Args)]
pub struct McpWrapArgs {
    /// Servers to wrap, by name. Defaults to every stdio server found.
    pub servers: Vec<String>,

    /// Start each server under `openmoat run` (`openmoat mcp proxy --sandbox`). The
    /// default wherever `openmoat run` can sandbox; also switches an already wrapped
    /// server to it.
    #[arg(long)]
    pub sandbox: bool,

    /// Start each server without `openmoat run`'s sandbox, with your permissions; also
    /// switches an already wrapped server to it. Without either flag, a wrapped server
    /// keeps its choice.
    #[arg(long, conflicts_with = "sandbox")]
    pub no_sandbox: bool,

    /// Print what would change without writing anything.
    #[arg(long)]
    pub dry_run: bool,
}

impl McpWrapArgs {
    /// The sandbox choice the flags make: `None` when neither is given.
    pub fn sandbox_choice(&self) -> Option<bool> {
        match (self.sandbox, self.no_sandbox) {
            (true, _) => Some(true),
            (_, true) => Some(false),
            _ => None,
        }
    }
}

#[derive(Debug, Args)]
pub struct McpUnwrapArgs {
    /// Servers to unwrap, by name. Defaults to every wrapped server.
    pub servers: Vec<String>,
}
