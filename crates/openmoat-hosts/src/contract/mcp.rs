//! Where a host reads its MCP server definitions, how it lays them out, and
//! how it names their tools. The CLI finds and reads the files and keeps the
//! pins; what is here is pure.

use std::fmt::Debug;

use serde_json::{Map, Value};

/// Where a host reads its MCP server definitions. A file that does not exist
/// lists no servers.
#[derive(Debug)]
#[non_exhaustive]
pub struct McpSpec {
    /// The user-level file, in or beside the host's configuration.
    pub user_file: McpFile,
    /// How that file lays out its servers.
    pub user_reader: &'static dyn McpReader,
    /// A project's files, relative to the working directory and each
    /// directory above it up to the project root, and their layout; empty
    /// when the host documents none.
    pub project_files: &'static [(&'static str, &'static dyn McpReader)],
    /// How the host names a server's tools in its hook payloads.
    pub tool_names: &'static dyn McpNames,
    /// The keys of a `tools/call`'s `_meta` in which the host names the hook
    /// session and the call it sent the call for; `None` for a host that sends
    /// none OpenMoat knows of (ADR-107).
    pub call_ids: Option<McpCallIds>,
    /// Which settings make the host start a project's servers without asking
    /// the person first; `None` for a host OpenMoat knows no such setting of.
    pub auto_start: Option<&'static dyn McpAutoStart>,
    /// How the user-level file writes a remote server, so `openmoat mcp wrap`
    /// can start OpenMoat's gateway in its place (ADR-137); `None` for a host
    /// whose file has no remote entries OpenMoat knows of.
    pub remote: Option<super::McpRemoteForm>,
}

/// Where in a `tools/call`'s `_meta` a host names the hook session and the
/// call ([`McpSpec::call_ids`]): their values are the hook payload's session
/// id and tool call id for the same call. When either key is there, `openmoat
/// mcp proxy` takes only the hook decision with both, exactly (ADR-107).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpCallIds {
    /// The key whose value is the hook's session id (Codex's `threadId`).
    pub session: &'static str,
    /// The key whose value is the hook's tool call id (Codex's `callId`).
    pub call: &'static str,
}

/// An MCP server the host provides itself, which no MCP configuration file
/// defines ([`crate::HostSpec::builtin_mcp`]), and its tools whose result is
/// the server's own bookkeeping, not content an attacker writes: their
/// results do not taint the session (ADR-057), and are still read for
/// injected input. The core's built-in list is generated from these
/// (`tests/protect.rs`); a server a configuration or a pin defines under the
/// same name is another program, and the list does not apply to it
/// (ADR-069).
#[derive(Debug)]
#[non_exhaustive]
pub struct BuiltinMcp {
    /// The server's name, as its tools carry it (`mcp__<server>__<tool>`).
    pub server: &'static str,
    /// The comment above its tools in the generated list, one line per
    /// `\n`-separated line.
    pub why: &'static str,
    /// Its tools whose result is metadata, by their own names (`<tool>`).
    pub metadata_tools: &'static [&'static str],
}

/// The settings that make a host start servers a project's own MCP files
/// define as soon as a session opens the project, without asking the person.
/// A started server has run its command before any tool call reaches a hook.
pub trait McpAutoStart: Sync + Debug {
    /// What a settings file whose top-level object is `root` (the person's
    /// own, or a project's) says about starting a project's servers.
    fn settings(&self, root: &Map<String, Value>) -> Vec<AutoStart>;

    /// The object of `doc`, the host's user-level MCP file parsed as JSON,
    /// that holds the host's settings for the project in directory `dir`;
    /// `None` when the file keeps none for it.
    fn project_entry<'a>(&self, doc: &'a Value, dir: &str) -> Option<&'a Map<String, Value>> {
        let _ = (doc, dir);
        None
    }
}

/// One setting about starting a project's MCP servers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AutoStart {
    /// Every server of the project's files starts; setting `key` says so.
    All {
        /// The setting.
        key: &'static str,
    },
    /// Server `name` starts; setting `key` lists it.
    Named {
        /// The setting.
        key: &'static str,
        /// The server's name.
        name: String,
    },
    /// Server `name` does not start, whatever else says so; setting `key`
    /// lists it.
    Off {
        /// The setting.
        key: &'static str,
        /// The server's name.
        name: String,
    },
}

/// Where a host's user-level MCP server file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpFile {
    /// The file the hook goes into, wherever the host's configuration puts it.
    HookFile,
    /// The file of this name beside the hook file.
    BesideHookFile(&'static str),
    /// The file of this name in the configuration directory, whose hook file
    /// is in a subdirectory of it (GitHub Copilot CLI's `mcp-config.json`
    /// beside `hooks/`, pi's `mcp.json` beside `extensions/`).
    InConfigDir(&'static str),
    /// Each file of these names in the configuration directory, all of which
    /// the host reads and merges (OpenCode's `config.json`, `opencode.json`
    /// and `opencode.jsonc`).
    EachInConfigDir(&'static [&'static str]),
    /// The file of this name in the home directory while the configuration
    /// directory is the default `~/<dir_name>`, inside the configuration
    /// directory otherwise (Claude Code's `~/.claude.json`).
    BesideDefaultDir(&'static str),
}

/// The syntax of a file of MCP servers. The CLI parses each into JSON (and
/// writes each back but YAML), so TOML, YAML and JSON definitions pin alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpSyntax {
    /// JSON; an empty file lists no servers.
    Json,
    /// TOML, read as JSON.
    Toml,
    /// JSON5 (OpenClaw), written back as JSON; an empty file lists no servers.
    /// Also JSON with comments and trailing commas (OpenCode's JSONC), which
    /// JSON5 reads.
    Json5,
    /// YAML (Hermes Agent), read with OpenMoat's strict YAML; an empty file
    /// lists no servers. `moat mcp wrap` does not rewrite it.
    Yaml,
}

/// One server definition as a file lays it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpServer {
    /// The JSON pointer of the entry inside the file (`/mcpServers/github`).
    pub pointer: String,
    /// The server's name, as the file spells it.
    pub name: String,
    /// The definition.
    pub entry: Value,
}

/// How a file lays out its MCP servers: the server list OpenMoat pins.
pub trait McpReader: Sync + Debug {
    /// The file's syntax.
    fn syntax(&self) -> McpSyntax;
    /// The servers `doc`, the file parsed as JSON, defines; `Err` with the
    /// reason when the file hides servers OpenMoat cannot see.
    fn servers(&self, doc: &Value) -> Result<Vec<McpServer>, String>;
    /// How a definition in this file names the program it starts.
    fn command_form(&self) -> McpCommandForm {
        McpCommandForm::CommandArgs
    }
    /// Whether the host runs definition `entry` inside its own process (goose's
    /// `builtin` and `platform` extensions): no server process starts for it,
    /// so there is nothing for `openmoat mcp wrap` to put behind the proxy,
    /// and only the hook checks its tools.
    fn runs_in_host(&self, entry: &Value) -> bool {
        let _ = entry;
        false
    }
}

/// How a host's MCP server definition names the program it starts, which is
/// what `openmoat mcp wrap` reads and rewrites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpCommandForm {
    /// A `command` string and an `args` list; `type`, when there is one, is
    /// `stdio` or `local`.
    CommandArgs,
    /// One `command` list, the program first, with `type: local` (OpenCode).
    CommandList,
    /// A `cmd` string and an `args` list, with `type: stdio` (goose).
    CmdArgs,
}

impl McpCommandForm {
    /// The key of the map of environment variables a definition in this form
    /// gives its server: OpenCode's `environment`, goose's `envs`, `env`
    /// everywhere else.
    #[must_use]
    pub const fn env_key(self) -> &'static str {
        match self {
            Self::CommandArgs => "env",
            Self::CommandList => "environment",
            Self::CmdArgs => "envs",
        }
    }
}

/// How a host names an MCP server's tools in the hook payload, so a tool call
/// can be traced to the server definition it came from. Every host's names
/// also match `mcp__<server>__…` (the CLI checks that first): matching too
/// much only holds back another server's tools while one is unaccepted.
pub trait McpNames: Sync + Debug {
    /// Whether `tool` is one of server `server`'s tools beyond the
    /// `mcp__<server>__…` forms.
    fn tool_of(&self, tool: &str, server: &str) -> bool;
}

/// `{"mcpServers": {"<name>": {...}}}` in JSON: `.mcp.json`, Cursor's
/// `mcp.json`, Gemini CLI's `settings.json`.
#[derive(Debug)]
pub(crate) struct McpServersJson;

impl McpReader for McpServersJson {
    fn syntax(&self) -> McpSyntax {
        McpSyntax::Json
    }

    fn servers(&self, doc: &Value) -> Result<Vec<McpServer>, String> {
        Ok(servers_at(doc, "mcpServers", "/mcpServers"))
    }
}

/// `mcp__<server>__<tool>`, the server's name as written or with every
/// character but letters, digits, `_` and `-` as `_` (Claude Code), which the
/// CLI's own check covers.
#[derive(Debug)]
pub(crate) struct Prefixed;

impl McpNames for Prefixed {
    fn tool_of(&self, _tool: &str, _server: &str) -> bool {
        false
    }
}

/// `mcp_<server>_<tool>`, one underscore on each side of the server's name
/// (Antigravity CLI's eager tools, Crush's `tools/mcp-tools.go`): told only
/// by the server's prefix, so the name can match too much only by holding
/// back another server's tools while one is unaccepted.
#[derive(Debug)]
pub(crate) struct SinglePrefixed;

impl McpNames for SinglePrefixed {
    fn tool_of(&self, tool: &str, server: &str) -> bool {
        tool.starts_with(&format!("mcp_{server}_"))
    }
}

/// The servers in the object at `key` of `value`, their pointers under `at`.
pub(crate) fn servers_at(value: &Value, key: &str, at: &str) -> Vec<McpServer> {
    value
        .get(key)
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(Map::iter)
        .map(|(name, entry)| server(format!("{at}/{}", escape(name)), name, entry))
        .collect()
}

/// A server at `pointer`.
pub(crate) fn server(pointer: String, name: &str, entry: &Value) -> McpServer {
    McpServer {
        pointer,
        name: name.to_owned(),
        entry: entry.clone(),
    }
}

/// A JSON pointer token (RFC 6901): `~` and `/` escaped.
#[must_use]
pub fn escape(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// `name` with every character but ASCII letters, digits and those `keep`
/// allows as `with`.
pub(crate) fn spelled(name: &str, keep: impl Fn(char) -> bool, with: char) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || keep(c) {
                c
            } else {
                with
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{McpNames, SinglePrefixed};

    #[test]
    fn single_prefixed_names_are_told_by_the_server_prefix() {
        assert!(SinglePrefixed.tool_of("mcp_github_issues", "github"));
        assert!(!SinglePrefixed.tool_of("mcp_github_issues", "git"));
        assert!(!SinglePrefixed.tool_of("view_file", "github"));
    }
}
