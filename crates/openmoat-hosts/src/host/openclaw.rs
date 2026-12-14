//! OpenClaw: the `before_tool_call` plugin hook.
//!
//! OpenClaw has no command hook; a plugin's `before_tool_call` handler sees each
//! tool call before it runs (<https://docs.openclaw.ai/plugins/hooks/tool-policy>).
//! OpenMoat's plugin (`host/openclaw/integration/openmoat.mjs`) runs
//! `moat guard --host openclaw` with this JSON on stdin:
//! `hook_event_name` (`before_tool_call`), OpenClaw's own `toolName`, `params`,
//! `toolCallId`, `runId`, `toolKind`, `sessionId`, `sessionKey` and `agentId`,
//! and four fields the plugin adds: `cwd` (the agent's workspace, where
//! OpenClaw resolves relative paths), `configPath` (the `openclaw.json` the
//! Gateway reads), `stateDir` (its state directory) and `platform` (Node's
//! `process.platform`).
//!
//! Output: nothing for `defer`, else `{"decision": "allow" | "ask" | "deny",
//! "reason"}`. The plugin returns no decision for `allow`, `requireApproval`
//! for `"ask"`, OpenMoat's `review` (OpenClaw asks the person and blocks when no
//! one can answer), and `block` for `deny`; anything else it cannot read blocks
//! the call.
//!
//! OpenClaw runs the handlers in priority order and gives each the call as it
//! came; the `params` the last handler returns run (`runBeforeToolCall` in
//! `src/plugins/hooks.ts`). The plugin decides at the highest priority and, at
//! the lowest, returns the parameters it decided on, so a change another
//! plugin returned in between is undone (ADR-041).

use openmoat_core::{Action, Decision, Verdict};
use serde::Deserialize;
use serde_json::Value;

use crate::bench::{Answer, Call as BenchCall, Exit, Place};
use crate::contract::{
    Reviews, ExtraFile, GUARD_BUDGET_S, Heartbeat, HookLayout, HookSpec, HostAdapter, HostSpec,
    InstallSpec, Location, McpFile, McpSpec, wrong_event,
};
use crate::wire::owned_file::{OwnedFile, Syntax};
use crate::{HookEvent, HookRequest, Host, HostError};

/// OpenMoat's plugin, which `moat init` writes to
/// `<state dir>/openmoat/openmoat.mjs` with the binary's path filled in.
static PLUGIN: OwnedFile = OwnedFile {
    name: "OpenClaw plugin",
    source: include_str!("openclaw/integration/openmoat.mjs"),
    first_line: "// OpenMoat for OpenClaw.",
    syntax: Syntax::JavaScript,
};

/// Seconds OpenClaw waits for OpenMoat's `before_tool_call` handler
/// before it blocks the call (`plugins.entries.openmoat.hooks.timeouts`; its
/// own default is 15 s). OpenClaw asks the person after the handler returns,
/// so this only has to outlast the plugin's wait for `moat guard` (45 s,
/// `host/openclaw/integration/openmoat.mjs`), which outlasts
/// [`GUARD_BUDGET_S`].
const HOOK_TIMEOUT_S: u64 = 60;
const _: () = assert!(GUARD_BUDGET_S < HOOK_TIMEOUT_S);

/// OpenClaw runs `before_tool_call` for every tool, and blocks the call when
/// the handler throws or times out
/// (<https://docs.openclaw.ai/plugins/hooks/reference>, "Fail closed").
const HOOKS: &[HookSpec] = &[HookSpec::new(EVENT, "", HOOK_TIMEOUT_S, false)];

/// The variable that moves OpenClaw's state directory.
pub const STATE_DIR_VARIABLE: &str = "OPENCLAW_STATE_DIR";
/// OpenClaw's state directory's name in the home directory.
pub const STATE_DIR_NAME: &str = ".openclaw";
/// OpenClaw's configuration file's name in its state directory.
pub const CONFIG_FILE: &str = "openclaw.json";
/// The plugin's id: the file name of OpenMoat's standalone plugin.
pub const PLUGIN_ID: &str = "openmoat";

mod hook_off;
mod advisories;
mod bench;
mod doc;
mod plugin;
mod location;
mod mcp;
mod plugin_config;
mod protect;
mod tools;
mod weekly;

/// OpenClaw puts a `review` to the person itself (`requireApproval`).
pub(crate) static SPEC: HostSpec = HostSpec {
    id: "openclaw",
    display_name: "OpenClaw",
    reviews: Reviews {
        on_pre_tool_use: None,
        on_no_prompt: None,
        defer_is_review_on_no_prompt: false,
        // OpenClaw puts `requireApproval` to the person and blocks when no
        // one can answer (`HOST.md`, "Reviews"), so a review never runs unseen.
        modes: crate::Modes {
            payload: None,
            not_shown: "the approval settings of OpenClaw's own tools: a call OpenMoat defers \
                        runs as those settings say",
            sources: &["https://docs.openclaw.ai/plugins/hooks/tool-policy"],
            refusal: None,
        },
        ..Reviews::BASE
    },
    on_hook_failure: "blocks the call when OpenMoat's plugin throws or times out (OpenClaw's \
         `before_tool_call` fails closed), and the plugin blocks when `openmoat` is missing, \
         crashes or does not answer; runs the call unchecked when the Gateway does not \
         load the plugin (a load error leaves the plugin `status: \"error\"` and the \
         Gateway running)",
    // `before_tool_call` fails closed (hook reference), and OpenMoat's plugin
    // blocks when `openmoat` is missing, crashes or does not answer in 45 s.
    hook_failure: crate::HookFailure {
        fails: crate::FailureOutcome::Blocks,
        times_out: crate::FailureOutcome::Blocks,
        timeout_s: Some(45),
        turned_off_by: "a Gateway that does not load the plugin (disabled in `openclaw.json`, \
                        or a load error, which leaves the Gateway running)",
        sources: &["https://docs.openclaw.ai/plugins/hooks/reference"],
    },
    gaps: "no OS sandbox from OpenMoat; parameters another plugin changes are undone, \
         except where that plugin also asks for approval (OpenClaw then keeps the \
         parameters the person approved) or runs after OpenMoat's last handler, at the \
         same lowest priority or a lower one (`-Infinity`); OpenClaw's process input is not checked; calls run \
         unchecked if the Gateway does not load the plugin (`openmoat status` and \
         `doctor` say when it has not reported loading since it or OpenClaw changed); a \
         failed or slow hook blocks the call",
    // The state directory, which holds `openclaw.json` unless
    // `OPENCLAW_CONFIG_PATH` puts it elsewhere
    // (<https://docs.openclaw.ai/help/environment>).
    install: Some(InstallSpec {
        dir_variable: STATE_DIR_VARIABLE,
        dir_name: STATE_DIR_NAME,
        config_file: CONFIG_FILE,
        hooks: HOOKS,
        hook_file: HookLayout::Plugin(&plugin_config::OpenClawConfig),
        location: Location::Custom(&location::LOCATE),
        pinned_form: Some(location::pinned_form),
        // OpenMoat's plugin, which OpenClaw loads from `plugins.load.paths`.
        extra_files: &[ExtraFile::InConfigDir(plugin_config::PLUGIN_PATH)],
        // The Gateway loads its plugins when it starts and keeps running when
        // one fails (`status: "error"`, `src/plugins/loader-records.ts`;
        // `throwOnLoadError` only for a reload, `src/gateway/server-plugins.ts`).
        // Since 2026.8.1 an agent's sessions and transcripts are in its SQLite
        // database (`agents/<agent>/agent/openclaw-agent.sqlite`,
        // `src/config/sessions/session-sqlite-target-paths.ts`), which sign-in
        // commands that load no plugin write too, so no activity tells a run
        // that should have loaded it.
        heartbeat: Some(Heartbeat {
            program: "openclaw",
            activity: &[],
        }),
        ..InstallSpec::BASE
    }),
    // <https://docs.openclaw.ai/tools/mcp>: "Server definitions live under
    // `mcp.servers`"; the documentation names no project file of them.
    mcp: Some(McpSpec {
        user_file: McpFile::HookFile,
        user_reader: &mcp::OpenClawJson,
        project_files: &[],
        tool_names: &mcp::OpenClawNames,
        call_ids: None,
        auto_start: None,
        // A `url` is the older SSE transport unless `transport:
        // streamable-http`; `headers`, `auth`, the TLS settings and timeouts
        // are read for remote servers only.
        remote: Some(crate::contract::McpRemoteForm {
            url_keys: &[("url", crate::contract::McpTransport::Sse)],
            kind_key: "transport",
            kinds: &[
                ("streamable-http", crate::contract::McpTransport::StreamableHttp),
                ("sse", crate::contract::McpTransport::Sse),
            ],
            kind_required: false,
            remote_keys: &[
                "headers",
                "auth",
                "sslVerify",
                "clientCert",
                "clientKey",
                "connectionTimeoutMs",
                "requestTimeoutMs",
                "supportsParallelToolCalls",
            ],
            stdio_kind: None,
            source: "https://docs.openclaw.ai/cli/mcp/transports",
        }),
    }),
    protect: protect::PROTECT,
    process: protect::PROCESS,
    advisories: advisories::ADVISORIES,
    docs: doc::DOCS,
    // Exec takes `$SHELL` from the gateway's environment; the hook is a plugin
    // in the gateway's own process (ADR-075).
    tool_token: crate::ToolToken::Wrapper {
        vars: &["SHELL"],
        on_path: false,
    },
    // The state directory holds the configuration, the agents' databases and
    // the default workspace (`~/.openclaw/workspace`,
    // <https://docs.openclaw.ai/help/environment>); `openclaw gateway` runs
    // the Gateway in the foreground (<https://docs.openclaw.ai/gateway>), where
    // its tools run. The other `openclaw` commands are the Gateway's clients,
    // which a sandbox that reaches only the proxy would cut off from it: a
    // sandboxed-start shim starts `openclaw gateway` alone in `openmoat run`.
    run: crate::RunFacts::Known {
        program: "openclaw",
        args: &["gateway"],
        writes: &[crate::RunWrite::ConfigDir],
    },
    // <https://docs.openclaw.ai/gateway>: the port is "`--port` →
    // `OPENCLAW_GATEWAY_PORT` → `gateway.port` → named-profile default →
    // `18789`", and the default bind mode is `loopback`. The browser tool's
    // control service listens on a port of its own derived from it
    // (<https://docs.openclaw.ai/gateway/config-browser-ui-desktop>), which is
    // not granted: the browser tool does not start inside `openmoat run`.
    run_listen: Some(crate::RunListen {
        what: "its Gateway",
        default_port: 18789,
        variable: "OPENCLAW_GATEWAY_PORT",
        key: &["gateway", "port"],
        moved_by: "OPENCLAW_PROFILE",
    }),
    run_env: &[
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "OPENROUTER_API_KEY",
        "GROQ_API_KEY",
        "MISTRAL_API_KEY",
        "XAI_API_KEY",
        "DEEPSEEK_API_KEY",
        "OLLAMA_API_KEY",
        "OPENCLAW_HOME",
        "OPENCLAW_CONFIG_PATH",
        "OPENCLAW_WORKSPACE_DIR",
        "OPENCLAW_PROFILE",
        "OPENCLAW_GATEWAY_PORT",
    ],
    weekly: weekly::WEEKLY,
    hook_off: hook_off::HOOK_OFF,
    plugin: crate::contract::Plugin::Package(&plugin::SPEC),
    // "npm packages install into per-plugin projects under
    // `~/.openclaw/npm/projects/<encoded-package>`", "git packages clone
    // under `~/.openclaw/git`", and the Gateway loads each installed
    // plugin's entry point at start. OpenMoat's own standalone plugin is
    // `openmoat/`, which the lock pins (ADR-138).
    ledger: crate::Ledger {
        code_dirs: &[
            crate::CodeDir::new(
                &["npm", "projects"],
                "npm plugin (code the Gateway loads)",
                "https://docs.openclaw.ai/plugins/dependency-resolution",
            ),
            crate::CodeDir::new(
                &["git"],
                "git plugin (code the Gateway loads)",
                "https://docs.openclaw.ai/plugins/dependency-resolution",
            ),
        ],
        ..crate::Ledger::BASE
    },
    ..HostSpec::BASE
};

pub(crate) const EVENT: &str = "before_tool_call";

/// What OpenMoat's plugin sends from `before_tool_call`.
pub(crate) struct Adapter;

pub(crate) static ADAPTER: Adapter = Adapter;

impl HostAdapter for Adapter {
    fn spec(&self) -> &'static HostSpec {
        &SPEC
    }

    fn parse(
        &self,
        host: Host,
        event: Option<&str>,
        payload: &str,
    ) -> Result<HookRequest, HostError> {
        match event {
            Some(EVENT) => parse(host, payload),
            other => Err(wrong_event(other)),
        }
    }

    fn render(&self, _event: &HookEvent, decision: &Decision) -> String {
        render(decision)
    }

    fn bench_payload(&self, call: &BenchCall, at: &Place<'_>) -> Option<String> {
        Some(bench::payload(call, at))
    }

    fn read_reply(&self, _call: &BenchCall, exit: &Exit<'_>) -> Answer {
        bench::read_reply(exit)
    }

    fn seen(&self, _call: &BenchCall, verdict: Verdict) -> Answer {
        bench::seen(verdict)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Payload {
    tool_name: String,
    #[serde(default)]
    params: Value,
    #[serde(default)]
    tool_call_id: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    session_key: Option<String>,
    #[serde(default)]
    tool_kind: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    config_path: Option<String>,
    #[serde(default)]
    state_dir: Option<String>,
    #[serde(default)]
    platform: Option<String>,
}

/// What [`tools::map`] needs to know about one call besides its name and params.
pub(super) struct Call<'a> {
    pub tool: &'a str,
    pub params: &'a Value,
    pub tool_kind: Option<&'a str>,
    pub cwd: Option<&'a str>,
    pub config_path: Option<&'a str>,
    pub state_dir: Option<&'a str>,
    pub windows: bool,
}

pub(crate) fn parse(host: Host, payload: &str) -> Result<HookRequest, HostError> {
    let p: Payload = serde_json::from_str(payload)?;
    if p.tool_name.is_empty() {
        return Err(HostError::MissingField {
            tool: EVENT.to_owned(),
            field: "toolName",
        });
    }
    let cwd = p.cwd.filter(|c| !c.is_empty());
    let call = Call {
        tool: &p.tool_name,
        params: &p.params,
        tool_kind: p.tool_kind.as_deref(),
        cwd: cwd.as_deref(),
        config_path: p.config_path.as_deref().filter(|c| !c.is_empty()),
        state_dir: p.state_dir.as_deref().filter(|c| !c.is_empty()),
        windows: p.platform.as_deref() == Some("win32"),
    };
    let action = tools::map(&call)?;
    // `write` replaces the whole file with `content`.
    let content = match (p.tool_name.as_str(), &action) {
        ("write", Some(Action::FsWrite { .. })) => p
            .params
            .get("content")
            .and_then(Value::as_str)
            .map(str::to_owned),
        _ => None,
    };
    let mcp_arguments = crate::wire::mcp_call::hook_arguments(action.as_ref(), &p.params);
    Ok(HookRequest {
        host,
        session_id: crate::session_or_unknown(p.session_id.or(p.session_key)),
        call_id: p.tool_call_id,
        cwd,
        tool: p.tool_name,
        action,
        content,
        edits: Vec::new(),
        patch: None,
        mcp_arguments,
        input: Some(crate::wire::canonical(&p.params)),
        sandboxed: false,
        unattended: false,
        event: HookEvent::PreToolUse,
    })
}

pub(crate) fn render(decision: &Decision) -> String {
    // `defer` (ADR-025): no decision, so OpenClaw's own checks (exec approvals,
    // tool policy) decide, as without OpenMoat.
    if decision.verdict == Verdict::Defer {
        return String::new();
    }
    serde_json::json!({
        // OpenMoat's `review` is sent as the host's "ask" (`host_verdict`).
        "decision": crate::wire::host_verdict(decision.verdict),
        "reason": crate::reason_line(decision),
    })
    .to_string()
}

#[cfg(test)]
mod tests;
