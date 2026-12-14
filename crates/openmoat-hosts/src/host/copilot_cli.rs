//! GitHub Copilot CLI (`copilot`, npm `@github/copilot`): its `preToolUse`
//! command hook, in the camelCase format, and `postToolUse` for what a call
//! returned ([`post_tool_use`]).
//!
//! Hooks: <https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-hooks-reference>
//! and <https://docs.github.com/en/copilot/reference/hooks-configuration>, checked
//! against `@github/copilot` 1.0.101 (its `changelog.json`, the SDK's
//! `types.d.ts` and the runtime's own messages), 2026-10-20.
//!
//! Input is JSON on stdin: `sessionId`, `timestamp`, `cwd`, `toolName` and
//! `toolArgs`, which the CLI sends as a JSON string (an object is read too).
//! Output is `{"permissionDecision": "allow" | "deny" | "ask",
//! "permissionDecisionReason"}`; empty output leaves the call to Copilot's own
//! permission flow, and exit 2 denies whatever stdout says. Any other non-zero
//! exit denies too ("hook errored", since 1.0.57), but a hook that outlives its
//! `timeoutSec` is killed and the call goes on: timeouts fail open for every
//! event. `"ask"` (OpenMoat's `review`) prompts in an interactive session;
//! autopilot and the cloud agent turn it into a deny.
//!
//! The user hook files are every `*.json` in `~/.copilot/hooks/` (or
//! `$COPILOT_HOME/hooks/`), so OpenMoat's entry lives in a file of its own.

use openmoat_core::{Decision, Verdict};
use serde::Deserialize;
use serde_json::Value;

use crate::bench::{Answer, Call, Exit, Place};
use crate::contract::{
    Reviews, CONFIG_HOOK_TIMEOUT_S, HookDir, HookLayout, HookSpec, HostAdapter, HostSpec, InstallSpec, McpFile, 
    McpSpec, McpServersJson, ProjectSettingsSpec, TOOL_HOOK_TIMEOUT_S, wrong_event,
};
use crate::{HookEvent, HookRequest, Host, HostError};

mod hook_off;
mod advisories;
mod bench;
mod doc;
mod plugin;
pub(crate) mod hook_file;
mod mcp;
mod post_tool_use;
mod protect;
mod tools;
mod weekly;

/// The event name in camel case, whose payload has camel-case fields.
/// `PreToolUse` sends Claude Code's field and tool names instead, which this
/// adapter does not read.
pub(crate) const EVENT: &str = "preToolUse";

/// One entry for every tool: the hook payload does not mark MCP tools, so a
/// matcher could not list them. 600 s is far above the guard's own budget, so
/// a slow guard denies before Copilot's fail-open timeout is reached.
/// `postToolUse` reports what a call returned (ADR-063), for every tool for
/// the same reason; the guard keeps fingerprints only of output from outside
/// (`CompiledPolicy::output_source`). It runs after the call and has nothing
/// to block. The camelCase payloads name no event, so each entry names its
/// own (`guard --event <event>`): the entry, never the payload, says whether
/// a payload is a call to decide.
const HOOKS: &[HookSpec] = &[
    HookSpec::new(EVENT, "", TOOL_HOOK_TIMEOUT_S, false).naming_event(),
    HookSpec::new(post_tool_use::EVENT, "", CONFIG_HOOK_TIMEOUT_S, false).naming_event(),
];

pub(crate) static SPEC: HostSpec = HostSpec {
    id: "copilot-cli",
    display_name: "GitHub Copilot CLI",
    reviews: Reviews {
        on_pre_tool_use: None,
        on_no_prompt: Some(
            "GitHub Copilot CLI runs with every permission allowed (`COPILOT_ALLOW_ALL`)",
        ),
        defer_is_review_on_no_prompt: false,
        // `COPILOT_ALLOW_ALL=true` gives the run every permission, as
        // `--allow-all` does (programmatic reference); the hook's process
        // inherits it from the CLI. The payload names no mode.
        unseen: Some(crate::Unseen {
            env: &["COPILOT_ALLOW_ALL"],
            env_values: &[],
            file: None,
            config: None,
        }),
        modes: crate::Modes {
            payload: None,
            not_shown: "`--allow-all-tools`, `--allow-all` (`--yolo`) and the in-session \
                        `/allow-all` (`/yolo`, `/permissions allow-all`): a call OpenMoat \
                        defers runs unasked, and whether Copilot still asks about a review \
                        there is not documented; autopilot denies a review itself",
            sources: &[
                "https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-hooks-reference",
                "https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-programmatic-reference",
                "https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference",
            ],
            refusal: None,
        },
        ..Reviews::BASE
    },
    on_hook_failure: "blocks the call when the hook cannot start, crashes or exits non-zero; \
         a slow hook is denied by the guard itself after 30 s, before the `timeoutSec` of \
         600 s `openmoat init` writes (ADR-120); runs the call when the guard cannot answer \
         at all before that limit (stopped, or killed with the hook command) or the hook's \
         file is gone",
    // "a crash or non-zero exit (including exit 2) denies the tool call";
    // "Command hook timeouts are always fail-open, even for preToolUse". The
    // guard's own deny at its deadline comes first (ADR-120).
    hook_failure: crate::HookFailure {
        fails: crate::FailureOutcome::Blocks,
        times_out: crate::FailureOutcome::GuardDenies(crate::Unanswered::Runs),
        timeout_s: Some(600),
        turned_off_by: "`disableAllHooks: true` in a hook file or in a repository's \
                        `settings.json`, or deleting the hook file",
        sources: &[
            "https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-hooks-reference",
        ],
    },
    gaps: "a hook that cannot answer at all before its time limit (its process stopped) lets \
         the call run; `disableAllHooks` in Copilot's user or a \
         repository's `settings.json` turns the hook off (`openmoat status` and `doctor` \
         report it); MCP tools are told apart from built-in ones only by name, so a changed \
         server is traced by its `<server>-` prefix; reviews become denies in autopilot; no OS \
         sandbox is configured",
    install: Some(InstallSpec {
        dir_variable: "COPILOT_HOME",
        dir_name: ".copilot",
        config_file: "hooks/openmoat.json",
        hooks: HOOKS,
        hook_file: HookLayout::Entries(&hook_file::Copilot),
        // Each session's events are `session-state/<session id>/events.jsonl`,
        // which `copilot --resume` reads back. Source: `session-state/` in
        // https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference
        // (under `COPILOT_HOME` when it is set).
        liveness: Some(crate::Liveness {
            settings: &[],
            sessions: crate::Sessions::Known(&[crate::Activity::new(&[
                "session-state",
                crate::Activity::ANY,
            ])
            .ending("events.jsonl")]),
            started: None,
        }),
        ..InstallSpec::BASE
    }),
    // `mcp-config.json` in the configuration directory, and a project's
    // `.mcp.json` and `.github/mcp.json` from the working directory up to the
    // repository root, which may list the servers bare
    // (<https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers>).
    mcp: Some(McpSpec {
        user_file: McpFile::InConfigDir("mcp-config.json"),
        user_reader: &McpServersJson,
        project_files: &[
            (".mcp.json", &mcp::JsonOrBare),
            (".github/mcp.json", &mcp::JsonOrBare),
        ],
        tool_names: &mcp::Dashed,
        call_ids: None,
        auto_start: None,
        // `type: http` (or the older `sse`) with a `url` and `headers`; a
        // local server is `type: local`.
        remote: Some(crate::contract::McpRemoteForm {
            url_keys: &[("url", crate::contract::McpTransport::Either)],
            kind_key: "type",
            kinds: &[
                ("http", crate::contract::McpTransport::StreamableHttp),
                ("sse", crate::contract::McpTransport::Sse),
            ],
            kind_required: true,
            remote_keys: &["headers"],
            stdio_kind: Some("local"),
            source: "https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers",
        }),
    }),
    // A repository's settings are merged over the user's, and
    // `disableAllHooks: true` there skips the user hook files too. Its
    // `.github/hooks/*.json` load once the folder is trusted and run their
    // commands outside any sandbox OpenMoat sets up. The user's
    // `settings.json` turns every hook off with the same key.
    project_settings: Some(ProjectSettingsSpec {
        dir: ".github/copilot",
        shared: "settings.json",
        local: Some("settings.local.json"),
        more: &[],
        hook_dir: Some(HookDir {
            path: ".github/hooks",
            also: &[],
            extensions: &["json"],
        }),
        plugin_dir: None,
        reader: &super::claude_code::project_settings::READER,
        user_file: "settings.json",
        user_more: &[],
    }),
    protect: protect::PROTECT,
    // project skills in `.agents/skills`, personal ones in `~/.agents/skills`
    // (<https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/create-skills>)
    conventions: &[crate::contract::AGENT_SKILLS],
    process: protect::PROCESS,
    advisories: advisories::ADVISORIES,
    docs: doc::DOCS,
    tool_token: crate::ToolToken::NotWithheld {
        why: "whether `--secret-env-vars` also takes the token from hooks is not documented",
    },
    // The configuration directory and the cache directory of the CLI's
    // configuration directory reference (ADR-076), which `COPILOT_CACHE_HOME`
    // moves ("To override the cache directory separately, set
    // `COPILOT_CACHE_HOME`", <https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-config-dir-reference>);
    // the CLI extracts its bundled package there on every start (ADR-147).
    run: crate::RunFacts::Known {
        program: "copilot",
        args: &[],
        writes: &[
            crate::RunWrite::ConfigDir,
            crate::RunWrite::Variable {
                variable: "COPILOT_CACHE_HOME",
                otherwise: &crate::RunWrite::Cache("copilot"),
            },
        ],
    },
    run_env: &["COPILOT_GITHUB_TOKEN"],
    weekly: weekly::WEEKLY,
    hook_off: hook_off::HOOK_OFF,
    plugin: crate::contract::Plugin::Package(&plugin::SPEC),
    // Installed plugins are `installed-plugins/MARKETPLACE/PLUGIN-NAME` and
    // `installed-plugins/_direct/SOURCE-ID/`, each with hooks (`hooks.json`,
    // `hooks/hooks.json`, `com.github.copilot/hooks/hooks.json`) and MCP
    // servers (`.mcp.json`, `mcp.json`) Copilot CLI starts (CLI plugin
    // reference). OpenMoat's own package is `openmoat` (ADR-138).
    ledger: crate::Ledger {
        code_dirs: &[crate::CodeDir::new(
            &["installed-plugins", crate::Activity::ANY],
            "plugin (hooks and MCP servers it starts)",
            "https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-plugin-reference",
        )
        .except(&["openmoat"])],
        ..crate::Ledger::BASE
    },
    ..HostSpec::BASE
};

/// Copilot CLI's camelCase `preToolUse`.
pub(crate) struct Adapter;

pub(crate) static ADAPTER: Adapter = Adapter;

impl HostAdapter for Adapter {
    fn spec(&self) -> &'static HostSpec {
        &SPEC
    }

    /// The camelCase payload names no event: `event` is the one the entry
    /// named (`guard --event`, [`crate::Host::parse_request_as`]). Without one
    /// (an entry from before the flag) the payload is a call.
    fn parse(
        &self,
        host: Host,
        event: Option<&str>,
        payload: &str,
    ) -> Result<HookRequest, HostError> {
        match event {
            None | Some(EVENT) => parse(host, payload),
            Some(post_tool_use::EVENT) => post_tool_use::parse(host, payload),
            other => Err(wrong_event(other)),
        }
    }

    /// `postToolUse` is what a call returned (ADR-057).
    fn event_of(&self, event: &str) -> HookEvent {
        match event {
            post_tool_use::EVENT => HookEvent::PostToolUse {
                output: String::new(),
            },
            _ => HookEvent::PreToolUse,
        }
    }

    /// Nothing for what a call returned, whatever was decided.
    fn render(&self, event: &HookEvent, decision: &Decision) -> String {
        match event {
            HookEvent::PostToolUse { .. } => String::new(),
            _ => render(decision),
        }
    }

    fn bench_payload(&self, call: &Call, at: &Place<'_>) -> Option<String> {
        bench::payload(call, at)
    }

    fn read_reply(&self, _call: &Call, exit: &Exit<'_>) -> Answer {
        bench::read_reply(exit)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Payload {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    tool_call_id: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    tool_name: String,
    #[serde(default)]
    tool_args: Value,
}

fn parse(host: Host, payload: &str) -> Result<HookRequest, HostError> {
    let p: Payload = serde_json::from_str(payload)?;
    let args = arguments(&p.tool_name, p.tool_args)?;
    let action = tools::action(&p.tool_name, &args, p.cwd.as_deref())?;
    // `create` writes the whole file from `file_text`.
    let content = match p.tool_name.as_str() {
        "create" => args
            .get("file_text")
            .and_then(Value::as_str)
            .map(str::to_owned),
        _ => None,
    };
    let mcp_arguments = crate::wire::mcp_call::hook_arguments(action.as_ref(), &args);
    Ok(HookRequest {
        host,
        session_id: crate::session_or_unknown(p.session_id),
        call_id: p.tool_call_id,
        cwd: p.cwd.filter(|c| !c.is_empty()),
        tool: p.tool_name,
        action,
        content,
        edits: Vec::new(),
        patch: None,
        mcp_arguments,
        input: Some(crate::wire::canonical(&args)),
        sandboxed: false,
        unattended: false,
        event: HookEvent::PreToolUse,
    })
}

/// `toolArgs` as a value: the CLI sends it as a JSON string, which is parsed;
/// an `apply_patch` call may carry its patch text there instead. Text that is
/// not JSON for any other tool cannot be checked, so it is an error.
fn arguments(tool: &str, args: Value) -> Result<Value, HostError> {
    let Value::String(text) = args else {
        return Ok(args);
    };
    match serde_json::from_str(&text) {
        Ok(parsed) => Ok(parsed),
        Err(_) if tool == "apply_patch" => Ok(Value::String(text)),
        Err(e) => Err(HostError::MalformedArguments {
            tool: tool.to_owned(),
            problem: format!("`toolArgs` is not JSON: {e}"),
        }),
    }
}

/// `defer` (ADR-025) is no decision: empty stdout and exit 0 leave the call to
/// Copilot's own permission flow.
fn render(decision: &Decision) -> String {
    if decision.verdict == Verdict::Defer {
        return String::new();
    }
    serde_json::json!({
        // OpenMoat's `review` is sent as the host's "ask" (`host_verdict`).
        "permissionDecision": crate::wire::host_verdict(decision.verdict),
        "permissionDecisionReason": crate::reason_line(decision),
    })
    .to_string()
}

#[cfg(test)]
mod tests;
