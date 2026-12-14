//! pi (`@earendil-works/pi-coding-agent`, earlier `@mariozechner/pi-coding-agent`):
//! the `tool_call` extension event.
//!
//! pi has no command hook; an extension's `tool_call` handler sees each tool
//! call before it runs and blocks it by returning `{ block: true, reason }`, and
//! a handler that throws blocks the call too (pi 1.3.0 `docs/extensions.md`,
//! "Errors and cleanup"; `dist/core/agent-session.js` `_beforeToolCall`).
//! OpenMoat's extension (`host/pi/integration/openmoat.js`) runs
//! `moat guard --host pi` with this JSON on stdin: `hook_event_name`
//! (`tool_call`), pi's own `toolName`, `input`, `toolCallId` and
//! `parentToolCallId`, and four fields the extension adds: `sessionId` (from
//! `ctx.sessionManager`), `cwd` (`ctx.cwd`, where pi's tools resolve relative
//! paths), `hasUI` (`ctx.hasUI`: whether pi can show a dialog) and `platform`
//! (Node's `process.platform`). Checked against pi 1.3.0 (npm, 2026-10-15).
//!
//! Output: nothing for `defer`, else `{"decision": "allow" | "ask" | "deny",
//! "reason"}`. The extension returns nothing for `allow`, asks the person with
//! `ctx.ui.confirm` for `"ask"` (OpenMoat's `review`), and blocks for `deny`;
//! anything else it cannot read blocks the call.

use openmoat_core::{Decision, Verdict};
use serde::Deserialize;
use serde_json::Value;

use crate::bench::{Answer, Call as BenchCall, Exit, Place};
use crate::contract::{
    Activity, Reviews, GUARD_BUDGET_S, Heartbeat, HookDir, HookLayout, HookSpec, HostAdapter,
    HostSpec, InstallSpec, McpFile, McpSpec, McpServersJson, ProjectSettingsSpec, wrong_event,
};
use crate::wire::owned_file::{OwnedFile, Syntax};
use crate::{HookEvent, HookRequest, Host, HostError};

mod hook_off;
mod advisories;
mod bench;
mod doc;
mod plugin;
mod mcp;
mod project_settings;
mod protect;
mod tools;
mod weekly;

/// Seconds OpenMoat's extension waits for `moat guard` before it blocks the
/// call (`GUARD_TIMEOUT_MS` in `pi/integration/openmoat.js`, which the CLI's
/// tests compare with this). pi itself waits for a `tool_call` handler without
/// a limit, and a person's answer to a `review` comes after this wait.
pub(crate) const HOOK_TIMEOUT_S: u64 = 45;
const _: () = assert!(GUARD_BUDGET_S < HOOK_TIMEOUT_S);

/// pi runs `tool_call` for every tool, nested calls a tool makes through
/// `ctx.executeTool` included, and blocks the call when a handler throws.
const HOOKS: &[HookSpec] = &[HookSpec::new(EVENT, "", HOOK_TIMEOUT_S, false)];

pub(crate) const EVENT: &str = "tool_call";

/// OpenMoat's extension, which is pi's hook file: `moat init` writes it to
/// `<agent dir>/extensions/openmoat.js` with the binary's path filled in.
static EXTENSION: OwnedFile = OwnedFile {
    name: "pi extension",
    source: include_str!("pi/integration/openmoat.js"),
    first_line: "// OpenMoat for pi.",
    syntax: Syntax::JavaScript,
};

/// pi prompts through the extension's dialog where it has a screen (`ctx.hasUI`:
/// the terminal UI and RPC mode); print and JSON modes have none.
pub(crate) static SPEC: HostSpec = HostSpec {
    id: "pi",
    display_name: "pi",
    reviews: Reviews {
        on_pre_tool_use: None,
        on_no_prompt: Some("pi runs without a screen to prompt on (print or JSON mode)"),
        defer_is_review_on_no_prompt: false,
        modes: crate::Modes {
            payload: Some("`hasUI: false` (print and JSON mode)"),
            not_shown: "",
            sources: &[
                "https://github.com/earendil-works/pi/blob/main/packages/coding-agent/CHANGELOG.md",
            ],
            refusal: None,
        },
        ..Reviews::BASE
    },
    on_hook_failure: "blocks the call when OpenMoat's extension throws (pi's `tool_call` \
         fails closed), and the extension blocks when `openmoat` is missing, crashes or \
         does not answer within 45 s; runs the call unchecked when pi does not load the \
         extension (`--no-extensions`, or an `extensions` entry in pi's or a trusted \
         project's settings that turns it off)",
    // "`tool_call` errors block the tool (fail-safe)" (Error Handling);
    // OpenMoat's extension throws when `openmoat` is missing, crashes or
    // gives no answer within 45 s (pi documents no handler time limit).
    hook_failure: crate::HookFailure {
        fails: crate::FailureOutcome::Blocks,
        times_out: crate::FailureOutcome::Blocks,
        timeout_s: Some(45),
        turned_off_by: "`pi --no-extensions`, or an `extensions` entry in pi's or a trusted \
                        project's settings that turns the extension off",
        sources: &[
            "https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/extensions.md",
        ],
    },
    gaps: "no OS sandbox from OpenMoat; pi has no approval step of its own, so a call \
         OpenMoat defers runs; an input change by an extension pi loads after OpenMoat's \
         (a package's) and an extension that replaces a built-in tool are not checked; \
         a trusted project's `.pi` settings and extensions load with the agent's rights; \
         calls run unchecked if pi does not load the extension (`openmoat status` and \
         `doctor` report a settings entry that turns it off, and a session pi wrote \
         since the extension or pi changed without the extension reporting that it \
         loaded); a failed or slow hook blocks the call",
    // The agent directory, `~/.pi/agent` unless `PI_CODING_AGENT_DIR` moves it;
    // pi loads every `.js` and `.ts` file in its `extensions/` on start
    // (pi 1.3.0 `docs/configuration.md`, `docs/environment-variables.md`).
    install: Some(InstallSpec {
        dir_variable: "PI_CODING_AGENT_DIR",
        dir_name: ".pi/agent",
        config_file: "extensions/openmoat.js",
        hooks: HOOKS,
        hook_file: HookLayout::Owned(&EXTENSION),
        // pi loads its extensions when a session starts, then writes the
        // session to `sessions/--<cwd>--/<file>.jsonl` (`getDefaultSessionDirPath`
        // in `core/session-manager.ts`); a failed extension is a diagnostic and
        // the session starts (`loadExtension` in `core/extensions/loader.ts`).
        heartbeat: Some(Heartbeat {
            program: "pi",
            activity: &[Activity::new(&["sessions", Activity::ANY])],
        }),
        ..InstallSpec::BASE
    }),
    // pi reads `<agent dir>/mcp.json` and a trusted project's `.pi/mcp.json`,
    // `{"mcpServers": {…}}`, and names a server's tools `mcp__<server>__<tool>`
    // with every character but letters, digits and `_` as `_` (`docs/mcp.md`).
    mcp: Some(McpSpec {
        user_file: McpFile::InConfigDir("mcp.json"),
        user_reader: &McpServersJson,
        project_files: &[(".pi/mcp.json", &McpServersJson)],
        tool_names: &mcp::Underscored,
        call_ids: None,
        auto_start: None,
        // A `url` is Streamable HTTP; `type`, when given, is `stdio`, `http`
        // or `streamable-http`.
        remote: Some(crate::contract::McpRemoteForm {
            url_keys: &[("url", crate::contract::McpTransport::StreamableHttp)],
            kind_key: "type",
            kinds: &[
                ("http", crate::contract::McpTransport::StreamableHttp),
                ("streamable-http", crate::contract::McpTransport::StreamableHttp),
            ],
            kind_required: false,
            remote_keys: &["headers", "oauth"],
            stdio_kind: None,
            source: "https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/mcp.md",
        }),
    }),
    // A trusted project's `.pi/settings.json` can turn the user's extensions
    // off and add packages, and its `.pi/extensions/` load with the agent's
    // rights; the user's `settings.json` can turn OpenMoat's extension off
    // with an `extensions` entry (`docs/settings.md`, "Resources";
    // `dist/core/package-manager.js` `isEnabledByOverrides`). Writes to the
    // project files need review (`runs-later` in the default policy).
    project_settings: Some(ProjectSettingsSpec {
        dir: ".pi",
        shared: "settings.json",
        local: None,
        more: &[],
        hook_dir: Some(HookDir {
            path: ".pi/extensions",
            also: &[],
            extensions: &["js", "ts"],
        }),
        plugin_dir: None,
        reader: &project_settings::READER,
        user_file: "settings.json",
        user_more: &[],
    }),
    protect: protect::PROTECT,
    // `~/.agents/skills/` and a project's `.agents/skills/`, found from the
    // working directory through its ancestors (`packages/coding-agent/docs/skills.md`)
    conventions: &[crate::contract::AGENT_SKILLS],
    process: protect::PROCESS,
    advisories: advisories::ADVISORIES,
    docs: doc::DOCS,
    // pi copies `process.env` for each tool command; its extension shares the
    // process and takes the relay variables out (ADR-075).
    tool_token: crate::ToolToken::Integration,
    // The agent directory, where pi keeps its sessions, settings and logins
    // (ADR-076).
    run: crate::RunFacts::Known {
        program: "pi",
        args: &[],
        writes: &[crate::RunWrite::ConfigDir],
    },
    // The provider table of its `providers.md`, less the cloud accounts.
    run_env: &[
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_OAUTH_TOKEN",
        "ANT_LING_API_KEY",
        "OPENAI_API_KEY",
        "AZURE_OPENAI_API_KEY",
        "DEEPSEEK_API_KEY",
        "NVIDIA_API_KEY",
        "GEMINI_API_KEY",
        "COPILOT_GITHUB_TOKEN",
        "MISTRAL_API_KEY",
        "GROQ_API_KEY",
        "CEREBRAS_API_KEY",
        "XAI_API_KEY",
        "OPENROUTER_API_KEY",
        "AI_GATEWAY_API_KEY",
        "ZAI_API_KEY",
        "ZAI_CODING_CN_API_KEY",
        "OPENCODE_API_KEY",
        "RADIUS_API_KEY",
        "TYPESAFE_API_KEY",
        "HF_TOKEN",
        "FIREWORKS_API_KEY",
        "TOGETHER_API_KEY",
        "BASETEN_API_KEY",
        "KIMI_API_KEY",
        "META_API_KEY",
        "MINIMAX_API_KEY",
        "MINIMAX_CN_API_KEY",
        "MOONSHOT_API_KEY",
        "QWEN_TOKEN_PLAN_API_KEY",
        "QWEN_TOKEN_PLAN_CN_API_KEY",
        "XIAOMI_API_KEY",
        "XIAOMI_TOKEN_PLAN_CN_API_KEY",
        "XIAOMI_TOKEN_PLAN_AMS_API_KEY",
        "XIAOMI_TOKEN_PLAN_SGP_API_KEY",
    ],
    weekly: weekly::WEEKLY,
    hook_off: hook_off::HOOK_OFF,
    plugin: crate::contract::Plugin::Package(&plugin::SPEC),
    // pi loads every `*.ts` and `*.js` in `extensions/`, and `index.ts` or
    // a `package.json`'s `pi.extensions` in each folder there, one level
    // deep (`docs/extensions.md`, "Extension locations"). OpenMoat's own
    // `extensions/openmoat.js` is the lock's pinned hook file, left out
    // (ADR-138).
    ledger: crate::Ledger {
        code_dirs: &[crate::CodeDir::new(
            &["extensions"],
            "extension (code it loads at start)",
            "https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/extensions.md",
        )
        .with_files()],
        ..crate::Ledger::BASE
    },
    ..HostSpec::BASE
};

/// What OpenMoat's extension sends from `tool_call`.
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
        bench::payload(call, at)
    }

    fn read_reply(&self, _call: &BenchCall, exit: &Exit<'_>) -> Answer {
        bench::read_reply(exit)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Payload {
    tool_name: String,
    #[serde(default)]
    input: Value,
    #[serde(default)]
    tool_call_id: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default, rename = "hasUI")]
    has_ui: bool,
    #[serde(default)]
    platform: Option<String>,
}

/// What [`tools::map`] needs to know about one call besides its name and input.
pub(super) struct Call<'a> {
    pub tool: &'a str,
    pub input: &'a Value,
    pub cwd: Option<&'a str>,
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
        input: &p.input,
        cwd: cwd.as_deref(),
        windows: p.platform.as_deref() == Some("win32"),
    };
    let action = tools::map(&call)?;
    // `write` replaces the whole file with `content`.
    let content = match p.tool_name.as_str() {
        "write" => p
            .input
            .get("content")
            .and_then(Value::as_str)
            .map(str::to_owned),
        _ => None,
    };
    // `edit` replaces each `oldText` (which must occur once) with its
    // `newText`; none when an entry lacks either, as the outcome is unknown.
    let edits = match p.tool_name.as_str() {
        "edit" => p
            .input
            .get("edits")
            .and_then(Value::as_array)
            .and_then(|edits| {
                edits
                    .iter()
                    .map(|e| {
                        Some(crate::Replacement {
                            old: e.get("oldText")?.as_str()?.to_owned(),
                            new: e.get("newText")?.as_str()?.to_owned(),
                            all: false,
                        })
                    })
                    .collect::<Option<Vec<_>>>()
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    // Without a screen a `review` cannot be put to the person (`Reviews::on_no_prompt`).
    let event = if p.has_ui {
        HookEvent::PreToolUse
    } else {
        HookEvent::PreToolUseNoPrompt
    };
    let mcp_arguments = crate::wire::mcp_call::hook_arguments(action.as_ref(), &p.input);
    Ok(HookRequest {
        host,
        session_id: crate::session_or_unknown(p.session_id.filter(|s| !s.is_empty())),
        call_id: p.tool_call_id,
        cwd,
        tool: p.tool_name,
        action,
        content,
        edits,
        patch: None,
        mcp_arguments,
        input: Some(crate::wire::canonical(&p.input)),
        sandboxed: false,
        // print and JSON mode: no person runs the session, and pi asks
        // nothing of its own, so a deferred call runs (ADR-102)
        unattended: !p.has_ui,
        event,
    })
}

pub(crate) fn render(decision: &Decision) -> String {
    // `defer` (ADR-025): no decision, so pi runs the call as it would without
    // OpenMoat; pi has no approval step of its own.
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
