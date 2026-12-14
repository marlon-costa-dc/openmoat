//! Gemini CLI (`gemini`, npm `@google/gemini-cli`): the `BeforeTool` command
//! hook, and `AfterTool` for what a call returned ([`after_tool`]).
//!
//! Hook docs: <https://geminicli.com/docs/hooks/reference/>; behaviour checked
//! against the source of `@google/gemini-cli` 0.65.0 (`hooks/hookRunner.js`,
//! `hooks/types.js`, `scheduler/hook-utils.js`, `scheduler/scheduler.js` in
//! `packages/core`), 2026-10-20.
//!
//! Input is JSON on stdin: `session_id`, `transcript_path`, `cwd`,
//! `hook_event_name` (`BeforeTool`), `timestamp`, `tool_name`, `tool_input`,
//! and for an MCP tool `mcp_context` (`server_name`, `tool_name`, …).
//! Output is JSON on stdout: `{"decision": "deny", "reason"}` blocks the call
//! and sends `reason` to the model; `"ask"` makes Gemini CLI confirm the call
//! with the person even where its own policy would not (YOLO and auto-edit
//! included); nothing at all leaves the call to Gemini CLI's own policy, and
//! so does `"allow"`, which skips none of its prompts. Exit 2 also blocks.
//!
//! Gemini CLI has no fail-closed setting. A hook that times out, or is killed
//! by a signal, or exits 1, is a warning and the call runs; a hook that exits
//! with any other code and prints something blocks it (a missing binary exits
//! 127 from the shell). `moat guard` itself turns a panic into a deny, and
//! the hook command turns a guard that could not run or was killed into exit
//! 2 (`hook_file.rs`, ADR-109).

use openmoat_core::{Action, Decision, Verdict};
use serde::Deserialize;
use serde_json::Value;

use crate::bench::{Answer, Call, Exit, Place};
use crate::contract::{
    Reviews, CONFIG_HOOK_TIMEOUT_S, HookLayout, HookSpec, HostAdapter, HostSpec, InstallSpec, McpFile, McpSpec, McpServersJson, Prefixed,
    ProjectSettingsSpec, TOOL_HOOK_TIMEOUT_S, wrong_event,
};
use crate::{HookEvent, HookRequest, Host, HostError};

mod hook_off;
mod advisories;
mod after_tool;
mod bench;
mod doc;
mod plugin;
pub(crate) mod hook_file;
mod project_settings;
mod protect;
mod settings;
mod tools;
mod weekly;

/// The event OpenMoat decides calls on.
pub(crate) const EVENT: &str = "BeforeTool";

/// `*` matches every tool name, MCP tools included (`hookPlanner.js`
/// `matchesContext`). Gemini CLI takes the timeout in milliseconds; the
/// installer converts ([`hook_file::Gemini`]). `AfterTool` reports what a
/// call returned (ADR-063) for the tools whose output may be content an
/// attacker controls: the shell, a fetch, a search and MCP tools
/// (`mcp_<server>_<tool>`); a matcher is a regular expression (the hooks
/// reference). It runs after the call and has nothing to block.
const HOOKS: &[HookSpec] = &[
    HookSpec::new(EVENT, "*", TOOL_HOOK_TIMEOUT_S, false),
    HookSpec::new(
        after_tool::EVENT,
        "run_shell_command|web_fetch|google_web_search|mcp_.*",
        CONFIG_HOOK_TIMEOUT_S,
        false,
    ),
];

/// A search with no `dir_path` reads every workspace directory
/// (`workspaceContext.getDirectories()` in `packages/core/src/tools/grep.ts`,
/// `glob.ts` and `read-many-files.ts`, 0.65.0), and the hook names only the
/// working directory; the settings' `context.includeDirectories` add them.
pub(crate) const WORKSPACE: crate::contract::WorkspaceSpec = crate::contract::WorkspaceSpec {
    dirs: settings::include_directories,
    unnamed: "without a `dir_path` Gemini CLI searches every workspace directory, and the hook \
              names only the working directory",
};

/// Gemini CLI puts a `review` to the person itself.
pub(crate) static SPEC: HostSpec = HostSpec {
    id: "gemini-cli",
    display_name: "Gemini CLI",
    reviews: Reviews {
        on_pre_tool_use: None,
        on_no_prompt: None,
        defer_is_review_on_no_prompt: false,
        // The hook input names no approval mode (hooks reference). A review
        // is a forced confirmation even in YOLO (`HOST.md`, "Reviews").
        modes: crate::Modes {
            payload: None,
            not_shown: "`--yolo` and `--approval-mode=yolo`, flags of one run (YOLO cannot be \
                        saved in the settings; `security.disableYoloMode: true` refuses it), \
                        and `general.defaultApprovalMode: auto_edit`, which approves edit \
                        tools unasked; a review is still put to the person in both",
            sources: &[
                "https://geminicli.com/docs/hooks/reference/",
                "https://geminicli.com/docs/reference/configuration/",
            ],
            refusal: Some(crate::Refusal {
                setting: "`security.disableYoloMode: true`",
                refuses: "`--yolo`, which OpenMoat's hook is not shown",
                set: |doc| {
                    doc.pointer("/security/disableYoloMode")
                        .and_then(serde_json::Value::as_bool)
                        == Some(true)
                },
            }),
        },
        ..Reviews::BASE
    },
    on_hook_failure: "blocks the call when `openmoat` is missing or killed, which the hook \
         command turns into exit 2 with a reason (ADR-109); a slow hook is denied by the \
         guard itself after 30 s, before the 600 s limit `openmoat init` writes (ADR-120); \
         runs the call only when the guard cannot answer at all before that limit (stopped, \
         or killed with the hook command): Gemini CLI has no fail-closed setting",
    // Exit 1, a signal or a timeout is a warning and the call runs; another
    // non-zero exit with output blocks (`convertPlainTextToHookOutput` in
    // `hookRunner.ts`, 0.65.0; the reference page calls every other code a
    // warning, the source decides). A missing `openmoat` prints one: bash
    // exits 127 with its message, and on Windows the entry exits 2 itself
    // (`hook_file.rs`). A silent crash blocks nothing. Gemini CLI has no
    // fail-closed setting. So the entry's command turns any status but the
    // guard's 0 or 2, a signal included, into exit 2 (`hook_file.rs`). A
    // timeout runs the call; the guard's own deny at its deadline comes
    // first (ADR-120).
    hook_failure: crate::HookFailure {
        fails: crate::FailureOutcome::Blocks,
        times_out: crate::FailureOutcome::GuardDenies(crate::Unanswered::Runs),
        timeout_s: Some(600),
        turned_off_by: "`hooks` turned off in the user's or a project's `settings.json`, or a \
                        folder Gemini CLI does not trust (which runs no settings hooks)",
        sources: &[
            "https://geminicli.com/docs/hooks/reference/",
            "https://github.com/google-gemini/gemini-cli/blob/v0.65.0/packages/core/src/hooks/hookRunner.ts",
        ],
    },
    gaps: "no OS sandbox from OpenMoat; in a folder Gemini CLI does not trust it runs no \
         settings hooks at all and asks the person before every tool instead; a project's \
         `.gemini/settings.json` can turn hooks off or add a hook that rewrites a call's \
         arguments (`openmoat status` and `doctor` warn about one); extension hooks run beside \
         OpenMoat's; a search without a `dir_path` is checked over the working directory and \
         the `context.includeDirectories` of the user and project settings, not over \
         directories added with `--include-directories` or `/directory add`; a hook that \
         cannot answer at all before its time limit (its process stopped) lets the call run",
    // `GEMINI_CLI_HOME` replaces the home directory `.gemini` is looked up in
    // (`homedir()` in `packages/core/src/utils/paths.ts`).
    install: Some(InstallSpec {
        dir_variable: "GEMINI_CLI_HOME",
        dir_name: ".gemini",
        config_file: "settings.json",
        hooks: HOOKS,
        dir_variable_is_home: true,
        hook_file: HookLayout::Entries(&hook_file::Gemini),
        relaxed_keys: settings::RELAXED_KEYS,
        // Gemini CLI's settings before `ui.theme` kept the theme at the top,
        // as Claude Code's do; left out of the digest as every lock before
        // this field did for a file of this name, so those locks still verify.
        unpinned_keys: &["theme"],
        // Each session is recorded in `tmp/<project>/chats/`, which `/chat` and
        // `--resume` read back (https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/session-management.md).
        // The file is `session-<time>-<id>.jsonl`; earlier releases wrote
        // `.json`, which the recorder now converts (`chatRecordingService.ts`,
        // https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/services/chatRecordingService.ts).
        // A subagent's file, one level down, is not counted.
        liveness: Some(crate::Liveness {
            settings: &[],
            sessions: crate::Sessions::Known(&[
                crate::Activity::new(&["tmp", crate::Activity::ANY, "chats"]).ending(".jsonl"),
                crate::Activity::new(&["tmp", crate::Activity::ANY, "chats"]).ending(".json"),
            ]),
            started: None,
        }),
        ..InstallSpec::BASE
    }),
    // <https://geminicli.com/docs/tools/mcp-server/>: `mcpServers` in the user
    // and the project `settings.json`.
    mcp: Some(McpSpec {
        user_file: McpFile::HookFile,
        user_reader: &McpServersJson,
        project_files: &[(".gemini/settings.json", &McpServersJson)],
        tool_names: &Prefixed,
        call_ids: None,
        auto_start: None,
        // `httpUrl` is Streamable HTTP and `url` the older SSE transport; the
        // transport follows the key, with no `type`.
        remote: Some(crate::contract::McpRemoteForm {
            url_keys: &[
                ("httpUrl", crate::contract::McpTransport::StreamableHttp),
                ("url", crate::contract::McpTransport::Sse),
            ],
            kind_key: "type",
            kinds: &[],
            kind_required: false,
            remote_keys: &["headers", "authProviderType", "oauth"],
            stdio_kind: None,
            source: "https://geminicli.com/docs/tools/mcp-server/",
        }),
    }),
    // A trusted folder's `.gemini/settings.json` is merged over the user's:
    // `hooksConfig.disabled` lists are joined, and its `BeforeTool` hooks run
    // beside OpenMoat's and may rewrite a call's arguments (`docs/hooks/`,
    // `config/settingsSchema.ts`, 0.65.0). There is no local file.
    project_settings: Some(ProjectSettingsSpec {
        dir: ".gemini",
        shared: "settings.json",
        local: None,
        more: &[],
        hook_dir: None,
        plugin_dir: None,
        reader: &project_settings::READER,
        user_file: "settings.json",
        user_more: &[],
    }),
    protect: protect::PROTECT,
    // workspace skills in `.gemini/skills/` or the `.agents/skills/` alias, user
    // skills in `~/.gemini/skills/` or `~/.agents/skills/`
    // (<https://geminicli.com/docs/cli/skills/>)
    conventions: &[crate::contract::AGENT_SKILLS],
    process: protect::PROCESS,
    advisories: advisories::ADVISORIES,
    docs: doc::DOCS,
    workspace: Some(WORKSPACE),
    // System settings outrank the person's own, and system defaults sit
    // under them; each has a variable that moves it
    // (`packages/cli/src/config/settings.ts`). `hooksConfig` there turns
    // hooks off as in the person's file.
    system_settings: Some(crate::contract::SystemSettingsSpec {
        files: &[
            crate::contract::SystemFile::at(
                "/Library/Application Support/GeminiCli/settings.json",
                &[crate::contract::Platform::MacOs],
            )
            .moved_by("GEMINI_CLI_SYSTEM_SETTINGS_PATH"),
            crate::contract::SystemFile::at(
                "/Library/Application Support/GeminiCli/system-defaults.json",
                &[crate::contract::Platform::MacOs],
            )
            .moved_by("GEMINI_CLI_SYSTEM_DEFAULTS_PATH"),
            crate::contract::SystemFile::at(
                "/etc/gemini-cli/settings.json",
                &[crate::contract::Platform::Linux, crate::contract::Platform::Wsl],
            )
            .moved_by("GEMINI_CLI_SYSTEM_SETTINGS_PATH"),
            crate::contract::SystemFile::at(
                "/etc/gemini-cli/system-defaults.json",
                &[crate::contract::Platform::Linux, crate::contract::Platform::Wsl],
            )
            .moved_by("GEMINI_CLI_SYSTEM_DEFAULTS_PATH"),
            crate::contract::SystemFile::at(
                "C:/ProgramData/gemini-cli/settings.json",
                &[crate::contract::Platform::Windows],
            )
            .moved_by("GEMINI_CLI_SYSTEM_SETTINGS_PATH"),
            crate::contract::SystemFile::at(
                "C:/ProgramData/gemini-cli/system-defaults.json",
                &[crate::contract::Platform::Windows],
            )
            .moved_by("GEMINI_CLI_SYSTEM_DEFAULTS_PATH"),
        ],
        drop_ins: None,
        managed_only: None,
        hooks_key: "hooks",
    }),
    tool_token: crate::ToolToken::NotWithheld {
        why: "Gemini CLI starts tool commands and hooks the same way, with `bash` from `PATH`",
    },
    // `.gemini` of its configuration reference (ADR-076).
    run: crate::RunFacts::Known {
        program: "gemini",
        args: &[],
        writes: &[crate::RunWrite::ConfigDir],
    },
    // `sanitizeEnvironment` (`packages/core/src/services/environmentSanitization.ts`),
    // which builds every hook's environment (`hooks/hookRunner.ts`), keeps a
    // name that starts `GEMINI_CLI_` before any other check, and removes every
    // name outside a short list when `GITHUB_SHA` is set, or a name holding
    // `TOKEN` when redaction is on: the relay's plain names do not reach the
    // hook there (ADR-147).
    relay_env_prefix: Some("GEMINI_CLI_"),
    run_env: &[
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "GOOGLE_CLOUD_PROJECT",
        "GOOGLE_CLOUD_LOCATION",
    ],
    weekly: weekly::WEEKLY,
    hook_off: hook_off::HOOK_OFF,
    plugin: crate::contract::Plugin::Package(&plugin::SPEC),
    // The project's own files that hold hooks laid out as the hook file
    // (ADR-109).
    ledger: crate::Ledger {
        project_hook_files: &["settings.json"],
        // Gemini CLI "loads extensions from `<home>/.gemini/extensions`", each
        // with its `gemini-extension.json` (MCP servers it starts) and
        // `hooks/hooks.json`. OpenMoat's own extension is `openmoat`
        // (ADR-138).
        code_dirs: &[crate::CodeDir::new(
            &["extensions"],
            "extension (hooks and MCP servers it starts)",
            "https://geminicli.com/docs/extensions/reference/",
        )
        .except(&["openmoat"])],
        ..crate::Ledger::BASE
    },
    ..HostSpec::BASE
};

/// Gemini CLI's `BeforeTool` hook.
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
            Some(after_tool::EVENT) => after_tool::parse(host, payload),
            other => Err(wrong_event(other)),
        }
    }

    /// `AfterTool` is what a call returned (ADR-057).
    fn event_of(&self, event: &str) -> HookEvent {
        match event {
            after_tool::EVENT => HookEvent::PostToolUse {
                output: String::new(),
            },
            _ => HookEvent::PreToolUse,
        }
    }

    /// Nothing for what a call returned, whatever was decided: a `deny`
    /// there hides the result from the model.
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

    fn seen(&self, _call: &Call, verdict: Verdict) -> Answer {
        bench::seen(verdict)
    }
}

#[derive(Deserialize)]
struct Payload {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    tool_name: String,
    #[serde(default)]
    tool_input: Value,
    #[serde(default)]
    mcp_context: Option<McpContext>,
}

/// What Gemini CLI sends about an MCP tool (`extractMcpContext`): the server's
/// name as configured and the tool's name on that server, which the combined
/// `mcp_<server>_<tool>` name cannot be split back into.
#[derive(Deserialize)]
pub(super) struct McpContext {
    pub server_name: String,
    pub tool_name: String,
}

pub(crate) fn parse(host: Host, payload: &str) -> Result<HookRequest, HostError> {
    let p: Payload = serde_json::from_str(payload)?;
    if p.tool_name.is_empty() {
        return Err(HostError::MissingField {
            tool: EVENT.to_owned(),
            field: "tool_name",
        });
    }
    let cwd = p.cwd.filter(|c| !c.is_empty());
    let mapped = tools::map(
        &p.tool_name,
        &p.tool_input,
        p.mcp_context.as_ref(),
        cwd.as_deref(),
    )?;
    // `write_file` replaces the whole file with `content`.
    let content = match (p.tool_name.as_str(), &mapped.action) {
        ("write_file", Some(Action::FsWrite { .. })) => p
            .tool_input
            .get("content")
            .and_then(Value::as_str)
            .map(str::to_owned),
        _ => None,
    };
    let mcp_arguments = crate::wire::mcp_call::hook_arguments(mapped.action.as_ref(), &p.tool_input);
    Ok(HookRequest {
        host,
        session_id: crate::session_or_unknown(p.session_id),
        call_id: None,
        cwd,
        tool: mapped.tool.unwrap_or(p.tool_name),
        action: mapped.action,
        content,
        edits: Vec::new(),
        patch: None,
        mcp_arguments,
        input: Some(crate::wire::canonical(&p.tool_input)),
        sandboxed: false,
        unattended: false,
        event: HookEvent::PreToolUse,
    })
}

pub(crate) fn render(decision: &Decision) -> String {
    // `defer` (ADR-025): no output, so Gemini CLI's own policy decides, as
    // without OpenMoat. `allow` changes nothing there either: Gemini CLI reads
    // only `deny` (or `block`) and `"ask"` from a `BeforeTool` hook.
    if decision.verdict == Verdict::Defer {
        return String::new();
    }
    let line = crate::reason_line(decision);
    // OpenMoat's `review` is sent as the host's "ask" (`host_verdict`), which
    // the hooks reference leaves out but the scheduler still turns into a
    // forced confirmation at v0.68.0 (`scheduler/scheduler.ts`, HOST.md).
    let mut reply = serde_json::json!({ "decision": crate::wire::host_verdict(decision.verdict) });
    // `reason` goes to the model with a deny; `systemMessage` is shown to the
    // person, beside the confirmation for a `review`.
    if decision.verdict != Verdict::Allow {
        reply["reason"] = Value::from(line.as_str());
        reply["systemMessage"] = Value::from(line);
    }
    reply.to_string()
}

#[cfg(test)]
mod tests;
