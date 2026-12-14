//! Cursor hooks: `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`
//! and `preToolUse`.
//!
//! Input is JSON on stdin with per-event fields plus `workspace_roots`. Output is
//! `{"permission": "allow" | "deny" | "ask", "user_message", "agent_message"}`;
//! exit 2 also denies. Only the shell and MCP events prompt on `"ask"` (OpenMoat's
//! `review`); elsewhere
//! [`Host::answer`] sends it as a deny. Cursor is fail-open unless the hook entry sets
//! `failClosed`, which the installer does.

use openmoat_core::{Action, Decision, Verdict};
use serde::Deserialize;
use serde_json::Value;

use crate::bench::{Answer, Call, Exit, Place};
use crate::contract::{
    Reviews, HookLayout, HookSpec, HostAdapter, HostSpec, InstallSpec, McpFile, McpSpec, McpServersJson, Prefixed,
    ProjectSettingsSpec, ProxySessions, SandboxFormat, SandboxSpec,
    TOOL_HOOK_TIMEOUT_S, wrong_event,
};
use crate::{HookEvent, HookRequest, Host, HostError};

mod hook_off;
mod bench;
mod doc;
mod plugin;
pub(crate) mod hook_file;
mod project_settings;
mod pre_tool;
mod tab;
mod weekly;

use pre_tool::pre_tool_action;

/// Cursor blocks a failed hook through `failClosed` on every entry
/// ([`hook_file::Cursor`]), not through `block_on_failure`.
const HOOKS: &[HookSpec] = &[
    HookSpec::new("beforeShellExecution", "", TOOL_HOOK_TIMEOUT_S, false),
    HookSpec::new("beforeMCPExecution", "", TOOL_HOOK_TIMEOUT_S, false),
    HookSpec::new("beforeReadFile", "", TOOL_HOOK_TIMEOUT_S, false),
    HookSpec::new("preToolUse", "", TOOL_HOOK_TIMEOUT_S, false),
    HookSpec::new(tab::EVENT, "", TOOL_HOOK_TIMEOUT_S, false),
];

/// `preToolUse` accepts `review` but runs the call, and `beforeReadFile` takes
/// only allow or deny; both run file tools outside Cursor's sandbox, so a
/// `defer` there is a `review`. Only file tools reach these hooks, and
/// `moat allow --last` approves the exact file.
pub(crate) static SPEC: HostSpec = HostSpec {
    id: "cursor",
    display_name: "Cursor",
    reviews: Reviews {
        on_pre_tool_use: None,
        on_no_prompt: Some("Cursor does not prompt for this hook"),
        defer_is_review_on_no_prompt: true,
        // Cursor's hooks have no "no decision"; the tools it sends ungoverned
        // are checked by their own hook events or name no path (`pre_tool.rs`).
        ungoverned: Verdict::Allow,
        // The hook input names no run mode (hooks reference).
        modes: crate::Modes {
            payload: None,
            not_shown: "Run Everything (auto-run) and the CLI's headless runs; what Cursor \
                        does with a hook's `ask` there is not documented",
            sources: &["https://cursor.com/docs/agent/hooks"],
            refusal: None,
        },
        ..Reviews::BASE
    },
    on_hook_failure: "runs the call when the hook is missing, crashes or times out, unless \
         the hook entry sets `failClosed: true`; then it blocks the call",
    // `failClosed: true`, which `openmoat init` sets on every entry: a crash,
    // timeout, non-zero exit or no output blocks. What a missing command does
    // is not stated (Cursor runs a shell string, which exits 127).
    hook_failure: crate::HookFailure {
        fails: crate::FailureOutcome::Blocks,
        times_out: crate::FailureOutcome::Blocks,
        timeout_s: Some(600),
        turned_off_by: "deleting the entry from `hooks.json`, or an entry without \
                        `failClosed: true` (`openmoat status` calls that not protected)",
        sources: &["https://cursor.com/docs/agent/hooks"],
    },
    gaps: "commands Cursor runs outside its sandbox (a rerun or call its Auto-review \
         classifier approves, Run Everything mode, the CLI without `--sandbox enabled`) \
         are not confined; file-tool reviews become denies; Task and tools that name no path \
         are not hooked; a failed hook blocks the call",
    install: Some(InstallSpec {
        dir_variable: "CURSOR_CONFIG_DIR",
        dir_name: ".cursor",
        config_file: "hooks.json",
        hooks: HOOKS,
        hook_file: HookLayout::Entries(&hook_file::Cursor),
        // The Cursor CLI keeps each chat in `chats/<workspace hash>/<chat id>/
        // store.db`. The editor keeps its chats in its own application data,
        // so an editor session is not seen here: fewer warnings, never more.
        // Not verified from documentation: Cursor's CLI docs do not say where
        // chats go. Cursor staff on its forum name `~/.cursor/chats/
        // <workspace hash>/<chat id>/`
        // (https://forum.cursor.com/t/cursor-agent-create-chat-and-how-to-delete-old-chats/156640)
        // and a CLI session's `store.db`
        // (https://forum.cursor.com/t/local-ide-agent-chats-and-the-agent-cli-still-use-separate-session-stores/165486); whether
        // `CURSOR_CONFIG_DIR` moves them is not stated. The weekly job cannot
        // check it: every `cursor-agent` run needs an account.
        liveness: Some(crate::Liveness {
            settings: &[],
            sessions: crate::Sessions::Known(&[crate::Activity::new(&[
                "chats",
                crate::Activity::ANY,
                crate::Activity::ANY,
            ])
            .ending("store.db")]),
            started: None,
        }),
        ..InstallSpec::BASE
    }),
    mcp: Some(McpSpec {
        user_file: McpFile::BesideHookFile("mcp.json"),
        user_reader: &McpServersJson,
        project_files: &[(".cursor/mcp.json", &McpServersJson)],
        tool_names: &Prefixed,
        call_ids: None,
        auto_start: None,
        // A `url` (Streamable HTTP or SSE) with `headers` and its own sign-in
        // in `auth`; a stdio server has a `command`.
        remote: Some(crate::contract::McpRemoteForm {
            url_keys: &[("url", crate::contract::McpTransport::Either)],
            kind_key: "type",
            kinds: &[
                ("http", crate::contract::McpTransport::Either),
                ("sse", crate::contract::McpTransport::Sse),
            ],
            kind_required: false,
            remote_keys: &["headers", "auth"],
            stdio_kind: None,
            source: "https://cursor.com/docs/context/mcp",
        }),
    }),
    // Cursor documents its sandbox for macOS and Linux only.
    sandbox: Some(SandboxSpec {
        format: SandboxFormat::CursorSandbox,
        file: "sandbox.json",
        unavailable_on_windows: Some(
            "Cursor's sandbox runs on macOS and Linux only; the hook still applies the policy",
        ),
        windows_modes: None,
        tiocsti_open_on_linux: false,
        // Run Modes (<https://cursor.com/docs/agent/security/run-modes>): Landlock
        // and seccomp, which need "unprivileged user namespaces enabled"; where
        // they are missing "Cursor falls back to asking for approval before
        // running commands".
        linux_needs: Some(crate::contract::LinuxSandboxNeeds {
            programs: &[],
            user_namespaces: true,
            without: "Cursor asks before running each command instead",
            // The same page: the desktop app needs no setup; remote environments
            // and the standalone CLI install `cursor-sandbox-apparmor`.
            apparmor: crate::contract::UsernsProfileFix::OwnPackage("cursor-sandbox-apparmor"),
        }),
        // `sandbox.json` has no proxy setting.
        proxy_sessions: ProxySessions::NotProxied,
        own_sandbox_off: None,
    }),
    // A project's `.cursor/hooks.json` runs its hooks beside the user's
    // (<https://cursor.com/docs/agent/hooks>, "Configuration").
    project_settings: Some(ProjectSettingsSpec {
        dir: ".cursor",
        shared: "hooks.json",
        local: None,
        more: &[],
        hook_dir: None,
        plugin_dir: None,
        reader: &project_settings::READER,
        user_file: "hooks.json",
        user_more: &[],
    }),
    // The CLI agent, and the macOS helper processes of the Cursor editor,
    // whose agent runs commands in terminals they start: `Cursor Helper`,
    // `Cursor Helper (Plugin)` and the others, each
    // `<name>.app/Contents/MacOS/<name>`. The editor's own process
    // (`Cursor.app/Contents/MacOS/Cursor`) is not matched. A person's terminal
    // inside the editor descends from a helper too, so the human-only commands
    // are refused there: they need a terminal of one's own.
    process: crate::contract::ProcessSpec {
        names: &["cursor-agent"],
        package_dirs: &[&["cursor-agent"]],
        helper: Some(crate::contract::Helper {
            path: ".app/contents/macos/cursor helper",
            name: "Cursor Helper",
        }),
    },
    // `kernel-self`'s lines for Cursor stay hand-written among Claude Code's
    // and Codex's.
    protect: crate::contract::Protect {
        // The CLI keeps its login in the OS keychain by default; with
        // `AGENT_CLI_CREDENTIAL_STORE=file`, or where it has no keychain, in
        // `auth.json` (Cursor forum, staff replies:
        // forum.cursor.com/t/167325 for `~/.cursor/auth.json` on macOS,
        // forum.cursor.com/t/173376 for `${XDG_CONFIG_HOME:-~/.config}/cursor/auth.json`
        // on Linux). Cursor's documentation names no file. The agent reads it,
        // its terminal commands have no reason to (ADR-141).
        credentials: &[crate::contract::Paths::new(
            "Cursor: the CLI's login, where it keeps it in a file rather than the\n\
             keychain (`AGENT_CLI_CREDENTIAL_STORE=file`, or no keychain)",
            &["~/.cursor/auth.json", "~/.config/cursor/auth.json"],
        )],
        taint: &[crate::contract::Paths::new(
            "Cursor: its directory (hooks, MCP servers, rules) and a project's, and the\n\
             rules file it loads into every session",
            &["**/.cursor/**", "**/.cursorrules"],
        )],
        runs_later: &[
            crate::contract::RunsLater::agent_config(
                "Cursor: a project's MCP servers",
                &["**/.cursor/mcp.json"],
            ),
            crate::contract::RunsLater::review(
                "Cursor: the person's MCP servers and the CLI's configuration",
                &["~/.cursor/mcp.json", "~/.cursor/cli-config.json"],
            ),
        ],
        ..crate::contract::Protect::BASE
    },
    // project skills in `.agents/skills/` (beside `.cursor/skills/`), user ones
    // in `~/.agents/skills/` (<https://cursor.com/docs/context/skills>)
    conventions: &[crate::contract::AGENT_SKILLS],
    docs: doc::DOCS,
    tool_token: crate::ToolToken::NotWithheld {
        why: "Cursor documents neither how it starts tool commands nor a setting for them",
    },
    run_env: &["CURSOR_API_KEY"],
    weekly: weekly::WEEKLY,
    hook_off: hook_off::HOOK_OFF,
    plugin: crate::contract::Plugin::Package(&plugin::SPEC),
    // The project's own files that hold hooks laid out as the hook file
    // (ADR-109).
    ledger: crate::Ledger {
        project_hook_files: &["hooks.json"],
        ..crate::Ledger::BASE
    },
    ..HostSpec::BASE
};

/// Cursor's hooks, each named in the payload.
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
            Some(event) if EVENTS.contains(&event) => parse_as(host, payload, event),
            other => Err(wrong_event(other)),
        }
    }

    fn render(&self, _event: &HookEvent, decision: &Decision) -> String {
        render(decision)
    }

    /// A command Cursor runs in its sandbox, which OpenMoat's sandbox
    /// settings confine (the guard clears [`HookRequest::sandboxed`]
    /// otherwise), runs without a question when no hook answers: there a
    /// `defer` is `allow`, as Cursor would decide it, not a prompt.
    fn render_for(&self, request: &HookRequest, decision: &Decision) -> String {
        if request.tool == tab::TOOL {
            return tab::render(decision);
        }
        if request.sandboxed && decision.verdict == Verdict::Defer {
            let mut allowed = decision.clone();
            allowed.verdict = Verdict::Allow;
            return render(&allowed);
        }
        render(decision)
    }

    fn bench_payload(&self, call: &Call, at: &Place<'_>) -> Option<String> {
        bench::payload(call, at)
    }

    fn read_reply(&self, call: &Call, exit: &Exit<'_>) -> Answer {
        bench::read_reply(call, exit)
    }

    fn seen(&self, call: &Call, verdict: Verdict) -> Answer {
        bench::seen(call, verdict)
    }
}

pub(crate) const EVENTS: &[&str] = &[
    "beforeShellExecution",
    "beforeMCPExecution",
    "beforeReadFile",
    "preToolUse",
    tab::EVENT,
];

#[derive(Deserialize)]
/// One hook's input; its `hook_event_name` is read by [`Host::parse_request`].
struct Payload {
    #[serde(default)]
    conversation_id: Option<String>,
    #[serde(default)]
    generation_id: Option<String>,
    #[serde(default)]
    workspace_roots: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    file_path: Option<String>,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default)]
    tool_input: Value,
    #[serde(default)]
    mcp_server_name: Option<String>,
    #[serde(default)]
    tool_use_id: Option<String>,
    /// `beforeShellExecution`: whether Cursor runs the command in its sandbox.
    #[serde(default)]
    sandbox: bool,
}

/// The call in `payload` as the hook `event` reads it, whatever event name
/// the payload carries: Claude Code's hook, which Cursor also runs, may get
/// its `preToolUse` under Claude Code's name (`PreToolUse`).
fn parse_as(host: Host, payload: &str, event: &str) -> Result<HookRequest, HostError> {
    let p: Payload = serde_json::from_str(payload)?;
    parse_payload(host, p, event)
}

fn parse_payload(host: Host, p: Payload, event: &str) -> Result<HookRequest, HostError> {
    let required = |value: Option<String>, field: &'static str| {
        value
            .filter(|v| !v.is_empty())
            .ok_or(HostError::MissingField {
                tool: event.to_owned(),
                field,
            })
    };
    // `cwd` is where the command or tool runs, which the model chooses; the
    // workspace roots are the session's. A `cwd` outside every root is decided
    // from the first root, as running there (`crate::request`).
    let tool_dir = p.cwd.clone().filter(|c| !c.is_empty());
    let session_dir = match &tool_dir {
        Some(dir)
            if p
                .workspace_roots
                .iter()
                .any(|root| crate::request::is_inside(dir, root)) =>
        {
            None
        }
        _ => p.workspace_roots.first().cloned(),
    };
    let cwd = tool_dir.or_else(|| p.workspace_roots.first().cloned());
    let sandboxed = event == "beforeShellExecution" && p.sandbox;
    let (tool, action) = match event {
        "beforeShellExecution" => (
            "Shell".to_owned(),
            Some(Action::Shell {
                command: required(p.command, "command")?,
            }),
        ),
        "beforeMCPExecution" => {
            let tool = required(p.tool_name, "tool_name")?;
            let server = p.mcp_server_name.unwrap_or_else(|| "unknown".to_owned());
            let name = format!("mcp__{server}__{tool}");
            let action = crate::wire::mcp::action(&name, &p.tool_input)?;
            (name, Some(action))
        }
        "beforeReadFile" => (
            "Read".to_owned(),
            Some(Action::FsRead {
                path: required(p.file_path, "file_path")?,
            }),
        ),
        tab::EVENT => (
            tab::TOOL.to_owned(),
            Some(Action::FsRead {
                path: required(p.file_path, "file_path")?,
            }),
        ),
        "preToolUse" => {
            let tool = required(p.tool_name, "tool_name")?;
            let action = pre_tool_action(&tool, &p.tool_input, cwd.as_deref())?;
            (tool, action)
        }
        other => return Err(HostError::WrongEvent(other.to_owned())),
    };
    let mcp_arguments = crate::wire::mcp_call::hook_arguments(action.as_ref(), &p.tool_input);
    let request = HookRequest {
        host,
        session_id: crate::session_or_unknown(p.conversation_id),
        call_id: p.tool_use_id.or(p.generation_id),
        cwd,
        tool,
        action,
        content: None,
        edits: Vec::new(),
        patch: None,
        mcp_arguments,
        input: Some(crate::wire::canonical(&p.tool_input)),
        sandboxed,
        unattended: false,
        event: event_kind(event),
    };
    Ok(match session_dir {
        Some(dir) => request.from_session_dir(&dir),
        None => request,
    })
}

/// <https://cursor.com/docs/hooks> lists `ask` as an output of
/// `beforeShellExecution` and `beforeMCPExecution` and shows a shell hook using it
/// to ask for permission. For `preToolUse` it says `ask` is "accepted by the schema
/// but not enforced", and `beforeReadFile`'s output is only allow or deny. Any
/// event not known to prompt is treated as one that does not.
fn event_kind(event: &str) -> HookEvent {
    match event {
        // A Tab read is answered by its own rule ([`tab::render`]), so its
        // `defer` stays one.
        "beforeShellExecution" | "beforeMCPExecution" | tab::EVENT => HookEvent::PreToolUse,
        _ => HookEvent::PreToolUseNoPrompt,
    }
}

pub(crate) fn render(decision: &Decision) -> String {
    // Cursor's hooks have no "no decision" (ADR-025): `defer` reaches only the shell
    // and MCP events ([`Host::decided`]), where it is Cursor's own prompt.
    let verdict = match decision.verdict {
        Verdict::Defer => Verdict::Review,
        verdict => verdict,
    };
    // Each `Value` always renders, unlike serializing a struct; the members
    // keep the order the hooks documentation shows.
    // OpenMoat's `review` is sent as the host's "ask" (`host_verdict`).
    let permission = Value::from(crate::wire::host_verdict(verdict));
    let message = Value::from(crate::reason_line(decision));
    format!(r#"{{"permission":{permission},"user_message":{message},"agent_message":{message}}}"#)
}

#[cfg(test)]
mod tests;
