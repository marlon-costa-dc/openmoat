# Adding an agent

[README](../README.md) · [Docs index](README.md) · [openmoat.dev/docs](https://openmoat.dev/docs/)

> [!NOTE]
> **Read this when** you add support for another AI coding agent: adapter, installer, fixtures, tests and docs.

**On this page:** [Smallest path first](#smallest-path-first) · [What an adapter is](#what-an-adapter-is) · [Before you write code](#before-you-write-code) · [Checklist of files](#checklist-of-files) · [Map the payload to an Action](#map-the-payload-to-an-action) · [Answer allow, defer, review or deny](#answer-allow-defer-review-or-deny) · [Install, uninstall and the lock](#install-uninstall-and-the-lock) · [The config directory variable](#the-config-directory-variable) · [Fixtures](#fixtures) · [End-to-end tests](#end-to-end-tests) · [Be honest about coverage](#be-honest-about-coverage) · [The pull request](#the-pull-request)

How to add support for another AI coding agent: a *host adapter*. Claude Code, Codex,
Cursor, OpenClaw, GitHub Copilot CLI, pi, Gemini CLI, OpenCode, Hermes Agent, the Cline CLI, goose and the Antigravity CLI are maintained by the project; other agents come from contributors and are
reviewed by maintainers. `AGENTS.md` ("Add a host adapter") is the short version of
this guide; this file explains each step.

## Smallest path first

Take the first step that fits the agent:

1. **It sends a hook format OpenMoat already reads.** Write a spec only: one file,
   `crates/openmoat-hosts/src/host/<module>.rs`, with `speaks: Some(Host::ClaudeCode)`
   (or the host whose format it sends), and its line in the host list, ending in
   `speaks ClaudeCode`. The Continue CLI is this case (`host/continue_cli.rs`).
2. **It has a hook format of its own.** Write a spec, an adapter and, when its hook
   file has a layout no other agent uses, that layout in the CLI: every row of the
   [checklist](#checklist-of-files) applies.
3. **It has no hook that runs before a tool call.** It cannot get an adapter. Point
   its users at `openmoat run` ([SANDBOX.md](SANDBOX.md)), which runs the whole
   agent in an OS sandbox.

Each supported agent has a short `HOST.md` in its folder: what the agent is, the hook
events and tools OpenMoat sees, where its configuration and MCP files live, its known
gaps and the sandbox it gets. Start from the one closest to your agent:
[Claude Code](../crates/openmoat-hosts/src/host/claude_code/HOST.md) ·
[Codex](../crates/openmoat-hosts/src/host/codex/HOST.md) ·
[Cursor](../crates/openmoat-hosts/src/host/cursor/HOST.md) ·
[OpenClaw](../crates/openmoat-hosts/src/host/openclaw/HOST.md) ·
[GitHub Copilot CLI](../crates/openmoat-hosts/src/host/copilot_cli/HOST.md) ·
[pi](../crates/openmoat-hosts/src/host/pi/HOST.md) ·
[Gemini CLI](../crates/openmoat-hosts/src/host/gemini_cli/HOST.md) ·
[OpenCode](../crates/openmoat-hosts/src/host/opencode/HOST.md) ·
[Hermes Agent](../crates/openmoat-hosts/src/host/hermes/HOST.md) ·
[Cline CLI](../crates/openmoat-hosts/src/host/cline/HOST.md) ·
[goose](../crates/openmoat-hosts/src/host/goose/HOST.md) ·
[Antigravity CLI](../crates/openmoat-hosts/src/host/antigravity_cli/HOST.md) ·
[Continue CLI](../crates/openmoat-hosts/src/host/continue_cli/HOST.md).

## What an adapter is

An agent that supports hooks runs a command before each tool call, passes the call as
JSON on stdin and reads an answer from stdout. `openmoat init` installs
`openmoat guard --host <id>` as that command. For each call, `guard`:

1. reads the payload and asks the adapter to turn it into a `HookRequest` (host,
   session id, call id, working directory, tool name, and an `Action` or none);
2. decides with `openmoat-core` and records the decision in the audit log;
3. asks the adapter to render the agent's response document, and exits 2 on a deny.

Adapters live in `crates/openmoat-hosts`. They translate; they never decide. The full
flow is in [ARCHITECTURE.md](ARCHITECTURE.md) §2–3.

If the agent has no hook that runs before a tool call, it cannot get an adapter. Point
its users at `openmoat run` ([SANDBOX.md](SANDBOX.md)) instead.

## Before you write code

- Open an issue (or comment on the existing one for the agent) with links to the
  agent's hook documentation: event names, payload fields, response format, what it
  does when the hook crashes or times out, and the variable that moves its config
  directory.
- List every tool the agent has and which of them its hooks report. This list becomes
  the coverage table and the "ungoverned" line in the threat model.

## Checklist of files

| File | What to add |
|---|---|
| `crates/openmoat-hosts/src/host/<module>.rs` | its `SPEC` (`HostSpec`, see [The `HostSpec`](#the-hostspec)), ending with `..HostSpec::BASE` so the fields it does not name take their defaults, and its `ADAPTER` (`HostAdapter`: `parse` for the events it handles, payload → `HookRequest`; `render`, `Decision` → response; for `openmoat bench`, `bench_payload`, `read_reply` and, if it cannot prompt, `seen`), with unit tests |
| `crates/openmoat-hosts/src/host/<module>/doc.rs` | `DOCS` (`HostDocs`): how OpenMoat is hooked and what protects its calls, as the README says them (`hook only`, or `hook + OS sandbox` when the spec has a `sandbox`), and one `ToolRow` per tool or group of tools the adapter maps, with the ungoverned ones; the spec sets `docs: doc::DOCS`. A test fails when the adapter matches a tool name no row names |
| `crates/openmoat-hosts/src/host/<module>/HOST.md` | a page for people: what the agent is, its hook events and the tools OpenMoat sees, its configuration and MCP files, what it does when the hook fails, its known gaps and its sandbox, every fact taken from the spec and `doc.rs` |
| `crates/openmoat-hosts/src/host/<module>/` | the rest of the adapter's code, one file per concern (`tools.rs`, `bench.rs`, `tests.rs`, as `host/pi/` has) |
| `crates/openmoat-hosts/src/host.rs` | one line in the host list, `Variant => module,` (`Variant => module speaks ClaudeCode,` for a spec-only agent), with a doc comment naming the agent and its hook. It gives the `Host` variant, `Host::EVERY`, `Host::ALL` (when the spec has an `install`), the `--host` id list and the lookups of the spec and adapter |
| `crates/openmoat-cli/src/mcp/servers.rs`, `crates/openmoat-cli/src/sandbox/` | only if the spec's `McpReader` has a new `McpSyntax` (a parser in `parse` and an editor in `wrap.rs`) or names a new `SandboxFormat` (a backend in `sandbox/<format>/backend.rs`: `SandboxBackend` to generate the settings from the IR, `Output` to render, report, check them and list the directories they let commands write, and its module and arm in `backend_of` in `sandbox.rs`; the plan, `init`, `sandbox`, `doctor`, `status` and `uninstall` take it from there) |
| `crates/openmoat-hosts/src/host/<module>/hook_file.rs` | only if the hook file has a new layout: a `HookFile` impl (`entry`, `is_ours`, `binary`) that the spec names as `HookLayout::Entries`, or as `HookLayout::Yaml` for a YAML file the host rewrites itself (Hermes Agent's `config.yaml`: edited as text, `wire/hook_file/yaml.rs`); the CLI's `install/hook_file.rs` reads, backs up and writes the file. A host that runs a hook only once a file of its own approves the exact command (Hermes Agent's `shell-hooks-allowlist.json`) names a `ConsentFile` as `InstallSpec::consent`: `init` writes the approval, the lock pins it, `status` and `doctor` report a hook it does not approve and `uninstall` takes it out. A host that approves a `review` without a person where the hook process can tell (an environment variable, a setting in the hook file) names that as `Reviews::unseen`, and `guard` sends such a review as a deny |
| `crates/openmoat-hosts/src/host/<module>/protect.rs`, `tests/conformance/attacks.yaml` | `PROTECT` (`Protect`): the agent's configuration directory and hook file for `kernel-self`, the files a tainted session's writes need review for, and the files it loads or runs later (`runs_later`: `RunsLater::agent_config` for its hooks, MCP servers, plugins, commands and subagents in a project, which `openmoat run` denies commands writing, `RunsLater::review` for its files in the home and the folders above its project configuration; ADR-091) and its own temporary folders (`temp_dirs`, which `agent-temp` lets its tools read and `staging` does not count), each list with its comment, and `PROCESS` (`ProcessSpec`): its program names and package directories, by which the person-only commands tell they run under it; the spec sets `protect: protect::PROTECT, process: protect::PROCESS`. A folder the agent loads by a convention other agents share (the Agent Skills folder `.agents/skills`) is not copied into `PROTECT`: the spec names it in `conventions: &[crate::contract::AGENT_SKILLS]`, with the agent's doc that says so (ADR-095). Then `OPENMOAT_TEST_UPDATE_PROTECT=1 cargo test -p openmoat-hosts --test protect` writes the paths into `crates/openmoat-core/policies/default-v1.yaml` (`kernel-self`, `agent-credentials`, `runs-later` and `project-fs`'s exceptions, `agent-temp`, and `managed-settings` from the spec's `system_settings` folders) and `crates/openmoat-core/src/taint.rs` (the taint list, and the metadata tools of an MCP server the agent provides itself, the spec's `builtin_mcp`); nothing in the core names an agent by hand (`the_core_names_no_host` in `openmoat-hosts/tests/architecture/`); the sandboxes' `RUNS_LATER` and `AGENT_CONFIG` (`crates/openmoat-cli/src/sandbox/patterns.rs`) read the spec. Add an attack fixture: it is a policy change (see [Install, uninstall and the lock](#install-uninstall-and-the-lock)) |
| `crates/openmoat-hosts/src/host/<module>/fixtures/` | captured payloads and a `README.md` naming each one's source |
| `crates/openmoat-cli/tests/e2e/<module>.rs` | end-to-end tests, with a `mod <module>;` line in `crates/openmoat-cli/tests/e2e/main.rs`, and the agent's payload shape in `crates/openmoat-cli/tests/e2e/host_failures.rs` |
| `README.md`, `docs/FEATURES.md`, `docs/INSTALL.md`, `docs/ARCHITECTURE.md` §3, `docs/THREAT_MODEL.md` §5 | generated, not edited: run `OPENMOAT_TEST_UPDATE_DOCS=1 cargo test -p openmoat-hosts --test docs` to write the README's "Agents" row, the agent's rows in `docs/FEATURES.md`, the configuration directory row, the tool mapping rows and the known gaps line from the spec; then `OPENMOAT_TEST_UPDATE_COVERAGE=1 cargo test -p openmoat-core --test conformance` for `docs/COVERAGE.md` |
| `docs/THREAT_MODEL.md` §5 | by hand: the agent's column in the "When the hook fails" table and its ungoverned tools |
| `changelog.d/<pr>-<slug>.md` | a fragment whose first line is `### Added`, then the entry ([CONTRIBUTING.md](../CONTRIBUTING.md#changelog)) |

`<module>` is the agent's id with `-` written as `_` (`copilot-cli` is `copilot_cli`;
the Continue CLI's id `continue` is the exception, `continue_cli`; `Host::module` names it);
the docs test reads the agent's code from `host/<module>.rs` and `host/<module>/`.

The compiler points at every other `match` on `Host` that needs a new arm. Lock pinning,
`openmoat status`, `openmoat doctor` and `openmoat uninstall` loop over `Host::ALL`, so they pick up
the new agent without further code.

### The `HostSpec`

The spec in `host/<module>.rs` holds every fact about the agent that is not code:

- **Identity and behaviour:** id, name, the format it sends, what it does with `review`,
  what it does when the hook fails, and what it does not cover.
- **`install`:** where its configuration lives and the hook entries `openmoat init`
  writes there, as an `InstallSpec`:
  - `hooks`: one `HookSpec` per event, with its matcher, timeout and whether it sets
    the host's flag that blocks a failed hook's call (Claude Code's `onFailure`), which
    `openmoat init` writes only where every copy of the host's program (`process.names`
    on `PATH`, `bundled`) reports the version `hook_failure.fails:
    FailureOutcome::BlocksFrom(version)` names or later.
  - `relaxed_keys`, `relaxed_check`, `unpinned_keys`: keys of the hook file the host
    rewrites itself for a person's choice (a model, a theme) and that change no
    decision, and how the lock compares them. They apply only to the file the lock
    pinned as this host's hook file, never to another host's file of the same name;
    a host that lists none drifts on any change.
  - `hook_file`: the `HookLayout` of the file. `Entries` with a `HookFile` layout; or
    `Owned` with an `OwnedFile` from `host/<module>/integration/`, or `Plugin` with a
    `PluginConfig` (`host/<module>/plugin_config.rs`) naming that file and editing the
    configuration that loads it, for an agent
    without a command hook, whose plugin runs `openmoat guard --heartbeat --host <id>` as
    it loads and whose spec says how to tell it loaded
    (`heartbeat: Some(Heartbeat { program, activity })`, ADR-042); or `Script` with an
    `OwnedFile` for an agent whose hook is a file of its own that it runs for every call
    (Cline's `hooks/PreToolUse`: a POSIX shell script, `Syntax::PosixShell`, that answers
    the agent's block itself when `openmoat` cannot, and needs no heartbeat).
  - A plugin starts with `// @ts-check` (`crates/openmoat-hosts/jsconfig.json`) and
    gets a Node harness in `crates/openmoat-hosts/tests/js_plugins/`: a `<module>.mjs`
    against the stand-ins for the host and the guard in `common.mjs`, which give the
    stand-in guard 5 s, and a `<module>.rs` module listed in its `main.rs`.
- **`tool_token`:** how `openmoat run` keeps its relay token from the host's tool commands
  (`ToolToken`, ADR-075): a `Wrapper` with the variables the host reads its tool shell
  from, only when its hooks start another way; `Integration` when an in-process hook takes
  the variables out of its own environment; `NotWithheld` with the reason otherwise. Name
  the source in ADR-075 and add the host to the table in `tests/contract.rs`.
- **`advisories`:** the host's published security advisories with their fixed versions
  (`Advisories`, `host/<module>/advisories.rs`), which `openmoat status` and
  `openmoat doctor` warn about for the version on the search path (`Advisories::BASE` is
  none).
- **`mcp`:** where it reads MCP server definitions, as an `McpFile` and an `McpReader` for
  the user file and a list of project files with theirs, and how its hook payload names a
  server's tools (`McpNames`), so a call is traced to the definition it came from; a
  reader or a naming of its own goes in `host/<module>/mcp.rs`.
- **`sandbox`:** the OS sandbox OpenMoat writes into it, as a `SandboxFormat`, the file
  beside the hook file and why it is not written on native Windows; `None` when OpenMoat
  writes none.
- **`project_settings`:** the settings files a repository carries that the host merges
  over the user's, and the directory of hook or extension files it loads from a
  repository (`hook_dir`), which `openmoat doctor` and `openmoat status` warn about; the
  `reader` (a `SettingsReader`, in `host/<module>/project_settings.rs`, that names what a
  parsed file sets that turns OpenMoat's hook off or runs a program); and the person's own
  settings file (`user_file`), whose setting that turns OpenMoat's hook off makes those
  commands report the agent as not protected.
- **`docs`, `protect`, `process`:** from `doc.rs` and `protect.rs`, in the rows above.

## Map the payload to an `Action`

Copy the shape of `host/cursor.rs` (its own format) or `wire/pre_tool_use.rs` (the
Claude Code format). If the agent sends Claude Code's `PreToolUse` document unchanged,
set `speaks: Some(Host::ClaudeCode)` in its spec and end its host list line with
`speaks ClaudeCode` to reuse that parser, as the Continue CLI does (`host/continue_cli.rs`).

| The tool | `Action` | Example |
|---|---|---|
| runs a POSIX shell command | `Shell { command }` | Claude Code `Bash`, Cursor `beforeShellExecution` |
| runs a shell OpenMoat cannot parse | `ForeignShell { shell, command }` (with `openmoat_core::POWERSHELL` as the shell, read by the PowerShell reader: decided as the POSIX line it reads as when read in full, otherwise `unparseable`, ADR-144; any other shell is always `unparseable`: `defer` under the default policy) | Claude Code `PowerShell` |
| reads one file or directory | `FsRead { path }` | `Read`, `beforeReadFile` |
| reads several | `ReadFiles { paths }` | `SendFile`, Cursor search tools |
| searches a directory | `FsRead` of its path, else the working directory (`search_root`) | `Grep`, `Glob` |
| writes, edits or deletes a file | `FsWrite { path }` | `Edit`, `Write`, `Delete` |
| applies a multi-file patch | `Patch { writes }` | Codex `apply_patch` (`patch.rs`) |
| fetches a URL with no request body | `Fetch { url }` | `WebFetch` (ADR-017) |
| opens a connection that can send data | `Net { url }` | `Monitor` WebSocket |
| calls an MCP tool | `mcp::action("mcp__<server>__<tool>", input)` | `wire/mcp.rs` finds path and URL arguments |
| a tool the hook receives for every tool and cannot classify | `wire::unknown::action(host, tool, input)`: `UnknownTool` with every path, URL and command its arguments name; `defaults.tool.unknown` decides the tool itself, `defer` in the default policy | pi, OpenClaw, Gemini CLI, Cursor `preToolUse` |
| a call the payload shows only in part | `Action::unchecked(action, reason)`: `action` is decided and the call needs review (`unchecked`) | GitHub Copilot CLI `write_bash`, Gemini CLI `grep_search` without `dir_path` |
| anything else | `None`: recorded with rule `ungoverned` and deferred to the host (no output) | `TodoWrite`, `Task` |

Rules the existing adapters follow:

- **A missing or empty field is an error, not a guess.** Use `input_str`, which returns
  `HostError::MissingField`. `guard` answers every `HostError` with a deny. The Continue
  CLI sends `Read` `filepath` instead of `file_path`, and that call is denied as
  malformed rather than passed.
- **Arguments you cannot read are `MalformedArguments`**, never ignored.
- **Read every path a tool can touch.** Cursor's `preToolUse` reads every path key a
  tool carries, so a file tool the adapter does not know is checked, not passed.
- **Mark a tool `None` only when another hook governs it** (Cursor `Shell` under
  `preToolUse` is decided by `beforeShellExecution`) **or it touches no file, command
  or network.**
- **Return `HostError::WrongEvent` for an event the adapter does not handle.**
- Keep the agent's session id (`session_or_unknown`) and call id. Grants, session
  taint and `openmoat allow --last` depend on them.

## Answer allow, defer, review or deny

`render` writes the response the agent expects; `reason_line` gives the one-line reason
for the model and the person. On a deny, `guard` also prints the reason on stderr and
exits 2, so write the response even if the agent only reads the exit code.

A `defer` (ADR-025) means OpenMoat neither objects nor vouches: the agent's own
permission flow decides, as it would without OpenMoat. For an agent that runs its own
flow when a hook gives no answer, render nothing and exit 0, as `wire/pre_tool_use.rs` does.
An agent with no such answer needs a mapping: Cursor's shell and MCP hooks send it as
`"ask"` (`host/cursor.rs`), and for events that cannot prompt, `Reviews::defer_is_review_on_no_prompt`
in its spec makes `Host::decided` (`contract::decided`, driven by the spec's `Reviews`) record and answer it as `review`. Find out from the
agent's source which applies.

Some agents cannot prompt. Codex rejects `"ask"` and runs the call; the Continue CLI ignores
it; Cursor accepts `"ask"` on `preToolUse` but runs the call, and `beforeReadFile` takes
only allow or deny. For these, the spec's `Reviews` says why the agent cannot prompt, and
`Host::answer` (`contract::answer`) turns a `review` into a `deny` with that reason and the line saying how to
approve it. The audit log keeps the `review`, which is what `openmoat` and `openmoat allow --last`
look for. If the agent cannot prompt, fill in `Reviews::on_pre_tool_use`. If it can prompt only
on some events, return `HookEvent::PreToolUseNoPrompt` for the others and fill in
`Reviews::on_no_prompt`, as `host/cursor.rs` does. Send OpenMoat's `review` in the agent's
own word (`"ask"` for most agents) through `wire::host_verdict`, never `Verdict::as_str`.
Verify from the agent's documentation or source code what it does with each answer.
When the documentation and the agent disagree, trust the agent, and say which you
checked in the fixtures `README.md`.

## What a call returned (after-call events)

If the agent reports what a call returned after it ran (Claude Code's and Codex's
`PostToolUse`, Gemini CLI's `AfterTool`, GitHub Copilot CLI's `postToolUse`, the Cline
CLI's `tool_result`), read it into `HookEvent::PostToolUse { output }` (ADR-057,
ADR-063): the call mapped as its pre-call event maps it, and the text of the result field
through `wire::output::text_of`. Return the same event from `event_of` (or, for a payload
that names no event, `unnamed_event`), render nothing for it whatever was decided, and
refuse a payload without its result field, so `guard` fails it rather than keeping
nothing. Add a second `HookSpec` for it, matched to the tools whose output can be
untrusted where the agent has matchers. Build it only from a payload the weekly
latest-agents job recorded (`scripts/ci/latest-agents/after_call.py`), and say in the
fixtures `README.md` which run.

## Install, uninstall and the lock

`openmoat init` calls `HostConfig::install`, which adds one entry per `HookSpec` (event,
matcher, timeout) of the spec's `install.hooks` to the agent's hook file, in the
layout `install.hook_file` names. It must stay idempotent (invariant 8):

- Our entries are recognised by their command, `guard --host <id>` and then
  `--home <state directory>` (ADR-071), and `--event <event>` for an entry whose
  `HookSpec` is `naming_event()` (an agent whose payloads name no event, so the entry
  says which event a payload is for); re-running `init` updates them in place and
  never adds a second one. Build the command from `GuardCommand`
  (`wire/guard_command.rs`) and recognise it with its functions, never by hand: the
  guard trusts the state directory on its command line, not its environment.
- Other keys and other hooks in the file are kept.
- The file is copied to `<file>.moat-backup` before the first edit.
- The matcher must name every tool the adapter maps. A tool missing from it never
  reaches `guard` (see `TOOL_MATCHER` in `host/claude_code.rs`).
- Use a timeout of `TOOL_HOOK_TIMEOUT_S` (600 s, `contract.rs`), long enough for a
  person to answer a prompt. Every timeout must exceed `GUARD_BUDGET_S`, and only an
  entry the host can block on gets `block_on_failure`; `tests/contract.rs` checks both
  for every host.

`openmoat uninstall` calls `HostConfig::remove`, which deletes only our entries and any
event list or `hooks` object that leaves empty. Test that installing and then removing
gives back the original file (`hook_file.rs` tests).

`openmoat init` pins every installed hook file in `~/.moat/policy.lock`
(`integrity::installed_hook_files` loops over `Host::ALL`). If the file changes, the
next tool call is denied with `kernel-integrity` until a person runs `openmoat init` or
`openmoat doctor --accept`. Only Claude Code has a `ConfigChange` event that catches the
edit as it happens; for other agents, say in the threat model that a tampered hook file
is caught on the next tool call.

The default policy's `kernel-self` rule protects the known agent directories and hook
files from the agent's own writes. Adding the new agent's paths there is a policy
change: it needs an attack fixture in `tests/conformance/` and is `risk: high`, so it
can be a separate PR.

## The config directory variable

Most agents let a variable move their config directory (`CLAUDE_CONFIG_DIR`,
`CODEX_HOME`, `CURSOR_CONFIG_DIR`). Put the agent's variable and default directory in
its spec's `install` (`InstallSpec`): `dir_variable` and `moved_dirs`
(`crates/openmoat-cli/src/context.rs`) read them from there for every host in
`Host::ALL`. `openmoat init` installs where that variable points and
records the directory in `~/.moat/hosts.json`, and later commands use the record. An
agent counts as present when its directory exists; `init` names an agent whose variable
points at a missing directory instead of skipping it silently.

## Fixtures

Golden payloads go in `crates/openmoat-hosts/src/host/<module>/fixtures/*.json`. They must be real payloads
captured from the agent, not built from the documentation. When only documented field
names are available, say so in the folder's `README.md`, as
`crates/openmoat-hosts/src/host/cursor/fixtures/README.md` does.

To capture one safely:

1. Point the agent at a scratch config directory with its variable, never your own
   (`AGENTS.md` §7).
2. Install a hook there that only copies stdin to a file, such as `cat > /tmp/payload.json`,
   and run a harmless tool call in a throwaway project.
3. Replace tokens, emails, user names and absolute paths with placeholders: `/p` for
   the project, `/Users/me` for the home directory. Keep field names and structure as
   they are.
4. Record the agent version and capture date in the `README.md`.

Cover every tool kind the agent exposes, at least one ungoverned tool, and the
agent-specific quirks (an empty `cwd`, a JSON string for MCP arguments). In the unit
tests, add a malformed payload, a payload missing a required field, and an event the
adapter does not handle.

## End-to-end tests

`crates/openmoat-cli/tests/e2e/cursor.rs` is the model. `Sandbox::installed(&[".<agent>"])`
runs the real `openmoat init --yes` with an isolated `HOME`, and `sb.guard("<id>", payload)`
runs the hook. Test at least:

- `init` writes one entry per event, with the fail-closed flag if there is one, and a
  second `init` changes nothing;
- a secret read or exfiltration fixture is denied with exit 2 in the agent's format;
- a safe call is allowed;
- a `review` arrives as the agent needs it (a deny with `openmoat allow --last` if it cannot
  prompt);
- a deferred call is left to the agent (no output and exit 0, or the agent's own
  prompt) and is not denied;
- malformed arguments are denied;
- `openmoat uninstall` removes the entries (see `e2e/uninstall.rs`).

## Be honest about coverage

- **List every tool the hook does not see** under "Ungoverned tools" in
  [THREAT_MODEL.md](THREAT_MODEL.md) §5, and in the INSTALL.md table. Never claim
  coverage the code does not have.
- **Fail closed where the agent allows it.** Every error in `guard` is a deny with exit
  2 (invariant 4). If the agent runs the call when the hook crashes, times out or
  cannot start, and it has a setting to block instead, `init` must set it (Cursor's
  `failClosed`). Add the agent's column to the "When the hook fails" table in
  THREAT_MODEL §5, with sources, and to its spec's `on_hook_failure` and `gaps`; add its payload shape
  to `e2e/host_failures.rs`. Its hook timeout must stay above `GUARD_BUDGET_S`.
- Say whether the agent can prompt, and what the person does when it cannot.
- **Its row in [PROTECTION.md](PROTECTION.md) starts as preview.** The page is generated
  from the spec. A claim becomes more than preview only with evidence: a test marked
  `// protection: <claim> <agent-id> <oses>` above its `#[test]` (a real run of the agent
  for `hook`), or a weekly record (the spec's `weekly`, written into
  `scripts/ci/latest-agents/agents.json`) whose `proves` names it.
- **Its weekly record.** The spec's `weekly` (`host/<module>/weekly.rs`) says how CI's
  weekly latest-release check installs and runs the agent, with its own steps in
  `scripts/ci/latest-agents/hosts/<agent>.sh`, or why the job does not run it
  (`WeeklyRuns::NotRun`); `scripts/ci/latest-agents/README.md` has the details. Regenerate with `OPENMOAT_TEST_UPDATE_DOCS=1 cargo test -p
  openmoat-hosts --test docs`.

## The pull request

- Link the issue. Keep each PR to one concern and under 500 changed lines;
  split a large adapter into a stack, for example the adapter and its fixtures first,
  then the installer and e2e tests, then the docs.
- Title `host(<id>): …` or `feat: …`; branch `<type>/<topic>`.
- The body needs **Testing** and **Security impact**. Security impact states which tools
  are governed, which are not, and what happens on a review and on a hook failure.
- Run `scripts/ci/quality-gate.sh` before you push.
