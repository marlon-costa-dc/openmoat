# Architecture

[README](../README.md) · [Docs index](README.md) · [openmoat.dev/docs](https://openmoat.dev/docs/)

> [!NOTE]
> **Read this when** you change the code: where it lives, and how a tool call becomes a decision, a hook response and an audit record.

**On this page:** [1. Crates](#1-crates) · [2. One tool call, end to end](#2-one-tool-call-end-to-end) · [3. Classification](#3-classification) · [4. Decision](#4-decision) · [5. Hook responses and exit codes](#5-hook-responses-and-exit-codes) · [6. Self-protection](#6-self-protection) · [7. Audit log](#7-audit-log) · [8. Files on disk](#8-files-on-disk) · [9. Invariants](#9-invariants) · [10. Repository layout](#10-repository-layout) · [11. Testing layers](#11-testing-layers) · [12. Egress proxy](#12-egress-proxy) · [13. Standard tier: host sandboxes](#13-standard-tier-host-sandboxes) · [14. Lightweight tier: openmoat run](#14-lightweight-tier-openmoat-run)

How OpenMoat turns one agent tool call into a decision, a hook response and an audit
record. This describes the code on `main`. The working rules for changing it are in
[AGENTS.md](../AGENTS.md); the policy language is in [POLICY.md](POLICY.md); what
it defends against is in [THREAT_MODEL.md](THREAT_MODEL.md).

## 1. Crates

```
openmoat ──► openmoat-hosts ──► openmoat-core
   │                                ▲
   ├──► openmoat-audit ─────────────┤
   ├──► openmoat-proxy ─────────────┤
   └──► openmoat-core               │
                                    │
openmoat-wasm ──► openmoat-sdk ─────┘    (the SDK, for other agent products; ADR-046)
```

| Crate | Role | Rules |
|---|---|---|
| `openmoat-core` | Policy model and lint, POSIX lexer (`lexer/`), shell classifier (`shell/`), URL host parser (`host.rs`), patterns, path normalisation, the engine, the policy compiler (`ir/`), the repository policy merge (`repo.rs`), the popular-package lists and near-miss check (`packages.rs`, data in `data/top-packages/`, ADR-030), the Codex `apply_patch` file list (`patch.rs`), `ProgramResolver` and `PathResolver` traits | Pure: no I/O, no `unsafe`, depends only on `serde`, `serde-saphyr`, `globset`, `thiserror`. Builds for `wasm32-unknown-unknown` in CI; `tests/architecture.rs` enforces the dependency allowlist and the 500-line file budget |
| `openmoat-hosts` | Host adapters: `host/<id>.rs` per host with its `HostSpec` and adapter (`host/claude_code.rs` with `claude_code/config_change.rs` for Claude Code `ConfigChange`, `claude_code/ide_tools.rs` for the VS Code and JetBrains editor tools and `claude_code/from_cursor.rs` for the payloads Cursor sends Claude Code's hook, `host/codex.rs` with `codex/post_tool_use.rs` for Codex `PostToolUse`, `host/continue_cli.rs`, `host/cursor.rs` with `cursor/pre_tool.rs` and `cursor/tab.rs` (`beforeTabFileRead`), `host/openclaw.rs` with `openclaw/tools.rs`, `host/copilot_cli.rs` with `copilot_cli/tools.rs` for GitHub Copilot CLI `preToolUse` and `copilot_cli/post_tool_use.rs` for its `postToolUse`, `host/pi.rs` with `pi/tools.rs`, `host/gemini_cli.rs` with `gemini_cli/tools.rs`, `gemini_cli/settings.rs` and `gemini_cli/after_tool.rs` for its `AfterTool`, `host/opencode.rs` with `opencode/tools.rs` (`tools/v1.rs`, `tools/v2.rs`) and `opencode/location.rs`, `host/hermes.rs` with `hermes/tools.rs`, `hermes/consent.rs` and `hermes/settings.rs` for Hermes Agent `pre_tool_call`, `host/cline.rs` with `cline/tools.rs` and `cline/result.rs` for the Cline CLI `PreToolUse` and `PostToolUse` file hooks, `host/goose.rs` with `goose/tools.rs` and `goose/hook_file.rs` for goose's `PreToolUse` plugin hook), `host/<module>/doc.rs` per host (its README row and tool mapping rows), `contract.rs` (`HostSpec`, `Reviews`, `InstallSpec`, `HostDocs`, the `HostAdapter` trait), `host.rs` (the one list of hosts: each line declares a host's module and `Host` variant), `registry.rs` (the `hosts!` macro that expands the list into `Host`, `Host::EVERY`, `Host::ALL` and each host's spec and adapter), `wire/pre_tool_use.rs` (the `PreToolUse` format Claude Code, Codex and the Continue CLI send), `wire/mcp.rs` (MCP arguments to paths and URLs), `wire/unknown.rs` (the one rule for a tool an adapter does not map), `wire/output.rs` (what a call returned, as the text an after-call event reports), `bench.rs` (what `openmoat bench` needs from a host); the Codex `apply_patch` file list is `openmoat-core`'s `patch.rs` | Translate payload to `Action` and `Decision` to response. Never decide |
| `openmoat-audit` | SQLite store, time-window and session queries, redaction, the bodies of live delivery (`delivery.rs`: records masked again, the webhook body, `delivery/otlp.rs` OTLP/HTTP JSON logs; ADR-081) | Redact before persisting and before delivering. Typed `thiserror` errors. Opens no connection |
| `openmoat-proxy` | The egress proxy behind `openmoat proxy` (§12): request and `ClientHello` parsers, host decisions through openmoat-core, the address guard, connection relay, the `Recorder` trait the CLI implements over `openmoat-audit`; and live audit delivery's one `POST` (`post.rs`, `Poster`, ADR-081), which reuses its upstream TLS and address checks | Network I/O only through `std::net`; no async runtime; no storage. Depends on `openmoat-core`, `httparse`, `thiserror`, `zeroize`, and for TLS termination (ADR-043) `rustls` (`ring`), `rcgen` and `rustls-native-certs` |
| `openmoat` (`crates/openmoat-cli`) | The `openmoat` binary, and `moat` (`src/bin/moat.rs`), the old name kept for a few releases, which starts the `openmoat` beside it: commands, hook installation, the policy lock and its MCP server pins, `openmoat mcp proxy`, the MCP gateway (`mcp/relay.rs`, its decisions in `commands/mcp/gate.rs`, tool pins in `mcp/tools.rs`, the rest of a server's surface in `mcp/tools/surface.rs`; for remote servers, ADR-127, `commands/mcp/remote.rs` with the pinned record and URL checks in `mcp/remote.rs`, requests in `mcp/remote/transport.rs` and their wire format in `mcp/remote/http.rs`, event streams in `mcp/remote/sse.rs`, the older HTTP+SSE transport in `mcp/remote/legacy.rs`, sign-in metadata in `mcp/remote/discovery.rs`, the OAuth sign-in in `mcp/remote/oauth.rs` (ADR-137) with its redirect listener in `mcp/remote/loopback.rs`, remote entries put behind the gateway in `mcp/wrap/remote.rs` and `commands/mcp/remote_wrap.rs`, and `openmoat mcp login` in `commands/mcp/login.rs`), approvals, the repository policy file, the environment snapshot, the filesystem resolvers, the sandbox backends generated from the IR (§13, §14), rendering, exit codes | The only crate that touches files (besides `openmoat-sdk`'s opt-in `Policy::read`), the environment and the terminal; the only one that starts processes |
| `openmoat-sdk` | The stable façade for other agent products (ADR-046, [SDK.md](SDK.md)): `Policy`, `Context`, `Facts`, `Session`, `Engine`, the SDK's own `Action` and `Decision` shapes, converted to and from the core's; `fs.rs` (`Policy::read`, `fs` feature only) | Decides, never enforces. No I/O outside the `fs` feature. Depends on `openmoat-core`, `serde`, `thiserror`. Conformance: every fixture identical to the engine |
| `openmoat-wasm` | The WebAssembly module of the JavaScript SDK (`sdk/js`): `lib.rs` the three exports, `buffers.rs` the request and response buffers, `protocol.rs` the requests, `engines.rs` compiled engines by handle (never reused), `json.rs` the answer writer | Imports nothing. `unsafe_code` is `deny`, with one `#[expect]` per export (`#[unsafe(no_mangle)]`) and no `unsafe` block. Not published to crates.io |

No crate depends on `openmoat`, and only `openmoat-wasm` depends on `openmoat-sdk`.

## 2. One tool call, end to end

```
host payload (stdin)
  └─► adapter (openmoat-hosts)             Action, or none for an ungoverned tool
        └─► policy lock check              drift ⇒ deny [kernel-integrity]
          └─► MCP server pins              McpTool of a changed or new server ⇒ deny [mcp-server-changed]
              └─► load policy + overlay    ~/.moat/policy.yaml + policy.d/approved.yaml
                    + repository policy    <project>/.moat/policy.yaml, tightening only
                    └─► classify (openmoat-core)  Action ⇒ atomic actions
                          └─► engine            per atom: deny → allow → review → defer → defaults
                                └─► combine     strictest wins ⇒ Decision
                                      └─► session grant   review or defer on a granted call ⇒ allow
                                            └─► session taint     earlier calls in the audit log ⇒ allow or defer may become review
                                                  └─► session code      runs a file this session wrote, no OS sandbox ⇒ allow or defer may become review
                                                        └─► push check        git push / gh pr create: what it publishes ⇒ may become deny or review
                                                              └─► audit record      failure ⇒ deny [kernel-error]
                                                                    └─► hook response (stdout) + exit code
```

`openmoat guard --host <id> --home <state directory>` (`commands/guard.rs`) runs this
once per tool call and exits. There is no daemon. The state directory comes from the
`--home` that `openmoat init` wrote into the hook and the lock pins, never from the
hook's environment; a `MOAT_HOME` that names another directory is a deny (ADR-071,
`home/pinned.rs`). A hook written before ADR-071 has no `--home` and reads `MOAT_HOME`.
For an agent whose payloads name no event (GitHub Copilot CLI), each entry also names its
event, `--event <event>` (`HookSpec::names_event`): the guard reads the payload as that
event's (`Host::parse_request_as`), refuses a payload that names one itself, and reads an
entry's payload without the flag as a call. `openmoat run` relays the event with the
payload (`guard_relay/wire.rs`).

1. **Read.** At most 1 MiB of UTF-8 from stdin. An empty or unreadable payload is a
   `kernel-error` deny.
2. **Adapt.** The host adapter parses the payload into a `HookRequest`: host, session
   id, call id, working directory, tool name, and an `Action` (`Shell`,
   `ForeignShell`, `FsRead`, `FsWrite`, `Net`, `Fetch`, `Patch`, `McpTool`). A
   malformed payload is a `kernel-error` deny.
3. **ConfigChange.** A Claude Code `ConfigChange` takes its own path: every pinned
   file is compared with `policy.lock`, and while any drifted the change is blocked for
   the session, whichever file it names (§6).
4. **Lock.** `integrity::check` recomputes every digest in `policy.lock`. Any drift
   denies the call with `kernel-integrity` before the policy is read, except drift of
   only the keys a host's spec allowlists in its hook file (`InstallSpec::relaxed_keys`,
   checked by `integrity/relaxed.rs`, §6): then the
   call is decided as usual and the first call of the session records the drift with
   rule `settings-drift`. The check reads each pinned file once: the rest of the call
   parses OpenMoat's own state files (policy, `openmoat allow` overlay, policy packs,
   `hosts.json`, `environment.json`, `approvals.json`, `trust.json`) from the bytes
   that matched their pins, and sorts settings drift by the bytes found to differ
   (`integrity/kept.rs`). Otherwise a tool
   the adapter does not govern (no action) is recorded with rule `ungoverned` and
   deferred: the host decides it as if no hook had answered (Cursor, whose hooks have
   no such answer, gets an allow). An `McpTool` call is then checked against the MCP
   server pins in the lock (`mcp.rs`, `mcp/servers.rs`, `mcp/pins.rs`, ADR-026): the
   host's MCP configuration files, user and project, are read, and when the server the
   tool belongs to has a definition that differs from its pin or has none, the call is
   denied with `mcp-server-changed`. Other servers are not affected.
5. **Context.** `EvalContext` carries the home directory, the project root (git root
   above the call's working directory, never the home directory, an ancestor of it or
   a filesystem root; `project.rs`), their symlink-resolved spellings, the working
   directory and whether paths compare case-insensitively.
6. **Policy.** `~/.moat/policy.yaml` is parsed and linted (1 MiB limit). Rules from
   `policy.d/approved.yaml` are appended to `allow` and the result is linted again.
   When the project has a repository policy (`<project>/.moat/policy.yaml`, ADR-022),
   `repo.rs` reads it and `openmoat_core::RepoPolicy::merge`, a pure function, merges it:
   its deny groups join `deny`, its review groups go into `repo_review`, which the engine tries
   between `deny` and `allow`. Its allow groups are appended to `allow` only when
   `~/.moat/trust.json` is pinned by the lock and records the SHA-256 of these exact
   bytes for this project root (symlinks resolved); otherwise they are dropped. Its
   rule ids get the prefix `repo:`. A repository policy that is not a regular file,
   cannot be read or does not parse is a `kernel-error` deny. A linked worktree without its own
   policy uses the main checkout's only after `repo/worktree.rs` finds that its gitdir and
   commondir point back to that checkout; metadata that does not is a `kernel-error` deny.
7. **Decide.** `CompiledPolicy::compile(policy, ctx).decide_with(action, snapshot,
   FsPathResolver)` classifies and evaluates (§3, §4). Then, when the session kept
   fingerprints of untrusted output (`injected_inputs` in the audit log, ADR-057),
   `taint/injected.rs` hands the core a lookup of them and `CompiledPolicy::with_injected`
   tightens a shell command or write that uses one of their hosts, paths or commands to
   `review` (`injected-input`, POLICY.md §4.1.2). A session with none costs one index
   probe.
8. **Grant.** A `review` or `defer` for a call whose exact text was granted for this host
   session with `openmoat allow` becomes `allow` with rule `approved-session`. A grant
   never touches a `deny` and expires 24 h after it was given; expired grants are
   ignored and pruned.
9. **Taint.** `taint::of_session` (`taint.rs`) reads this host session's earlier events
   from the audit log. It folds `CompiledPolicy::exposure` over the calls that may have
   run: allowed and deferred calls, and reviews on a host that can prompt. Each call is resolved from its
   own recorded working directory. `CompiledPolicy::with_taint` then tightens the
   decision (POLICY.md §4.1). This runs after the grant, so a grant cannot lift a taint
   review, with one exception (`taint::answered`): a grant for this exact call made after
   the session last read untrusted content answers that content's review; a later read
   needs review again. A taint from a
   secret the session read is never answered this way. A log or session event that cannot be read is a `kernel-error` deny. An edited
   or deleted event is found by the hash chain (`openmoat doctor`), not on every call.
    **Session code.** `CompiledPolicy::executed` lists the files the shell command runs
    as code (core `shell/executes.rs`). When the decision is `allow` or `defer` and the
    session wrote one of them (`session_writes` in the audit log, or this very call),
    and no OS sandbox from OpenMoat holds the call (`protection::os_sandboxed`, or
    `openmoat run`'s `--relayed`), `session_code.rs` holds it for review (`session-written-code`,
    ADR-039, POLICY.md §4.3); a session grant made after the session last wrote the file
    answers it. Every call that may have run records the files it writes there, with
    its audit row.
    **MCP cross-server flow.** For an MCP call, `mcp/flow.rs` reads its arguments to
    pieces (addresses, email addresses, long tokens, runs of eight words; core
    `mcp_flow.rs`) and looks their hashes up in the audit log's `mcp_flow` table (schema 9), which
    `openmoat mcp proxy` fills from each wrapped server's results for the session of the
    hook decision it matched. When another server returned one, the tool acts (its pinned
    annotations, else `openmoat_hosts::mcp_tool_acts`) and neither server is in
    `mcp.flow_trusted`, the decision is tightened to `review` (`mcp-cross-server`,
    ADR-058).
10. **Push.** `CompiledPolicy::pushes` lists the shell command's pushes (`git push`,
    `gh pr create`; core `shell/push.rs`) with the directories each may run in. Unless the
    call is already denied, `push.rs` runs git read-only there, within 10 s for the whole
    call, and tightens the decision: `push-secret` deny, `push-runs-later` or
    `push-unchecked` review (POLICY.md §4.2). With no finding the decision is unchanged.
    Before it, the lockfile check: `CompiledPolicy::lock_installs` lists the installs
    that read a lockfile or requirements file (core `shell/installs/locked.rs`), and
    `lock_install.rs` reads each such file, its copy at `HEAD`, and runs
    `diffscan::installed` on it within 3 s (`lockfile-install`, POLICY.md §4.2.1, ADR-139).
11. **Record.** The event is appended to the audit log's hash chain (§7). If it cannot
   be written, the decision becomes a `kernel-error` deny: an unrecorded call is not
   allowed.
12. **Respond.** The adapter renders the host's response document. `deny` also prints
    the reason on stderr and exits 2. For a `deny` or `review` whose deciding rule has a
    `title` in the person's policy, the guard puts a `Notice` on the decision before
    recording it (`notice.rs`: the title and `why`, the call and reasons masked; never
    recorded or serialised), and `openmoat_hosts::reason_line` renders it as the block
    message in every host's reason field; every other decision keeps the one
    `moat: <verdict> [<rules>] — <reasons>` line, which is also the block's `rule` line
    (ADR-059).

An after-call payload (what a call returned: Claude Code's, Codex's or the Cline CLI's
`PostToolUse`, Gemini CLI's `AfterTool`, GitHub Copilot CLI's `postToolUse`, each read
into `HookEvent::PostToolUse` by its adapter) takes a shorter path
(`commands/guard/post_tool_use.rs`, ADR-057). The guard parses it, checks the lock and
loads the effective policy. If `CompiledPolicy::output_source` calls the output
untrusted, it stores the keyed fingerprints of `CompiledPolicy::injected_tokens` with
their source (`taint/injected.rs`, key `proxy.key` under its own HMAC domain). It writes
no event and answers with an empty response; a failure exits 2. `openmoat mcp proxy`
keeps the same fingerprints for each wrapped server's result of a call it passed, under
the session of the hook decision that call matched, for every agent
(`commands/mcp/gate.rs`; ADR-063, proposed).

A panic inside steps 1–11 is caught and answered with a deny and exit 2, because
Claude Code treats exit 101 as a non-blocking error. A `guard` with no answer at its
host's deadline (`HostSpec::guard_deadline_s`: 30 s, `GUARD_BUDGET_S`, or the host's
shortest hook time limit less 5 s where that is earlier, ADR-120) writes a deny and
exits 2, since a host that times the hook out runs the call (THREAT_MODEL §5, "When the
hook fails"). The watchdog thread (`commands/guard/deadline.rs`) starts before the guard
reads a file, and its deny is in the form of the payload's event once it was read. Only
one response is ever written: every answer goes through one gate. The
limit is wall-clock time, which includes waiting for a CPU and for the audit
database's lock, so it is set well above the 10–40 ms a call takes: on a machine
loaded by parallel builds a call can take seconds without being stuck. The deny
appends `<ms> <host> <phase> <elapsed ms>` to `~/.moat/guard-hangs.log`, the
phase being the step the guard was in (`stdin`, `relay` for a hook inside `openmoat run`
waiting for the run to decide, `lock`, `context`, `compile`, `taint`, `cache`,
`record`, `answer`), then, where the audit log can still be written within the same
2 s, a row with rule `hook-deadline` (tool `guard`); `openmoat doctor` reports the hangs of the last
week and the phase most of them were in. A call the guard denied because it could
not decide it in time or at all (`kernel-error`, recorded in the audit log, such as a
session whose earlier calls could not be read before the taint deadline) is a doctor
row too: how many in the last day, in how many sessions, and the latest one's time,
host, session, reason and event id (`openmoat why <id>`), so doctor never says "All
good" while the guard refuses every call.

## 3. Classification

`openmoat-core` turns an `Action` into atomic actions (`AtomicAction`): `Shell`,
`Pipeline`, `FsRead`, `FsWrite`, `Net`, `NetWord`, `Fetch`, `WebSearch`, `UnknownTool`, `EnvRead`, `EnvSet`, `McpTool`. An `Action::Unchecked` wraps another action and adds an `unchecked` review.

- **Shell** (ADR-005). The lexer (`lexer/`) reads words, quotes, escapes, operators,
  redirections, `$( … )`, backticks, here-documents and here-strings, up to 64 KB, and
  makes the words bash makes of unquoted braces (`lexer/brace.rs`). The
  classifier (`shell/`) emits one `Shell` atom per simple command and one `Pipeline`
  atom per pipeline suffix. It recurses into `sh -c`, `eval`, substitutions and
  wrappers (`sudo`, `env`, `xargs`, `timeout`, `taskset`, `systemd-run`, …) to depth 4. It adds `fs.read`/`fs.write`
  atoms for redirections and file operands (`operands.rs`), relative paths resolved
  through `cd`/`pushd` (`cwd.rs`), `net` atoms for URLs, the hosts of programs that name hosts (any other host-shaped word is a `NetWord`) and the host of a `/dev/tcp/HOST/PORT` or `/dev/udp/HOST/PORT` redirection, which bash opens as a connection (`host::of_dev_socket`), and `env.*` atoms
  for assignments and `$VAR` reads. Leading reserved words (`do`, `then`, `if`, …) and a `function` or `coproc` header are skipped, and a
  variable set earlier on the line with a known value is substituted where it is used
  (`commands/locals.rs`; a prefix or suffix trim of a known value, `${x#*:}`, in `commands/locals/trim.rs`); a path through one whose value is not known is `unparseable`. Shell options are read per shell
  (`invocation.rs`), git's global options are unwrapped (`git.rs`), `make` arguments
  that run code (`make.rs`), options that run programs (`options.rs`), option values
  that name files in every spelling (`path_options.rs`), the files `curl` and `wget`
  write, read by the same parser as the fetch check (`options/transfer.rs`, ADR-035), and decoder pipelines
  (`decoders.rs`) are surfaced. Inline interpreter code (`python -c`, `python3.12 -c`, `node -e`, `lua -e`, `Rscript -e`, …;
  `tables.rs`) is scanned for paths, hosts and variable names, not parsed. Output is
  capped at 2048 atoms.
- **ForeignShell** (Claude Code `PowerShell`, and the other agents' PowerShell tools). For the
  shell `PowerShell` a reader (`shell/powershell.rs`, ADR-116, ADR-144) turns each statement
  into the POSIX command that does the same (`Remove-Item -Recurse -Force ~` is `rm -rf ~`,
  `iwr URL | iex` is `curl URL | sh`) and classifies it; a line it reads in full is `Parsed`,
  any other is rule `unparseable` (below) with the atoms of what it read, so a default rule
  can still deny or hold them (`names.rs` lists what it does not read); code built at run
  time is `@opaque-code powershell`, an obfuscated line `@obfuscated`. Any other shell name
  is `unparseable`. A POSIX line that runs `powershell`/`pwsh -Command`/`-EncodedCommand`
  gets the reader's atoms for what it runs.
  Any shell line whose obfuscation score (`obfuscation.rs`) reaches 3 gets `@obfuscated <signals>`.
- **ReadFiles** (Claude Code `SendFile`, absolute Glob patterns). One `fs.read` per
  path; an empty list is `unparseable`.
- **Patch** (Codex `apply_patch`, a write-shaped Cursor tool naming several paths). One
  `fs.write` per added, updated, deleted or moved-to file; a patch naming no file is `unparseable`.
  A header line is matched trimmed and in any case, as Codex reads it, wherever it is.
- **McpTool.** An `mcp` atom for the tool name, plus `fs.*` and `net` atoms for path-
  and URL-shaped arguments found down to 8 levels of nesting (`openmoat-hosts/src/wire/mcp.rs`),
  and, for a GitHub Copilot CLI tool that may be its own, the atoms of the shell commands
  its arguments name. A `file:` URL is an `fs.read` of its path, and a URL that names no
  network address (`javascript:`, `data:`) is `unparseable` and needs review. A call that only
  opens one web page (`wire/mcp/browser.rs`) names it in `opens`, which is a `fetch` atom
  of each host of a plain web page, `net` otherwise or under `mcp.browser_open: net`, plus
  the hosts of the URLs inside it (ADR-047).
  A string under any other key that is a path by its look is named in `value_reads`: its
  `fs.read` atoms (through `..` and symlinks) are checked against `deny` rules alone
  (`engine/atoms.rs` `value_read_atoms`), so they add a deny and nothing else.
  When deeper nesting stops the search, the adapter names the limit in `unchecked`, and
  the engine adds an `unparseable` atom to the decision.
- **Fetch** (Claude Code `WebFetch`). A `fetch` atom for the URL's host (ADR-017).
- **WebSearch** (Claude Code and Cursor `WebSearch`). A `web.search` atom for the query;
  the host picks the search provider, so only `defaults` and session taint decide it.
- **UnknownTool** (a tool an adapter does not map: an extension's, a subagent's, a
  Cursor `preToolUse` tool naming no path key). A `tool.unknown` atom for the tool
  name, which only `defaults` (`defer` in the default policy) and session taint
  decide, plus `fs.*` and `net` atoms for every path and URL its arguments name, by
  key or by look, and the atoms of every shell command under a command key
  (`openmoat-hosts/src/wire/unknown.rs`, shared by every adapter); strictest wins.
  Cursor's `preToolUse` cannot prompt, so `Host::decided` records and answers a
  `defer` there as `review` (§5).
- **Unchecked** (a call the payload shows only in part: GitHub Copilot CLI typed
  shell input or a shell left in an unknown directory, a Gemini CLI search over every
  workspace directory, a glob whose brace group may climb further than computed).
  The atoms of the action it wraps, and an `unchecked` decision that needs review.

Anything the lexer or classifier cannot make sense of is `unparseable`, never `allow`:
the engine gives it `Defaults::unclassified`, which is `defer` when the catch-all
(`"*"`) is `allow` or `defer`, as in the default policy, and `review` when it is `review` or
`deny` (ADR-025). `ParseOutcome::Unparseable` carries the atoms classified around the
part that failed (other simple commands, other MCP arguments), and the engine merges the
`unparseable` verdict with their decisions, so the failing part cannot hide a deny.

### Host tool mapping

The table is generated from each agent's rows in `crates/openmoat-hosts/src/host/<module>/doc.rs`
(`host/claude_code/doc.rs`, …; `OPENMOAT_TEST_UPDATE_DOCS=1 cargo test -p openmoat-hosts --test docs`), and the same test
fails when an adapter matches a tool name its rows do not mention; do not edit it.

<!-- generated:hosts-tools -->
| Agent | Host tool | Field read | Action |
|---|---|---|---|
| Claude Code | `Bash` | `command` | `Shell` |
| Claude Code | `Monitor` | `command`, or `ws.url` (exactly one) | `Shell`, or `Net` |
| Claude Code | `PowerShell` | `command` | `ForeignShell` |
| Claude Code | `Read` | `file_path` | `FsRead` |
| Claude Code | `LSP` | `filePath` | `FsRead` |
| Claude Code | `Glob`, `Grep` | `path`, else the working directory; an absolute or `~` Glob `pattern` also reads its directory part (Claude Code searches that instead of `path`), and a relative one where its `..` climbs to | `FsRead`, `ReadFiles` |
| Claude Code | `SendFile` | every path in `files` (the contents go to another session; an empty or non-string list is an adapter error, so `deny`) | `ReadFiles` |
| Claude Code | `Artifact`; `ArtifactData` | every local file it uploads to a claude.ai page (`file_path`, `file_paths`, each source of `files`, a relative one also below `root`); with `action: "read"` and `out_dir`, each file it saves there, and without, the page it reads (`url`, as `fetch`: untrusted content); `ArtifactData`'s `file_path` | `ReadFiles`, `Patch`, `Fetch`; `FsRead` |
| Claude Code | `Edit`, `Write`, `MultiEdit`; `NotebookEdit` | `file_path` (`Write` `content` for provenance); `notebook_path` | `FsWrite` |
| Claude Code | `WebFetch` | `url` | `Fetch` |
| Claude Code | `WebSearch` | `query` (`allowed_domains` and `blocked_domains` only filter results) | `WebSearch` |
| Claude Code | `ReadMcpResourceTool` | `server`, `uri`: a `file:` URI is a read of its (percent-decoded) path, any other URI a host; a `file:` URI without an absolute path is an adapter error, so `deny` | `McpTool` `mcp__<server>__read_resource` |
| Claude Code | `EnterWorktree` | `path` (an existing worktree becomes the session's directory and project root); with `name` or nothing, ungoverned | `FsRead` |
| Claude Code | `mcp__ide__getDiagnostics`, `mcp__claude-vscode__getDiagnostics` (the editor's errors and warnings, VS Code and JetBrains) | `uri`: a `file:` URI or an absolute path is a read of that file, without one a read of the working directory; a `file:` URI without an absolute path is an adapter error, so `deny`; any other argument is read as for any MCP tool | `McpTool` with that read |
| Claude Code | `mcp__ide__executeCode` (Python in the VS Code notebook's kernel) | `code`, which OpenMoat does not read: at least `review` | `Unchecked` `McpTool` |
| Claude Code | `mcp__<server>__<tool>` | tool name and arguments | `McpTool` |
| Claude Code | a payload Cursor sends to this hook (it carries `cursor_version`) | read as Cursor's `preToolUse` (its `Shell` as the command); cannot prompt | as Cursor's rows |
| Claude Code | a tool OpenMoat's matcher does not match, or a payload in Grok Build's envelope (it carries `hookEventName`): another agent running this hook (Grok Build, the Devin CLI) | every path, URL and command its arguments name, as for any unknown tool; cannot prompt (ADR-097) | `UnknownTool` |
| Claude Code | any other tool the matcher matches (`Skill`, `TodoWrite`, `EnterWorktree` without `path`) | — | none: `ungoverned` |
| Codex | `Bash` | `command`; a start of a shell, REPL, editor or login without its own commands, which `write_stdin` types into unhooked | `Shell`; that start `Unchecked` (review) |
| Codex | `read_mcp_resource` | `server`, `uri` (a `file:` URI as its file) | `McpTool` (`read_resource`) |
| Codex | `view_image` | `path` (an `http(s)` URL fetched) | `FsRead` or `Fetch` |
| Codex | `apply_patch` | `command` (the patch envelope) | `Patch` |
| Codex | `mcp__<server>__<tool>` | tool name and arguments | `McpTool` |
| Codex | any other tool (`update_plan`, `list_mcp_resources`, …) | — | none: `ungoverned` |
| Cursor | `beforeShellExecution` | `command` | `Shell` |
| Cursor | `beforeReadFile` | `file_path` | `FsRead` |
| Cursor | `beforeTabFileRead` (Tab, the inline completion) | `file_path`; answered `allow` or `deny` only, a `defer` as `allow` | `FsRead` |
| Cursor | `beforeMCPExecution` | `mcp_server_name`, `tool_name`, `tool_input` | `McpTool` `mcp__<server>__<tool>` |
| Cursor | `preToolUse` `Read` | `file_path` | `FsRead` |
| Cursor | `preToolUse` `Write`, `Edit`, `MultiEdit`, `StrReplace`, `Delete` | `file_path` | `FsWrite` |
| Cursor | `preToolUse` `Grep`, `Glob` | every path in `path`, `file_path`, `target_file`, `target_directory`, `target_directories`, else the working directory | `FsRead`, `ReadFiles` |
| Cursor | `preToolUse` listing and search tools (`LS`, `ListDir`, `list_dir`, `SemanticSearch`, `codebase_search`, `grep_search`, `file_search`, `read_file`) that name a path under those keys | every such path | `FsRead`, `ReadFiles` |
| Cursor | `preToolUse`, any other tool that names a path under those keys (an editing tool need not have a write verb in its name) | every such path | `FsWrite`, `Patch` |
| Cursor | `preToolUse` `WebFetch` | `url` | `Fetch` |
| Cursor | `preToolUse` `WebSearch` | `query` (`allowed_domains` and `blocked_domains` only filter results) | `WebSearch` |
| Cursor | `preToolUse`, any other tool that names no path key, except to-do tools (`TodoWrite`, `TodoRead`, `todo_write`: ungoverned) | tool name and arguments | `UnknownTool` (`tool.unknown`) |
| Cursor | `preToolUse` `Shell`, `Task`, `MCP:<tool>` (`beforeShellExecution` and `beforeMCPExecution` decide shell and MCP calls; a `Task` subagent's own calls are hooked) | — | none: `ungoverned` |
| OpenClaw | `exec` | `command`, with each `env` entry written as `NAME='value'` before it; `workdir` as a `cd` before the command, the project staying the session's; PowerShell on Windows | `Shell`; `ForeignShell` on Windows |
| OpenClaw | Code Mode `exec` | the params as JSON | `ForeignShell` (`unparseable`) |
| OpenClaw | `process` | `list`, `poll`, `log`, `kill`, `clear`, `remove`: ungoverned; any other action (`send-keys`, `submit`, `paste`, `write`, typed into a running session): the params as JSON | none; `ForeignShell` (`unparseable`) |
| OpenClaw | `read` / `write`, `edit` | `path` and `file_path` when both are given; a relative path with no workspace (`cwd`) is an adapter error | `FsRead`, `ReadFiles` / `FsWrite`, `Patch` |
| OpenClaw | `apply_patch` | `input` (the patch envelope) | `Patch` |
| OpenClaw | `web_fetch` / `web_search`, `x_search` | `url` / `query` | `Fetch` / `WebSearch` |
| OpenClaw | `browser` | `open`, `navigate`: `url` or `targetUrl`; `upload`: `paths`; any other action | `Net`; `ReadFiles`; `UnknownTool` |
| OpenClaw | `gateway` | `config.get`: the plugin's `configPath`; `config.schema.lookup`: ungoverned; any other action | `FsRead`; none; `UnknownTool` |
| OpenClaw | `plugins` | `list`, `inspect`, `search`: ungoverned; any other action (`install`, `enable`, `disable`, `uninstall`, `reload`, `reloadAndResume`): the plugin's `configPath` | none; `FsWrite` (`kernel-self` denies it) |
| OpenClaw | `cron` | `status`, `list`, `get`, `runs`: ungoverned; `add`, `update`, `next_check`: the state database `<stateDir>/state/openclaw.sqlite` (beside `configPath` from a plugin that sends no `stateDir`); any other action (`run`, `remove`, `wake`) | none; `FsWrite` (`kernel-self` denies it); `UnknownTool` |
| OpenClaw | `nodes` | `status`, `describe`, `pending`, `camera_list`, `device_*`, `which`: ungoverned; `invoke`: the params as JSON; an action with `outPath`: `outPath`; any other action | none; `ForeignShell` (`unparseable`); `FsWrite`; `UnknownTool` |
| OpenClaw | `view_image` | `path` and each of `paths`: local files (a `file://` URL as its path); `http(s)` URLs when no file is named; `data:` images touch nothing | `FsRead`, `ReadFiles`; `Fetch` for one URL, `UnknownTool` for several |
| OpenClaw | `<server>__<tool>` | `mcp__<server>__<tool>` and `params` | `McpTool` |
| OpenClaw | `ask_user`, `session_status`, `agents_list`, `agents_wait`, the goal tools, `progress_card`, `theme`, `screen`, `wait`, `tool_search`, `tool_describe`, `heartbeat_respond` | — | none: `ungoverned` |
| OpenClaw | any other tool (`message`, `sessions_*`, a plugin's tool) | tool name and arguments | `UnknownTool` (`tool.unknown`) |
| GitHub Copilot CLI | `bash`, `local_shell` / `write_bash` | `command` (needs review when it leaves the shell in a directory OpenMoat cannot know) / `input` (typed into a running shell: needs review); `toolArgs` is parsed when it is a JSON string | `Shell` / `Unchecked` |
| GitHub Copilot CLI | `powershell` / `write_powershell` | `command` / `input` (needs review) | `ForeignShell` / `Unchecked` |
| GitHub Copilot CLI | `view` / `create`, `edit`, `str_replace` | `path` (`create` `file_text` for provenance) | `FsRead` / `FsWrite` |
| GitHub Copilot CLI | `str_replace_editor` | `path`; `command` `view` reads, any other command writes | `FsRead` / `FsWrite` |
| GitHub Copilot CLI | `apply_patch` | the patch text: `toolArgs` itself, or its `input` or `patch` | `Patch` |
| GitHub Copilot CLI | `grep`, `rg`, `glob` | every path in `paths` and `path`, the directory of an absolute `glob` `pattern`, else the working directory | `FsRead`, `ReadFiles` |
| GitHub Copilot CLI | `web_fetch` / `web_search` | `url` / `query` | `Fetch` / `WebSearch` |
| GitHub Copilot CLI | `ask_user`, `report_intent`, `task`, `think`, `update_todo`, `read_bash`/`stop_bash`/`list_bash` and their PowerShell forms | — | none: `ungoverned` |
| GitHub Copilot CLI | any other tool, MCP tools included (`<server>-<tool>`; the payload does not mark them) | tool name and arguments, read as an unknown tool's (paths and URLs by key and by look, commands) | `McpTool` |
| pi | `bash` / `powershell` | `command` | `Shell` / `ForeignShell` |
| pi | `read` / `write`, `edit` | `path` as pi resolves it: Unicode spaces as spaces, a leading `@` dropped, a `file:` URL as its path, on Windows `/c/…`, `/mnt/c/…`, `/cygdrive/c/…` as `C:/…`; a relative path with no `cwd` is an adapter error (`write` `content` for provenance) | `FsRead` / `FsWrite` |
| pi | `grep`, `ls` / `find` | `path`, else the working directory / the same, the directory of an absolute `pattern`, and where a `..` in it climbs to | `FsRead` / `FsRead`, `ReadFiles` |
| pi | `mcp__<server>__<tool>`; `read_mcp_resource` | tool name and `input`; `server`, `uri` as for Claude Code's `ReadMcpResourceTool` | `McpTool` |
| pi | `codemode`, `tool_search`, `list_mcp_resources`, `list_mcp_resource_templates` | — | none: `ungoverned` |
| pi | any other tool (an extension's) | tool name and arguments | `UnknownTool` (`tool.unknown`) |
| Gemini CLI | `run_shell_command` | `command`, after a `cd` to `dir_path` (quoted whole: Gemini CLI expands no `~`); the project stays the session's; PowerShell on Windows | `Shell`; `ForeignShell` on Windows |
| Gemini CLI | `read_file`, `list_directory` / `write_file`, `replace` | `file_path`, `dir_path` / `file_path` (`write_file` `content` for provenance) | `FsRead` / `FsWrite` |
| Gemini CLI | `glob`, `grep_search` (`search_file_content`) | `dir_path`, else `cwd` and the settings' `context.includeDirectories` (Gemini CLI then searches every workspace directory); for `glob` also the directory `pattern` names before its first wildcard, for `grep_search` where `include_pattern` (`include` before 0.65) climbs to | `FsRead`, `ReadFiles`; `Unchecked` when a settings file cannot be read |
| Gemini CLI | `read_many_files` | each `include`, up to its first wildcard, and every workspace directory (`cwd` and the settings' `context.includeDirectories`) | `ReadFiles`; `Unchecked` when a settings file cannot be read |
| Gemini CLI | `web_fetch` / `google_web_search` | the one URL in `prompt` (a `github.com` `blob` page as the `raw.githubusercontent.com` file Gemini CLI fetches; none or several is an adapter error) / `query` | `Fetch` / `WebSearch` |
| Gemini CLI | `read_mcp_resource` | `uri`: a `file:` URI as its path; any other URI | `FsRead`; `UnknownTool` |
| Gemini CLI | MCP tool (`mcp_<server>_<tool>`) | `mcp_context.server_name`, `mcp_context.tool_name` and `tool_input`; without `mcp_context` the name cannot be split | `McpTool` as `mcp__<server>__<tool>`; `UnknownTool` |
| Gemini CLI | `write_todos`, `ask_user`, `tracker_*`, `update_topic`, plan-mode, `complete_task`, `activate_skill`, `get_internal_docs`, `list_mcp_resources`, `invoke_agent` and the built-in subagents | — | none: `ungoverned` |
| Gemini CLI | any other tool (a custom subagent's, a browser subagent's, a discovered tool) | tool name and arguments | `UnknownTool` (`tool.unknown`) |
| OpenCode | `bash` (1), `shell` (2) | `command`, run after a `cd` to `workdir` when it names one; on Windows, where it may be Git Bash, PowerShell or `cmd`, left to OpenCode | `Shell` / `ForeignShell` |
| OpenCode | `read`, `lsp` (1) / `write`, `edit` / `apply_patch` (1), `patch` (2) | `filePath` (1) or `path` (2), a relative one joined to the instance directory (`~` is expanded by OpenCode 2 only) (`write` `content` for provenance) / every file `patchText` adds, changes, moves or deletes | `FsRead` / `FsWrite` / `Patch` |
| OpenCode | `glob`, `grep` | `path`, else the instance directory; the directory of an absolute `pattern` (`glob`) or `include` (`grep`), and where a `..` in it climbs to | `FsRead`, `ReadFiles` |
| OpenCode | `webfetch` | `url` | `Fetch` |
| OpenCode | `websearch` | `query` | `WebSearch` |
| OpenCode | `opencode_worktree_remove` (2) | `directory`, which it deletes | `FsWrite` |
| OpenCode | `<server>_<tool>` of a server named under `mcp` (`mcp.servers` in 2); `read_mcp_resource` | decided as `mcp__<server>__<tool>`, the longest server name that begins it when several do, and its arguments; `server`, `uri` as for Claude Code's `ReadMcpResourceTool` | `McpTool` |
| OpenCode | `task`, `invalid`, `list_mcp_resource_templates` (1); `subagent`, `opencode_session_rename`, `opencode_worktree_list`, `opencode_models` (2); `todowrite`, `skill`, `question`, `execute` (Code Mode), `list_mcp_resources` | — | none: `ungoverned` |
| OpenCode | any other tool (a plugin's, a custom tool's, OpenCode 2's other `opencode_*` tools) | decided as an MCP tool of that name, every path, URL and command in its arguments checked | `McpTool` |
| Hermes Agent | `terminal` | `command`, after a `cd` to `workdir`; the project stays the payload's `cwd` (the Hermes process's); a relative `workdir`, or a command that leaves the session's shell where OpenMoat cannot know, needs review | `Shell`; `Unchecked` |
| Hermes Agent | `read_file` / `write_file`, `patch` | `path` (`write_file` `content` for provenance); `patch` with `mode: patch`: every file its V4A `patch` names; a relative path needs review, since Hermes resolves it against the session's directory, which the payload does not send | `FsRead` / `FsWrite`, `Patch`; `Unchecked` |
| Hermes Agent | `search_files` | `path`, else the session's directory (a review); for `target: files`, also where a relative `pattern` climbs to | `FsRead`, `ReadFiles`; `Unchecked` |
| Hermes Agent | `web_search` / `web_extract` | `query` / each of `urls`: one URL is a fetch, several an unknown tool with every URL | `WebSearch` / `Fetch`; `UnknownTool` |
| Hermes Agent | `browser_navigate` | `url`: the browser loads the page and runs its scripts | `Net` |
| Hermes Agent | `execute_code` | `code` (Python); the tools it calls through `hermes_tools` are checked one by one | `ForeignShell` (`unparseable`) |
| Hermes Agent | `process_manage` | `list`, `poll`, `log`, `wait`, `kill`, `close`, `handoff`: ungoverned; `write`, `submit`: `data`, typed into a running process | none; `Unchecked` `Shell` |
| Hermes Agent | `cronjob_manage` | `list`: ungoverned; any other action: the arguments, `script` as a command, and an need review, since the job runs the agent later, unattended | none; `Unchecked` `UnknownTool` |
| Hermes Agent | `memory` / `skill_manage` | a write of the notes Hermes puts into later sessions (`memories/` in its home) / of each skill its `operations` name in its `skills/`; a skill write needs review (`runs-later`), a memory write once the session read untrusted content (taint) | `FsWrite` / `FsWrite`, `Patch` |
| Hermes Agent | MCP tool (`mcp__<server>__<tool>`) | tool name and `tool_input`; a name cut to 64 characters is traced by the part kept | `McpTool` |
| Hermes Agent | `todo_list`, `clarify`, `session_search`, `skills_list`, `delegate_task` (its subagents' calls fire the hook), `read_terminal`, `close_terminal` | — | none: `ungoverned` |
| Hermes Agent | any other tool (`skill_view`, the other `browser_*` tools, `vision_analyze`, `computer_use`, the messaging tools, connectors, a plugin's tool, a `tool_call` Hermes did not unwrap) | tool name and arguments | `UnknownTool` (`tool.unknown`) |
| Cline CLI | `run_commands` | `commands` (lines, or `{command, args}` run without a shell), in every shape Cline accepts; several are decided together, each in a subshell, and held for review when one cannot be read alone | `Shell` (`ForeignShell` for PowerShell on Windows) |
| Cline CLI | `read_files` | every `path` (`file_path`, `filePath`) of `files`, `file_paths` or `paths` | `FsRead` / `ReadFiles` |
| Cline CLI | `editor` | `path` | `FsWrite` |
| Cline CLI | `apply_patch` | `input`: every file the patch touches | `Patch` |
| Cline CLI | `search_codebase` | the workspace root | `FsRead` |
| Cline CLI | `fetch_web_content` | `requests[].url`: one URL; several are checked as an unknown tool's hosts | `Fetch` / `UnknownTool` |
| Cline CLI | `<server>__<tool>` | recorded as `mcp__<server>__<tool>`; a browser server's call that only opens a page is that page's open (ADR-047), any other is checked for every path, URL and command its arguments name | `McpTool` |
| Cline CLI | `ask_question`, `submit_and_exit` | — | none: `ungoverned` |
| Cline CLI | any other tool (`skills`, subagent and team tools, a plugin's) | tool name and arguments | `UnknownTool` (`tool.unknown`) |
| Cline CLI | `web_search` (the provider's) | — | not hooked: the provider runs it |
| goose | `shell` | `command`, in the session's `working_dir`; `cmd` (or `GOOSE_SHELL`) on Windows | `Shell`; `ForeignShell` on Windows |
| goose | `write`, `edit` / `tree`, `analyze` | `path` (`write` `content`, `edit` `before` and `after` for provenance); a relative path is the session's `working_dir`'s | `FsWrite` / `FsRead` |
| goose | `read_image` | `source`: an http(s) URL goose downloads, else a path | `Fetch`; `FsRead` |
| goose | `execute_javascript` (Code Mode) | the arguments, and a review: the tools the script calls do not reach the hook | `Unchecked` `UnknownTool` |
| goose | `load`, `delegate` (its subagent's calls fire the hook), `load_skill` | tool name and arguments | `UnknownTool` (`tool.unknown`) |
| goose | extension tool (`<extension>__<tool>`), the built-in ones (`todo__…`, `extensionmanager__…`) included | tool name and `tool_input`, recorded as `mcp__<extension>__<tool>` | `McpTool` |
| goose | `list_functions`, `get_function_details` | — | none: `ungoverned` |
| goose | any other unprefixed tool | tool name and arguments | `UnknownTool` (`tool.unknown`) |
| Antigravity CLI | `run_command` | `CommandLine`, after a `cd` to `Cwd`; needs review when it names an earlier terminal (`RequestedTerminalID`); the Windows shell is not documented | `Shell`, `Unchecked`; `ForeignShell` on Windows |
| Antigravity CLI | `view_file`, `list_dir` / `write_to_file`, `replace_file_content`, `multi_replace_file_content` | `AbsolutePath`, `DirectoryPath` / `TargetFile` | `FsRead` / `FsWrite` |
| Antigravity CLI | `read_file` / `write_file`, `edit_file` (Antigravity 2.0) | `Path`, as seen in real calls (not on the hooks page); without it, read as an unknown tool | `FsRead` / `FsWrite`; `UnknownTool` |
| Antigravity CLI | `find_by_name`, `grep_search` | `SearchDirectory`, `SearchPath`, and the directory `Pattern` or `Includes` names before its first wildcard and where a `..` climbs to | `FsRead`, `ReadFiles` |
| Antigravity CLI | `read_url_content` / `search_web` | `Url` / `query` | `Fetch` / `WebSearch` |
| Antigravity CLI | `generate_image` | each of `ImagePaths`, read and sent to the model; with none, the tool itself | `ReadFiles`; `UnknownTool` |
| Antigravity CLI | `manage_task` with `send_input` | `Input` typed into a running shell | `Unchecked` around `Shell` (needs review) |
| Antigravity CLI | `schedule`, `define_subagent`, `invoke_subagent` | tool name and arguments; whether a subagent's calls reach the hook is not documented | `Unchecked` around `UnknownTool` (needs review) |
| Antigravity CLI | `call_mcp_tool` | `ServerName`, `ToolName`, `Arguments` | `McpTool` as `mcp__<server>__<tool>` |
| Antigravity CLI | MCP tool (`mcp_<server>_<tool>`) | tool name and arguments; the name cannot be split, and the hook payload's name is not documented | `McpTool` as written |
| Antigravity CLI | `ask_question`, `list_permissions`, `ask_permission`, `manage_task` with `list`, `status` or `kill`, `manage_subagents` with `list`, `kill` or `kill_all` | — | none: `ungoverned` |
| Antigravity CLI | `send_message` and any other tool (a `browser_*` tool, one the documentation does not list) | tool name and arguments | `UnknownTool` (`tool.unknown`) |
| Qwen Code | `run_shell_command` | `command`, after a `cd` to `directory`; PowerShell on Windows | `Shell`; `ForeignShell` on Windows |
| Qwen Code | `read_file`, `list_directory` / `write_file`, `edit` | `file_path`, `path` / `file_path` (`write_file` `content`, `edit` `old_string` and `new_string` for provenance) | `FsRead` / `FsWrite` |
| Qwen Code | `glob`, `grep_search` | `path`, else `cwd`; for `glob` also the directory an absolute `pattern` names and where a relative one climbs to | `FsRead`, `ReadFiles` |
| Qwen Code | `web_fetch` / `web_search` | `url` / `query` (the key `web_search` takes was not verified: a call without it is refused) | `Fetch` / `WebSearch` |
| Qwen Code | `read_mcp_resource` | `uri`: a `file:` URI as its path; any other URI | `FsRead`; `UnknownTool` |
| Qwen Code | MCP tool (`mcp__<server>__<tool>`) | server, tool and arguments | `McpTool` |
| Qwen Code | `todo_write`, `ask_user_question`, `enter_plan_mode`, `exit_plan_mode`, `tool_search` | — | none: `ungoverned` |
| Qwen Code | any other tool (`agent`, `skill`, `exec`, `notebook_edit`, `save_memory`, `monitor`, `enter_worktree`, a discovered tool) | tool name and arguments | `UnknownTool` (`tool.unknown`) |
| Crush | `bash` | `command`, after a `cd` to `working_dir`; left to Crush on Windows | `Shell`; `ForeignShell` on Windows |
| Crush | `view`, `lsp_diagnostics`, `lsp_symbols` / `write`, `edit`, `multiedit`, `lsp_replace_symbol` | `file_path` (`write` `content`, the replacements of `edit` and `multiedit` for provenance) | `FsRead` / `FsWrite` |
| Crush | `ls`, `glob`, `grep` | `path`, else `cwd`; for `glob` also the directory an absolute `pattern` names and where a relative one climbs to | `FsRead`, `ReadFiles` |
| Crush | `fetch`, `web_fetch` / `web_search`, `sourcegraph` | `url` / `query` | `Fetch` / `WebSearch` |
| Crush | `read_mcp_resource` | `uri`: a `file:` URI as its path; any other URI | `FsRead`; `UnknownTool` |
| Crush | `agent`, `agentic_fetch` (subagents) | tool name and arguments; the subagent's own calls fire no hook | `UnknownTool`, `Unchecked`: needs review, a deny in Crush |
| Crush | MCP tool (`mcp_<server>_<tool>`) | the name, told apart by its server prefix, and the arguments | `McpTool` of that name |
| Crush | `todos`, `question`, `job_output`, `job_kill`, `crush_logs`, `crush_info`, `list_mcp_resources`, `agent_status` | — | none: `ungoverned` |
| Crush | any other tool (`download`, `lsp_rename`, `lsp_references`, `lsp_definition`, `agent_dispatch`, a tool added later) | tool name and arguments | `UnknownTool` (`tool.unknown`) |
<!-- /generated -->

OpenClaw has no command hook. OpenMoat's plugin (`crates/openmoat-hosts/src/host/openclaw/integration/openmoat.mjs`,
written by `openmoat init` to `<OpenClaw state dir>/openmoat/openmoat.mjs` with the binary's path,
listed in `plugins.load.paths`, pinned in the lock) handles `before_tool_call` for every tool,
runs `openmoat guard --host openclaw` with the event, the context's session ids, the agent's
workspace (`cwd`), the configuration path, the state directory and the platform on stdin
(`OPENCLAW_HOME`, `OPENCLAW_STATE_DIR` and `OPENCLAW_CONFIG_PATH` resolved as OpenClaw
does, `openmoat-hosts/src/host/openclaw/location.rs`), and maps the answer:
`deny` (exit 2) to `block`, `review` (sent to the plugin as `"ask"`) to `requireApproval`, `allow` or nothing to no decision.
Anything else (no `openmoat`, a crash, another exit code, an unreadable answer, no answer in 45 s)
blocks the call (ADR-033). It registers that handler at the highest priority OpenClaw
takes and a second one at the lowest, which returns the parameters the first decided on:
OpenClaw gives each handler the call as it came and runs the `params` of the last one that
returns some, so a change another plugin returns in between is undone (ADR-041).
`openclaw.json` is JSON5; OpenMoat reads it with its own
JSON5 reader (`crates/openmoat-cli/src/json5.rs`) and writes it back as plain JSON, and
refuses to write a file with comments. The lock pins it without `mcp.servers`, whose
servers are pinned one by one with the other hosts' (ADR-026); it records that form per
file (`pinned_forms`, `integrity/forms.rs`), so only OpenClaw's own file is pinned so
(and Hermes Agent's `config.yaml` in its own form, below).

pi has no command hook either. OpenMoat's extension (`crates/openmoat-hosts/src/host/pi/integration/openmoat.js`)
is pi's hook file: `openmoat init` writes it whole, with the binary's path, to
`<agent dir>/extensions/openmoat.js` (`~/.pi/agent`, or `PI_CODING_AGENT_DIR`), where pi loads
it on start, and the lock pins it whole (`install/owned.rs`). Its `tool_call` handler runs
`openmoat guard --host pi` with the event (`toolName`, `input`, `toolCallId`,
`parentToolCallId`), the session id, `ctx.cwd`, `ctx.hasUI` and the platform on stdin, and maps
the answer: `deny` (exit 2) to `{ block: true, reason }`, `review` (sent to the extension as `"ask"`) to pi's confirmation dialog,
`allow` or nothing to no result. Anything else (no `openmoat`, a crash, another exit code, an
unreadable answer, no answer in 45 s) blocks the call, and pi blocks a call whose handler
throws. Without a screen (`hasUI` false: print and JSON mode) the call is `PreToolUseNoPrompt`, so
a `review` arrives as a deny that says how to approve it. `openmoat uninstall` deletes the file,
or gives back a file of the person's that `init` backed up.

OpenCode has no command hook either (ADR-040). OpenMoat's plugin
(`crates/openmoat-hosts/src/host/opencode/integration/openmoat.js`) is OpenCode's hook file:
`openmoat init` writes it whole, with the binary's path, to `plugins/openmoat.js` in OpenCode's
configuration directory (`OPENCODE_CONFIG_DIR`, else `$XDG_CONFIG_HOME/opencode`, else
`~/.config/opencode`: `host/opencode/location.rs`, a `Location::Custom` because the XDG
variable names the base of the directory and other programs read it too), where OpenCode loads
it on start, and the lock pins it whole. It exports `{ id: "openmoat", server, setup }`:
OpenCode 1 (1.3.4 and later) calls `server`, whose `tool.execute.before` handler freezes the
call's arguments and sends the hook's `tool`, `sessionID`, `callID` and `args`; OpenCode 2
calls `setup`, whose `execute.before` hook replaces the event's `tool` and `input` with the
checked name and a frozen copy (accessors that throw on assignment) and sends `tool`,
`sessionID`, `agent`, `messageID`, `callID` and `input`. Both add the instance's `directory`
and `worktree`, the MCP server names and the platform, run `openmoat guard --host opencode`,
and map the answer: `deny` (exit 2) to a thrown `Error` whose message is the reason, `allow` or
nothing to a return. The adapter reads the event name (`tool.execute.before` or
`execute.before`) as the API: OpenCode 1 cannot prompt (`HookEvent::PreToolUseNoPrompt`,
`Reviews::on_no_prompt`), so there a `review` arrives as a deny that says how to approve it; OpenCode 2
receives the `review` (as `"ask"`) and puts it to the person through `ctx.permission.assert`, its own
`permission` `evaluate` hook giving the request OpenCode's `ask` effect. Anything else (no `openmoat`, a crash,
another exit code, an unreadable answer, no answer in 45 s) throws too, which blocks the call.
The spec's `InstallSpec::versions` names the oldest version that loads the plugin and the hook
each major runs: `openmoat init` skips an older one, and `status` and `doctor` report it as not
protected and name the hook of a supported one, told by the version the `opencode` on `PATH`
reports (`install/host_version.rs`).

Each of the three plugins also runs `openmoat guard --heartbeat --host <id>` as its host
loads it, which records the time in `loaded/<id>.json` in the state directory and reads
nothing (ADR-042). `status` and `doctor` compare it, and the newest decision the audit log
holds for the host, with the last change that could stop the plugin loading (OpenMoat
writing the plugin file, the host's program on the search path changing) and, where the
spec names a folder the host writes only for a session (`InstallSpec::heartbeat`), with
the host's own writes since: a host that ran without the plugin reporting is not
protected; one that has not run since is a note. A host that runs a hook command gets
the same judgement from its calls alone (ADR-104, `heartbeat/hook.rs`): the last change
is the newest of OpenMoat writing the hook file, it or a settings file its spec names
(`InstallSpec::liveness`) no longer matching the lock's pin, and its program changing;
its session files written since (`Sessions::Known`, or `Sessions::Unknown` with why)
without a call are a warning in `status`, `doctor` and `watch`, never a lower protection
level. The plugins' JavaScript is written
under `// @ts-check` (`crates/openmoat-hosts/jsconfig.json`) and run under Node against a stand-in for each host and for the guard
(`crates/openmoat-hosts/tests/js_plugins/`).

Claude Code calls only reach OpenMoat for tools in the installed matcher
(`crates/openmoat-cli/src/install.rs`); a tool outside it is never seen. `Skill`
and `EnterWorktree` are in it so they are recorded, and left to Claude Code's own
permission flow when unmapped. A hook entry written by an older `openmoat` with a shorter
list is reported as out of date by `openmoat doctor` and `openmoat status`, with "run `moat
init`", which rewrites it in place; until then the entry keeps working for the tools it
names.
Cursor's hook matcher is empty, so every tool reaches `preToolUse`. Cursor's hook
documentation names `Grep` but not `Glob` and gives no file tool's arguments. A
third-party capture shows `Grep` and `Read` send `file_path`; the rest is unverified
(`crates/openmoat-hosts/src/host/cursor/fixtures/README.md`, #138).

## 4. Decision

For each atomic action, the lists are tried in order `deny → allow → review → defer`; the
first list with a match decides that atom. A repository policy's review groups (`repo_review`)
are tried between `deny` and `allow`. If none matches, `defaults` decides (rule id
`default.<kind>` or `default`). A `NetWord` atom (a word that only looks like a host,
outside the programs that name hosts) is matched by `net` rules, but with no match the
catch-all decides it, not `defaults.net` (ADR-025). The verdict for the tool call is the
strictest across its atoms: `deny > review > defer > allow`. `defer` means OpenMoat neither
objects nor vouches: the agent's own permission flow decides. Deny is absolute (ADR-002). A `fetch` atom also
matches `net` patterns and falls back to the `net` default (ADR-017). The decision
carries the rule ids that produced the final verdict and weaker matches as context.

Before deciding, the engine adds egress atoms (`engine/egress.rs`). For each URL a fetch
or network tool opens, MCP URL argument or page a browser opens, web search query, and argv of a command that
connects to a host (with the commands piped into it), it looks for a known token shape
(`openmoat_core::token`, the same list as `openmoat_audit::TOKEN_SHAPES`, matched by
hand since core has no regex engine; `openmoat-audit/tests/token_shapes.rs` keeps the
two in step) and for brokered-secret placeholders. Each one going to a host that is not
its own becomes `@token-egress <service> <host>` or `@placeholder-egress <id> <host>`,
which the default policy's `token-egress` and `placeholder-egress` deny. The token
itself never goes into an atom, so it never reaches a reason. The same text is scanned
for personal data (`personal.rs`, one linear pass over the bytes, ADR-052):
a payment card number or ten or more distinct mail addresses going to a host other than
this machine becomes `@pii-egress card <host>` or `@pii-egress emails <host>`. The engine
keeps such an atom only where a policy rule names it, so a policy without one decides
as before; the default policy's `card-egress` denies `card`.

### Resolvers

The engine needs two facts that live on the filesystem. `openmoat-core` defines a trait
for each and the CLI implements it:

| Trait | ADR | Implementation | What it adds |
|---|---|---|---|
| `ProgramResolver` | ADR-008 | `environment.rs` (`Snapshot`) | The first word of each command is resolved through the search path recorded at `openmoat init` (`environment.json`), not the hook's inherited `PATH`. A pinned program (policy `executables:` or the snapshot) that now resolves elsewhere is a deny with rule `executables` |
| `PathResolver` | ADR-009 | `realpath.rs` (`FsPathResolver`) | Every `fs.read`/`fs.write` path is also checked at its symlink-resolved location; both are evaluated and the strictest wins. New files resolve through their deepest existing ancestor. `read_dir` lists the directories an unquoted glob operand searches, so every path it names is checked too (`expand.rs`, POLICY.md §4) |

Patterns naming `${project}` or `~` are compiled for both the written and the resolved
spelling of the root, so a project under macOS `/tmp` → `/private/tmp` matches either
way. `openmoat policy check` uses the same resolvers (the snapshot only when an
installation exists) and, against the installed policy, the same lock check.

### Policy compiler

ADR-019 makes `policy.yaml` the single source for every enforcement point.
`openmoat_core::ir::lower(policy, ctx)` derives the `Enforcement` IR from the same policy
and `EvalContext` the engine compiles. The engine is the hook backend. Claude Code's,
Codex's and Cursor's sandbox settings (§13) and the Lightweight tier's Seatbelt profile
and Landlock rules (§14) are generated from the IR. The egress proxy decides hosts
through the engine (§12).

| IR part | Contents |
|---|---|
| `fs.read`, `fs.write` | per kind: a default (`allow`/`deny`), deny rules, allow rules. Each rule is one policy group's list, expanded like the engine's patterns (both root spellings, `!` exclusions kept) |
| `egress.net`, `egress.fetch` | the same for hosts. `fetch` takes rules from `fetch` and `net` lists. Both always deny `moat.cloud-metadata` (ADR-020) |
| `secrets` | one entry per policy `secrets:` item (ADR-020), carrying `id`, `host`, `header`, `source` and `plain_http` for OS backends to read without the policy |
| `limits` | empty until the policy schema defines process limits |
| `decide_only` | rule ids per kind the IR cannot carry: `shell`, `env.read`, `env.set`, `mcp`, and `executables` program names; `fs.read` and `fs.write` for `hook_only` deny groups, whose paths OS layers leave to the other rules (ADR-034) |
| `losses` | every place the IR is stricter than the hook, with a message |
| `allowances` | where OS layers may be wider than the hook: `sandbox.read_roots` (ADR-021). Kept out of `fs.read`, so the IR's own verdicts never widen; `Checker::check_os` applies them after the deny rules |

Per access the IR applies deny rules, then allow rules, then the default.
`ir::Checker` is that reference evaluation.

**Lowering never widens.** `defer` lowers exactly like `review` (ADR-025). A `review` default lowers to deny. A `review` rule disappears
under a deny default, where the outcome is the same. Under an allow default it becomes a
deny rule, which also denies where an allow matches. Each case is a loss.

Two tests prove agreement with the engine:
- `tests/ir_consistency.rs` checks every fs, net, fetch and patch conformance fixture.
  The IR verdict on the engine's own atoms (`CompiledPolicy::atoms`, symlinks included)
  must equal the engine verdict, with `review` and `defer` read as deny.
- `tests/ir_never_widens.rs` lowers generated policies and checks that an IR allow is
  always an engine allow.

One test checks the OS backends against the IR: `sandbox/differential.rs` evaluates the
generated Seatbelt profile (a small SBPL reader) and the Landlock grants for the default
policy and for policies with braces, classes, `?` and `!` exceptions, on paths drawn from
their patterns, against `Checker::check_os`. Where a backend is wider, its report must
name the path as an allowance; where it is narrower, it must report a loss.
Each host backend's tests do the same for the output the host applies itself, read as the
host documents it (`sandbox/<format>/tests/differential.rs`: Claude Code's settings, Codex's
permissions profile, Cursor's `sandbox.json`), and `sandbox/differential/grant_masks.rs`
for the masks `bwrap::grant_masks` adds inside `openmoat run`'s grants on Linux (on samples made
on disk, since a mask covers only what exists), where every deny rule's literal path inside
a grant must be denied, not only reported.

`openmoat policy compile` prints the IR.

## 5. Hook responses and exit codes

| Host event | Response | Exit |
|---|---|---|
| Claude Code, Continue CLI `PreToolUse` | `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":…,"permissionDecisionReason":…}}`; nothing for a `defer` | 0, or 2 on deny |
| Codex `PreToolUse` | nothing for `allow` and `defer` (Codex accepts `allow` only with `updatedInput`); `permissionDecision: "deny"` otherwise (a `review` as a deny that says how to approve) | 0, or 2 on deny |
| Cursor `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`, `preToolUse` | `{"permission":…,"user_message":…,"agent_message":…}` | 0, or 2 on deny |
| OpenClaw `before_tool_call` (OpenMoat's plugin) | `{"decision":…,"reason":…}`; nothing for a `defer` | 0, or 2 on deny |
| GitHub Copilot CLI `preToolUse` | `{"permissionDecision":…,"permissionDecisionReason":…}`; nothing for a `defer` | 0, or 2 on deny |
| pi `tool_call` (OpenMoat's extension) | `{"decision":…,"reason":…}`; nothing for a `defer` | 0, or 2 on deny |
| Gemini CLI `BeforeTool` | `{"decision":"allow"}`, or `{"decision":"ask"\|"deny","reason":…,"systemMessage":…}`; nothing for a `defer` | 0, or 2 on deny |
| OpenCode 1 `tool.execute.before` (OpenMoat's plugin) | `{"decision":…,"reason":…}` (a `review` as a deny); nothing for a `defer` | 0, or 2 on deny |
| OpenCode 2 `execute.before` (OpenMoat's plugin) | `{"decision":…,"reason":…}`; nothing for a `defer` | 0, or 2 on deny |
| Hermes Agent `pre_tool_call` | `{}` for `allow`, nothing for a `defer`, `{"action":"approve","message":…,"rule_key":…}` for a `review` (Hermes's own approval prompt), `{"decision":"block","reason":…}` for a deny | 0, or 2 on deny |
| Cline CLI `PreToolUse` (OpenMoat's script) | `{}` for `allow`, nothing for a `defer`, `{"cancel":true,"errorMessage":…}` for a `review` and a deny | Cline reads stdout only, never the exit code |
| Antigravity CLI `PreToolUse` | `{"decision":"allow"}` for `allow` and a `defer` (`decision` is required), `{"decision":"force_ask","reason":…}` for a `review`, `{"decision":"deny","reason":…}` for a deny | 0, or 2 on deny |
| goose `PreToolUse` (OpenMoat's plugin) | `{"decision":"allow"}` for `allow`, nothing for a `defer`, `{"decision":"block","reason":…}` for a `review` and a deny | 0, or 2 on deny |
| Claude Code `ConfigChange` | `{}` or `{"decision":"block","reason":…}` | 0, or 2 on block |
| Claude Code `SessionStart` | nothing; the session's credential for `openmoat proxy` is appended to `CLAUDE_ENV_FILE` (ADR-044) | 0, or 2 when no credential could be written |
| Claude Code `SessionEnd` | nothing; the end is recorded, after which `openmoat proxy` refuses the session's earlier credentials (ADR-150) | 0 (Claude Code reads neither) |

Every adapter sends OpenMoat's `review` as its host protocol's word (`"ask"`) through one
function in `openmoat-hosts`, `wire::host_verdict`, so the verdict's name never reaches a host.

A `defer` (ADR-025) writes no output for Claude Code, Codex and the Continue CLI and
exits 0, so the host's own permission flow runs as it would without OpenMoat. Cursor's
`beforeShellExecution` and `beforeMCPExecution` receive it as `"ask"`, which is Cursor's own
prompt; on `preToolUse` and `beforeReadFile`, which cannot prompt, `Host::decided`
records and answers it as `review` (below). `guard` prints no trace line for a `defer`.

A `review` is put to the person by the host's own prompt; OpenMoat has no prompt of its own. Codex cannot prompt:
its `PreToolUse` rejects `permissionDecision: "ask"` as unsupported and then runs the
call. So for Codex a `review` is sent as a `deny` (exit 2) whose reason says to approve
it with `openmoat` or `openmoat allow --last`. Cursor's `preToolUse` and `beforeReadFile` get the
same treatment. The audit log keeps the `review`, which is what `--last` finds
(`Host::answer`); it approves a shell command or the exact files of a file action.

The Continue CLI (`cn`) cannot prompt either. The released `cn` (1.5.47) loads hooks but
fires no event (THREAT_MODEL, "The Continue CLI"), so this adapter is ready for a release that does: `cn` merges
hooks from `~/.claude/settings.json` and `.claude/settings.json` with its own files.
Its runner (`extensions/cli/src/hooks/hookRunner.ts` in continuedev/continue) blocks
only on exit 2, `decision: "block"` or `permissionDecision: "deny"`, so an `"ask"` would
run the call. `guard --host claude-code` treats a call as host `continue` when
`CONTINUE_PROJECT_DIR` is set (`cn` sets it for every command hook; Claude Code never
does) or when the payload's `transcript_path` is empty (`cn` keeps no transcript file;
Claude Code always sends a path). Either sign is enough, because a Claude Code call
mistaken for `cn` only turns a review into a deny. For `continue` a `review` is sent as a
`deny` with the same `openmoat allow --last` instruction as for Codex, and the audit log
records host `continue` with the `review`. Everything else is decided as for Claude Code
(`Host::sender`, `crates/openmoat-hosts/src/host/continue_cli/fixtures/`, built from `cn`'s hook source).
`continue` is not in `Host::ALL`: it has no hook file of its own to install.

Cursor prompts on `"ask"` for `beforeShellExecution` and `beforeMCPExecution` only
(<https://cursor.com/docs/hooks>: `ask` is an output of both, and its shell example asks
for permission with it). For `preToolUse` the same page says `ask` is "accepted by the
schema but not enforced", so the call runs, and `beforeReadFile` takes only allow or
deny. The Cursor adapter marks those two events `HookEvent::PreToolUseNoPrompt`, and a
`review` there is sent as a `deny` (exit 2) whose reason says to approve it with `openmoat` or
`openmoat allow --last`, which approve the exact file. The audit log keeps the `review`.

Gemini CLI reads only `deny` (or `block`) and `ask` from a `BeforeTool` hook
(`packages/core/src/scheduler/hook-utils.ts`, `@google/gemini-cli` 0.65.0). A `review`, sent as `"ask"`,
forces its own confirmation, also where its policy, auto-edit or YOLO mode would run
the call; `allow` and no output both leave the call to its policy, so an `allow` there
skips none of Gemini CLI's confirmations and a `defer` writes nothing. Gemini CLI parses
stdout as JSON whatever the exit code, so the deny document and exit 2 agree. It has no
fail-closed key: a hook that times out, is killed or exits 1 lets the call run, and one
that exits with another code and prints something blocks it. On Windows it runs the
hook command with PowerShell, so the entry quotes the binary after `&` and exits 2 when
PowerShell cannot run it (`openmoat-hosts/src/host/gemini_cli/hook_file.rs`).

Hermes Agent runs a `pre_tool_call` shell hook from its `config.yaml` (YAML, which Hermes
rewrites itself, comments kept): `openmoat init` adds one entry, `command`, `timeout: 60`
and `fail_closed: true`, with no `matcher`, as text (`HookLayout::Yaml`,
`openmoat-hosts/src/wire/hook_file/yaml.rs`): only the entry's lines are added or taken
out, and the result must parse to the document the `HookFile` edit gives, or nothing is
written and `init` prints the entry to add by hand. Hermes runs the hook only once its
exact command is approved in `shell-hooks-allowlist.json` beside it, so `init` writes
that approval too (`InstallSpec::consent`, a `ConsentFile`, `install/consent.rs`), the
lock pins it with the hook file, and `status` and `doctor` report a hook it does not
approve (`HookState::Unapproved`). The lock pins `config.yaml` in its host's pinned form
(`pinned_forms`), read as YAML: without `mcp_servers` and the keys Hermes rewrites for a
person's choice. The reply is `{"decision": "block", "reason"}` and exit 2 for a deny,
`{"action": "approve", "message", "rule_key"}` for a review, which Hermes puts to the
person in its own approval prompt, `{}` for an allow and nothing for a defer. Hermes
approves a review unseen in YOLO mode, with `approvals.mode: off` and in unattended modes
set to `approve`; the spec's `Reviews::unseen` names what shows that (`HERMES_YOLO_MODE`, the
settings in `config.yaml`), and `guard` (`commands/guard/unseen.rs`) then marks the call
`HookEvent::PreToolUseNoPrompt`, so its review is a deny with the `openmoat allow --last`
instruction. The payload's `cwd` is the Hermes process's, not the session's, so the
adapter holds a file tool's relative path for review (`unchecked`).

Claude Code sends its session's `permission_mode` with `PreToolUse`. Two modes put no
question to a person: `bypassPermissions` skips Claude Code's prompts and `dontAsk`
denies whatever would prompt. For these the adapter marks the call
`HookEvent::PreToolUseNoPrompt`, and a `review` is sent as a `deny` with the same
`openmoat allow --last` instruction; the audit log keeps the `review`. A `defer` stays a
`defer` (Claude Code decides it as its mode says). Every other mode, `auto` included,
receives the `review` as `"ask"`.

Codex's `PermissionRequest` hook does not change this (#178, checked against
openai/codex `ff9ab4a` and codex-cli 0.160.1). Codex runs it only from
`Session::request_approval` (`core/src/tools/approvals.rs`), after its own approval
policy and sandbox have decided to prompt. The hook can answer allow, deny or nothing;
nothing shows Codex's prompt. No hook can send a call into that path, so a `PreToolUse`
`"ask"` that let the call through would run unprompted whenever Codex itself does not
prompt. `openmoat init` therefore does not install `PermissionRequest`. `guard` refuses that
event as a wrong event (deny, exit 2, reason on stderr), which Codex reads as a deny
(`crates/openmoat-hosts/src/host/codex/fixtures/permission-request-shell.json`, built from Codex's
`permission-request.command.input.schema.json`). Exit codes follow
ADR-004 and ADR-015: 0 allow, defer or review, 2 deny, 3 unresolved review from `openmoat policy
check`, 64 usage or configuration error. `openmoat run` exits 1 when the agent it started
exits non-zero; never 2 or 3. `guard` never exits 64: an argument it cannot
parse is a deny with exit 2, because Claude Code and Codex proceed on any other
non-zero exit. Cursor is fail-open unless a hook sets `failClosed: true`, so
`openmoat init` sets it on every Cursor hook. Claude Code 2.1.295 and later block a call
whose hook fails to start, crashes, exits other than 0 or 2, or times out when the hook
sets `"onFailure": "block"` (<https://code.claude.com/docs/en/hooks>, "Block the action
when a hook fails"). `openmoat init` writes it on its `PreToolUse` entry when every
Claude Code found reports 2.1.295 or later, the version its spec's `HookFailure::flag_since`
names (`install/on_failure.rs`, for any host whose `HookSpec::block_on_failure` entries
ask for it): `--version` of each of its programs on `PATH` (`ProcessSpec::names`, 5 s at
most, asked once per command), and the
version in each editor's `extensions.json` for the copy the VS Code extension bundles
(`install/bundled.rs`, from `HostSpec::bundled`; nothing is run). `status` and `doctor`
then report an entry without it as out of date. With an older copy, or none found, the
key is left out and `doctor` warns. A key already there is kept, so a shell without `claude` never takes it
away. Codex has no such key: a failed hook "continues the tool call"
(<https://learn.chatgpt.com/docs/hooks>).

## 6. Self-protection

- **Policy lock** (ADR-006). `~/.moat/policy.lock` pins SHA-256 digests of the policy,
  `environment.json`, `approvals.json`, `policy.d/approved.yaml`, `trust.json` and every
  hook file OpenMoat installed, keyed by location so a swap for a symlink is a
  modification. One of those state files that is missing when the lock is written
  (`trust.json` before the first `openmoat trust`, or a file a person accepted as
  deleted) is pinned as `absent`, so a file that appears there later is drift rather
  than read unpinned. A hook file whose host's spec lists `unpinned_keys` is pinned by
  the canonical JSON without them: Claude Code's `settings.json` without its top-level
  `theme` key, which Claude Code writes itself on first run (#287); a
  file that does not parse is drift, and a whole-file digest from an older lock still
  verifies until the next re-pin. The lock also pins the part of Codex's `config.toml` that holds OpenMoat's sandbox profile
  (§13). It is verified on every `guard` call. For each pinned JSON or TOML file the
  lock also records a digest per top-level key, so drift (in `guard` reasons, `doctor`,
  and `doctor --accept` before it re-pins) names the keys that were changed, added or
  removed: `settings.json was modified: changed hooks; added theme`. A lock written
  before that, or a file that no longer parses, gives the plain `was modified`. The lock
  records the host that owns each hook file (`hook_owners`), and only that host's spec
  says which of its keys may drift (`integrity/owner.rs`): a file is never read as
  Claude Code's by its name, so another host's `settings.json` drifts on any change. A
  lock written before the owners were recorded reads a file in `.gemini` as Gemini CLI's
  and any other `settings.json` as Claude Code's, as it did, until a re-pin, which
  keeps such an owner only for a file this shell installed as that host's hook file
  or one exactly at its host's `<dir_name>/<config_file>` and pins any other by its
  bytes (ADR-092). A relaxed key matches by its path's names, so a top-level key
  literally named `permissions.allow` is drift. For Claude Code's
  `settings.json`, whose spec compares its keys one by one (`RelaxedCheck::ByKey`), the
  lock also records a digest per key of `permissions`. With them, `guard` (and `openmoat
  policy check`) keep deciding while the only drift is in the allowlist of Claude Code's
  spec (`claude_code/settings.rs`, checked by `integrity/relaxed.rs`): display and reply toggles
  (`language`, `outputStyle`, `spinnerVerbs`, …; not `autoMode`, whose rules decide
  which calls Claude Code's auto mode runs unasked), the model the person
  switches to (`model` as a string, `switchModelsOnFlag` as a scalar) and Claude Code's own
  permission lists and a mode that keeps its prompts (`permissions.allow`, `ask`, `deny`,
  `blockReadsOutsideWorkingDirectories`, and `defaultMode` set to `default`, `plan` or
  `dontAsk`, or removed). They change only Claude Code's own prompts; the hook still
  decides every call. A `defaultMode` of `acceptEdits`, `auto`, `bypassPermissions` or
  any other value runs deferred calls unasked, and `additionalDirectories` widens what
  Claude Code's sandbox lets commands write, so either denies like other drift. A `deny` list that
  lost a rule OpenMoat wrote (recorded as `claude_rules` in `hosts.json`), any other or
  unknown key (`hooks`, `env`, `apiKeyHelper`, `statusLine`, plugin, MCP and `sandbox` keys),
  a file that no longer parses or is a symlink, a lock without the `permissions` digests,
  or drift in any other pinned file still denies every call. Allowlisted drift stays
  drift: `status` and `doctor` report it until a person re-pins, the commands that
  re-pin still refuse while it is there, and `openmoat proxy` and `openmoat run` still refuse to
  start. A host's spec can list keys of its own hook file compared by the rest of the
  file (`RelaxedCheck::Rest`, `integrity/spec_keys.rs`): Gemini CLI writes its
  `settings.json` itself for a new model, theme, sign-in method or display toggle
  (`gemini_cli/settings.rs`: `model.name`, `ui.theme`, `security.auth.selectedType`,
  `general.vimMode`, `ide.hasSeenNudge` and display-only `ui.*` keys, each a string or
  a boolean). For such a file the lock also pins the digest of the file with those
  keys taken out (`relaxed_rest`); drift whose rest still has that digest is decided
  through and reported. A value of another shape, any
  other key (`hooks`, `hooksConfig`, `tools`, `mcpServers`, `security.folderTrust`,
  `context`, `advanced`, an unknown one), a file with comments or that no longer
  parses, a link, or a lock without the rest's digest still denies every call.
  Only a person re-pins: `openmoat init`, or
  `openmoat doctor --accept`, `openmoat allow`, `openmoat policy edit`, `openmoat secret`, `openmoat trust` and `openmoat sandbox sync` from an
  interactive terminal.
- **ConfigChange veto.** Claude Code reports settings changes; while any pinned file
  no longer matches the lock, every change is blocked for the session, unless all of
  that drift is allowlisted settings drift, which loads. Codex and Cursor have no such
  event, so there the next tool call is denied instead. A `/settings-review` accept
  writes the new contents to `<file>.proposed-<8 hex>`, fires `ConfigChange` for that
  copy and renames it over the file only if no hook blocks; when `<file>` is pinned,
  the copy is blocked unless the file still matches the lock and the copy's bytes equal
  the pinned ones, so a reviewed edit of a pinned file cannot pass the hook. A project's
  `.claude/settings.json` and `.claude/settings.local.json` are not pinned: they come
  from the repository. A change of one (source `project_settings` or `local_settings`)
  is read and blocked with `project-settings` when it sets a key that turns hooks off,
  runs a program or redirects the agent, or cannot be parsed (`project_settings.rs`);
  `openmoat doctor` and `openmoat status` warn about such a file in the current project, which
  Claude Code loads at session start without a `ConfigChange`. For the project files the
  policy only reviews (Codex's `.codex/config.toml`, pi's `.pi/settings.json`,
  OpenCode's `opencode.json[c]` and `.opencode/opencode.json[c]`), the guard works out
  the content a write leaves (the whole file a `Write` sends, an `Edit` replayed on the
  file as ADR-048 does, an `apply_patch` replayed by `openmoat_core::patch_replay`) and
  denies it with `project-settings` when the host's reader says it turns the hook off
  (`project_settings/written.rs`, `SettingsReader::project_switched_off`). A shell
  command cannot be replayed, so one that creates or replaces such a file where the
  host would load it, for a host OpenMoat is set up for, is denied with the same rule
  (`openmoat_core::replaced_files`, `shell/replaced.rs`; ADR-072).
- **`kernel-self` rules.** The default policy denies agent writes to the state and
  host directories (also where `MOAT_HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME` or
  `CURSOR_CONFIG_DIR` moved them, and where `openmoat init` recorded them in `hosts.json`), hook
  files and any `bin/openmoat` or `bin/moat` (`moat` is the command's name up to 0.7.0,
  installed beside `openmoat` for a few releases; it runs the `openmoat` next to it), and
  denies `openmoat allow|doctor|edit|init|policy|secret|trust|uninstall`, `openmoat sandbox
  sync`, `openmoat proxy install|uninstall`, `openmoat mcp accept|wrap|unwrap` and
  `openmoat audit anchor` from an agent, by either name, including under pseudo-terminal
  wrappers (ADR-011, ADR-014). It also denies agent reads of the state beside the
  policy (`audit.db*`, `policy.lock`, `hosts.json`, `approvals.json`, `trust.json`,
  `allowed_signers`, `mcp/`), and every host sandbox and `openmoat run` profile carries the
  same read denies; `policy.yaml` stays readable. Nothing that decides needs those reads
  from inside a sandbox: host hooks run outside the host's sandbox, an `openmoat guard`
  inside `openmoat run` relays the payload to the `openmoat run` process outside before it
  touches OpenMoat's home (ADR-028), and the commands that read them (`show`, `status`,
  `doctor`, `audit`) are a person's, run outside any sandbox.
- **Signed policy** (ADR-031, `signing.rs`, `packs.rs`). `openmoat policy trust-key` adds an
  OpenSSH key to `allowed_signers` for the namespaces `openmoat-repo-policy` (repository
  policies, ADR-037) and `openmoat-pack` (packs, ADR-036); `openmoat policy
  install` checks a pack's detached signature in `openmoat-pack` with the system `ssh-keygen -Y verify`
  (resolved through `environment.json`) before copying it to `policy.d/packs/` and
  recording it in `packs.json`. `Home::load_policy` merges every pack `packs.json` lists
  under `pack:<name>:` ids, only while the lock pins `packs.json` and each pack still has
  its recorded SHA-256. Those files are pinned only by `trust-key`, `install` and
  `remove` (`integrity::signing_files`); other re-pins keep the pins without adding them.
  With `require_signed_repo_policy: true`, `repo.rs` trusts a repository policy only
  when its `policy.yaml.sig` verifies against `allowed_signers`; a `trust.json` record
  alone no longer counts (`repo::is_trusted`).
- **Terminal check.** `openmoat allow`, `openmoat policy edit`, `openmoat secret`, `openmoat trust`, `openmoat uninstall`, `openmoat doctor --accept`,
  `openmoat sandbox sync`, `openmoat policy upgrade`, `openmoat policy migrate`, `openmoat policy install`/`trust-key`/`remove`,
  `openmoat audit anchor`, `openmoat mcp accept`/`wrap`/`unwrap` and
  `openmoat proxy install`/`uninstall` refuse to
  run without a terminal (`terminal.rs`). They also refuse when an agent host (`claude`,
  `codex`, `cursor-agent`, `cn`, `copilot`, `gemini`, `openclaw`, `pi`, `opencode`, the Cursor
  editor's `Cursor Helper` processes on macOS) or `openmoat` itself (`openmoat run`) is among their parent processes,
  or when those cannot be read (`terminal/ancestry.rs`: `/proc` on Linux, `/bin/ps` on
  macOS; not checked on Windows yet), and the home screen offers no approval there.
  Their answers are read from the controlling terminal (`/dev/tty`), not stdin. The
  debug-only `MOAT_ASSUME_TTY` override exists for tests; release builds do not contain it.
- **Stable hook path** (ADR-016). Hooks run the package manager's stable link to
  `openmoat`, not a versioned file an upgrade deletes; `doctor` and `status` name a hook
  whose binary is missing or is a different `openmoat`.

## 7. Audit log

`~/.moat/audit.db` is SQLite in WAL mode, created with mode 0600 on macOS and Linux
(on Windows it keeps the permissions it inherits from its directory, by default inside the
user's profile; OpenMoat sets none of its own there), with one `events`
table (time, host, session, call id, working directory, tool, action, verdict, rules,
reasons, latency). Every governed and ungoverned call is recorded. `Store::record`
redacts every text the agent can influence (each string of the action, the reasons,
the working directory) in one place, so guard rows, proxy rows and exports are all
covered; host, session and call ids and the tool name come from the host and are
stored as sent. Redaction is two passes (`crates/openmoat-audit/src/redact.rs`):

1. **Exact values.** The values of the policy's brokered secrets (`secrets:`) are
   replaced by `[redacted]` wherever they occur, in any letter case (the proxy
   records host names lowercased), whatever their format. All values are matched by
   one automaton, so the cost is linear in the text. Values shorter than 8 bytes
   (`MIN_SECRET_LEN`) are not matched this way: they occur in ordinary text too. The
   proxy masks every value it holds. `openmoat guard` masks, in every call the policy
   decides, the values it can read, those with a `file` or `env` source; it does not
   start the keychain tool per call, and it skips a source it cannot read. Rows of an
   ungoverned tool, a settings change or a call refused for lock drift are written
   before or without loading the policy and get the patterns only.
2. **Patterns.** Bearer and basic auth, `key=value` and quoted `"key": "value"`
   credentials, `-u user:password`, common token shapes, URL passwords, and the
   shapes of `redact/programs.rs`: the password flags of well-known programs, each
   only as that program's flag (`mysql -p<pw>`, `sshpass -p`, `docker login -p`,
   `redis-cli -a`, `openssl -k`/`-pass pass:`, `zip -P`, `htpasswd -b`, `aws configure
   set aws_secret_access_key`), upper-case environment names ending in a credential
   word (`PGPASSWORD`, `MYSQL_PWD`, `OPENAI_KEY`; a `$VAR` or path value is kept),
   `Cookie:` values, Slack and Discord webhook paths, and a URL user part that is a
   key (20+ characters with a digit, as a Sentry DSN's). A few
   matches are kept because they hold no credential (`redact/judge.rs`): a name whose
   last part is `count`, `file`, `path`, `dir`, `name`, `id`, `len`, `length`,
   `size`, `type` or `url` (`token_count=`, `--token-file=`); a `-u` drive path or
   `uid:gid` outside an HTTP client (`python -u C:\x`); prose after `Bearer` or
   `Basic` (`bearer authentication`). Anything else that matches is masked.

The policy has no other declaration of secret environment variables: `env-secrets` is
a list of names the agent may not read (it includes `AWS_REGION`-style names), not of
values to mask. `show`, `replay` and `report` read the log; nothing leaves the machine
unless a person runs `openmoat audit export` or accepts a live delivery configuration
(below).

**Live delivery** (ADR-081, `crates/openmoat-cli/src/delivery.rs` with
`delivery/{config,state,flush,send,sign,detach}.rs`, bodies in
`crates/openmoat-audit/src/delivery.rs` and `delivery/otlp.rs`, the request in
`crates/openmoat-proxy/src/post.rs`). The log is the queue: each sink of
`~/.moat/delivery.yaml` keeps a cursor in `~/.moat/delivery/<sink>.json`, and a run
sends the chained events after it (`Store::export_after`), each text masked again
(`delivery::Delivered::of`), as OTLP/HTTP JSON logs or a webhook body signed with
HMAC-SHA-256. The guard sends nothing: after answering, when the file exists, it starts
`openmoat audit deliver flush --background` detached (no standard streams, its own
process group, a cleared environment) unless `delivery/run.lock` is held or
`delivery/hold` says no sink is due. The file is a pinned state file (§6) and is honoured
only while its bytes match the lock; its keys come from files in the state directory or
the keychain. A sink more than `max_backlog` events behind skips the oldest, records
`audit-delivery-overflow` (host `audit-delivery`, verdict `defer`) and sends the gap with
its next request. Retryable answers wait 5 s doubling to 15 min; other errors pause the
sink until a person's `flush`.

**Hash chain** (schema 2, `crates/openmoat-audit/src/store/chain.rs`). Each event also
stores `prev_hash`, the `hash` of the event before it, and `hash`, the lowercase hex
SHA-256 of its canonical encoding. The encoding (version 1) is the concatenation of:
the domain tag `moat-audit-chain-v1` as a string; `id` and `ts_ms` as integers;
`host` and `session_id` as strings; `call_id` and `cwd` as optional strings; `tool`,
`action`, `verdict`, `rules` and `reasons` as strings, exactly as stored (the redacted
JSON text for `action`, `rules`, `reasons`); `latency_us` as an integer; `prev_hash`
as a string. An integer is 8 bytes big-endian; a string is its UTF-8 byte length as
8 bytes big-endian followed by the bytes; an optional string is `0x00` when absent,
else `0x01` and the string. The first chained event's `prev_hash` is 64 zeros. The
encoding hashes stored cells, not re-serialised values, so a later build that
serialises actions differently still verifies old events; changing the encoding
needs a new domain tag.

`guard` appends in one `BEGIN IMMEDIATE` transaction: read the newest event's id and
hash, insert the next event with `id + 1` linked to it, commit. Concurrent `guard`
processes serialise on SQLite's write lock (busy timeout 2 s), so the chain never
forks; a write that fails or times out is a `kernel-error` deny as before. The
transaction adds about 0.1 ms to a guard call. `openmoat doctor` re-hashes the whole log
oldest first (about 0.15 s per 100 000 events) and reports the first event that was
edited (contents do not match its hash), unlinked (an event before it was deleted or
inserted, or events were reordered) or unhashed, or whose audit-key MAC is missing or
wrong (below), and exits 64.

**Keyed chain** (schema 12, `crates/openmoat-audit/src/key.rs`,
`crates/openmoat-cli/src/audit_key.rs`, ADR-101). The hash alone is unkeyed: whoever can
write the file can edit an event and recompute every hash after it. So each event also
stores `mac`, the lowercase hex `HMAC-SHA-256(key, "openmoat-audit-mac-v1\n" || hash)`
under a per-install key in `~/.moat/audit.key`. The hash commits to every cell and,
through `prev_hash`, to every event before it, so one MAC per event authenticates the
chain up to it; the hash, exports and anchors stay as they were. The key file holds two
lines: the key as 64 hex characters, and `after <id> <hash>`, the newest event when the
key was made and its chain hash (`none` for an empty log). Events up to `after` were
written before the key and verify by their hashes only; every later event must carry a
MAC that matches, and event `after` must still be there with that hash
(`key_start_changed`, or `truncated` when the log ends before it). The start lives in
the key file, not the database, so someone who can write the database but not the key
can neither strip the MACs and move the boundary, nor drop the keyed events and
rewrite those before the key. The file is made like `proxy.key`: 32 random bytes,
written once and private to the account (`home::write_private_new`, through a temporary
`audit.key.<pid>.<nanos>.tmp`), refused when others may read or replace it
(`key_file::read`, whose advice for this key never says to remove it alone), and denied
to agents by `kernel-self` (`audit.key*` for reads, so the temporary file and kept old
keys too; every write under `~/.moat`) and the host sandboxes generated from it.

Every writer of events opens the log through `audit_key::open_existing` (`init`:
`audit_key::open`). A key is made only for an empty log, by the writer whose own open
upgraded the log to version 12 (it added the MAC column; a version set back by hand
keeps the column), or by a person's `openmoat init` when no event is past version 12's
mark (`meta.unkeyed_last_id`). Any other writer that finds no key waits half a second
for a concurrent upgrade, then records nothing, as does one with a key it cannot read,
or one whose log ends before the key's start or changed it: the call is a
`kernel-error` deny like any call that cannot be recorded, and `openmoat doctor` names
the cause, and reports a missing key whenever a version-12 log holds events, whatever
the mark says. Making a key in any writer would let whoever can write the database
strip the MACs, move the mark, delete the key and have a new one made. Recovery is a
person's: put the key back, or move the log aside as evidence and run `openmoat init`,
which starts a new log with a new key and keeps the old one as `audit.key.<ms>.old`
(private to the account), saying so. A trigger (`events_keyed`) refuses an insert past the mark
without a MAC, so a long-running process of an older build (a standalone `openmoat
proxy`, an `openmoat mcp proxy`) that opened the log before the upgrade fails closed
until restarted instead of appending events that read as rewritten. Read-only handles
(`Home::open_audit`) carry the key when it can be read; without it, `verify_chain`
stops at the first keyed event (`key_unavailable`), since on this machine nothing
after it can be vouched for. A database below version 12 still opens read-only and
verifies as before.

**Signed checkpoints** (`crates/openmoat-audit/src/checkpoint.rs` with
`checkpoint/{merkle,note,encoding}.rs`, `store/checkpoint.rs`,
`crates/openmoat-cli/src/audit_signing.rs`, ADR-110). A checkpoint states how many
chained events the log holds and the RFC 6962 Merkle root over them, signed with an
Ed25519 key separate from the audit key, so anyone with the public key can check it
without the audit key. The leaves are the chained events (an export's rows) in id order,
each leaf's data the 32 bytes of its chain hash; a leaf hashes as `SHA-256(0x00 ||
data)`, a node as `SHA-256(0x01 || left || right)`. The text is C2SP's `tlog-checkpoint`
(origin, tree size, base64 root) in a `signed-note` (a blank line, then `— <name>
<base64(key id || signature)>`); the key's name and the origin are
`openmoat.dev/audit/<first 16 hex of SHA-256(public key)>`, and the verifier key is
written `<name>+<hex key id>+<base64(0x01 || key)>`. The key is the seed in
`~/.moat/audit.key.ed25519`, made like the audit key (private to the account, through
`audit.key.ed25519.<pid>.<nanos>.tmp`, `key_file::read`, `kernel-self`'s `audit.key*`)
and only by a person's `init`, `audit anchor` or `audit checkpoint`. The guard signs one
at every 1000th event when the key is there, best effort, from the Merkle frontier (the
roots of the perfect subtrees) kept in `~/.moat/checkpoints/frontier`, rebuilt when its
last event is gone or changed; `audit anchor` and `audit checkpoint` read the whole log
and refuse a broken chain. Checkpoints are kept as
`~/.moat/checkpoints/<size>-<8 hex of the key's name>.txt`. `audit verify --checkpoint
--pubkey` checks the signature, then the export's chain, then the root over its first
`size` lines (`holds`, `differs`, `truncated`, `not_whole_log`); `doctor` shows the
public key and checks the newest checkpoint against the log. The chain encoding and the
schema do not change.

**Witnessed checkpoints** (`checkpoint/{proof,witness}.rs`, `Store::leaves`,
`crates/openmoat-cli/src/audit_witness.rs`, `commands/audit/witness.rs`, ADR-142). A
person's `audit checkpoint --witness <url>` posts a C2SP `tlog-witness` `add-checkpoint`
request to `<url>/add-checkpoint` through `openmoat-proxy`'s `Poster` (`https`, or
`http` to loopback only): `old <size>`, the RFC 9162 consistency proof from that size
(at most 63 base64 hashes, from `Store::leaves`), a blank line and the signed note. It
starts from `old 0`; a `409` answer's body names the size the witness holds, and the
request is made once more from it. A `200` answer's lines must be signature lines (at
most 16) and one must be an Ed25519 cosignature (type `0x04`, over `cosignature/v1`,
`time <seconds>` and the checkpoint's text; key id `SHA-256(name || "\n" || 0x04 ||
key)[:4]`, blob `key id || 8-byte time || signature`) by a key in
`~/.moat/witnesses.json`; the lines are then added to the checkpoint's file. `422`, `403`
and `404` are refusals the command explains. The witness keys are written only by the
person-only, gated `audit witness add` and `remove`. `audit verify --checkpoint` checks
each cosignature by an added witness (`verified` with its time, or `forged`, which fails
the command) and reports it beside the checkpoint's check (`witnesses` in JSON). Only the
request body and its four-line head leave the machine; no event is in either. Nothing
is sent without `--witness`.

**Shown versus ran** (`store/shown.rs`, `commands/guard/shown.rs`, ADR-110, OWASP
ASI09). A call the host's answer holds for review is recorded with one more reason,
`shown: ` and the exact text of the host's reason field. When Claude Code reports with
`PostToolUse` that a call ran, and the newest row of that host, session and call id held
it for review, a `ran-after-review` row is recorded beside it: rule
`review-ran-as-shown` when the action that ran, encoded with the guard's known secrets
masked, is the held one, or `review-ran-changed` with the action that ran. `audit stats`
and `report` do not count these rows as an agent's calls.

A policy review delivered as a deny keeps its `review` verdict and carries the exact
`host-answer: policy review was refused` reason. The receipt is part of the same keyed
event, not inferred from a later environment or host mode. `taint/execution.rs` keeps
that decision shared by session taint and file provenance: only a review carrying that
exact receipt is excluded; an older review without one remains a possible execution.
If a matching `PostToolUse` later confirms execution despite the refusal, the guard
records the action and its file provenance with the confirmed event. The guard uses
the request's actual hook event when recording provenance. The exact fold uses a new
cache format; a carried older fold can remain conservative until catch-up rebuilds it.

**Session cache** (`store/session_cache.rs`). Session taint is the fold of a session's
earlier events (POLICY.md §4.1). `guard` keeps that fold in a `session_folds` table,
one row per session, host and digest of what the fold depends on: this build's
version, the host, the effective policy and its context without its working
directory. Each row holds the newest event it covers. A call reads its row, folds
only the events recorded since, and writes it back, so a late call in a long session
stays fast (#570). The fold classifies each call in the directory it was recorded
with, so the working directory of the call being decided matters only for calls
recorded without one, which are taken to have run there. A fold that took in none
of those is the same in every directory and stays in the shared row; one that took
in such a call moves to a row of that directory's own (the digest with the directory
added), which only calls from there read (`taint::Rows`). A directory change thus
reads on from the shared row; before, every directory had its own row, so the first
call in a new directory folded the whole session again and, in a long session, ran
out of time on every call. A session keeps up to 16 rows per host, the least
recently written going first. The write goes on the
connection the call then records with, just before the record's transaction, and
does not wait for the database's lock: while another call holds it, the write is
skipped and the older row stays, so the next call folds a few more events. A row
is replaced only by one further on, so a skipped or late write never moves it back.
Without a row for the digest, or when it cannot be read, the session is folded from
its first event. A fold reads the events 512 at a time; one that runs long saves
what it has reached every 2 s, on a writable handle of its own, and two thirds into
the guard's deadline for the host (20 s of 30 s, ADR-120) it stops, saves, and the call is denied (`kernel-error`,
recorded) rather than answered from part of the session, which may lack the event
that tainted it. Its message says the call was stopped, not judged, and that running
it again reads on. The next call reads on from the saved row, so a session too long to
fold in one call catches up over a few calls instead of timing out on every one.
Where the cache is far behind (after an upgrade or a policy change, which change the
digest, or in a directory the session had no row for once a call without a directory
was folded), Claude Code's `PostToolUse`
hook catches it up after the call ran (`taint::catch_up`, with the same budget, for
the row of that call's directory), so the next `PreToolUse` folds only the events
since and is decided within its own budget; hosts without that hook catch up over
calls as before. An upgrade or a policy change gives the session no row under the
new digest, so the guard carries the session's furthest earlier fold forward
instead (ADR-121): it reads on from that row under the new policy, in a carried row
of its own (the digest with `carried` added), and decides with it, never looser
than what the earlier policy found. `catch_up` folds the new digest's own row from
the first event meanwhile; once that row reaches the carried one, calls read it. A
fold holding a call without a directory is never carried. The save of a fold that
ran out of time waits for the lock (that call is denied anyway), so concurrent
guards cannot keep skipping the one write the next call needs. The
cache is outside the hash chain and never a source of truth: it can only hold what
the events folded to. The table is created on first use, without changing the schema
version, so older builds still open the database (they keep using the one-row
`session_cache` table of earlier versions, which this build no longer reads).

**File provenance** (schema 4, `store/provenance.rs`, `crates/openmoat-cli/src/taint/provenance.rs`,
ADR-029, POLICY.md §4.1.1). A `provenance` table holds one row per file a call wrote or
read that matters for taint: the event id, time, host, session, kind (`tainted-write`,
`clean-write`, `tainted-read`), the path (lowercased where paths are case-insensitive),
the SHA-256 of a `Write`'s whole content when known, and the untrusted content behind it.
Its texts are redacted as an event's are. Triggers refuse an `UPDATE` or `DELETE`, so
rows are only appended, and the table lives in `~/.moat`, which `kernel-self` denies to
the agent. While a call is decided, `guard` classifies it once more, looks up the newest
write row of each file it reads or runs through the index on `(path, id)`, and hashes
the file on disk only when that row is tainted and carries a hash (files over 1 MiB, the
largest payload, cannot match). The rows the call adds are written after its event, in
their own transaction, and only when the call may have run; a failed write fails the
call like the event. A session's `tainted-read` rows (index on `(session_id, host, id)`)
are added to its taint on every call, outside the session cache. A clean session with
no provenance rows in the log skips the lookups. The upgrade from schema 3 creates the
table; a read-only handle on an older database reads it as empty. A schema-4 database
is refused by builds before it (`SchemaTooNew`), as every schema bump is.

**File labels** (schema 14, `store/file_labels.rs`, `crates/openmoat-cli/src/taint/file_labels.rs`,
ADR-140, POLICY.md §4.7). A `file_labels` table holds, for a file a call wrote while its
session held data labels, the path (lookup form), the hash of what the write left when
known (a `Write`'s content, an `Edit`'s result), the label names and their source; and,
for a call that read or published a labelled file whose content still matches, a `read`
row with the labels its session took in. A lookup, not a record: rows older than 30
days, and all but the newest 20,000, are removed when a row is added, as for
`session_writes`. While a call is decided, `guard` looks up each file the call reads by
the index on `(path, id)` and, for a publish of files (`git push`), the labelled files
under the project (at most 64, a range over the same index); the labels found tighten
this call, and the session's `read` rows (index on `(session_id, host, id)`) are added to
its taint on every call, outside the session cache. A session that holds no label, in a
log with no row, skips the lookups. The upgrade from schema 13 creates the empty table.

**Package events** (schema 11, `store/package.rs`, ADR-099). One row per event that
`openmoat guard --plugin` recorded, its id alone, written in the event's own transaction:
the call came from a package of the agent's own plugin channel, so `host_seen_since`
(`seen.rs`) leaves it out and a package's decisions never read as `openmoat init`'s
plugin having loaded. The upgrade from schema 10 creates the empty table; a read-only
handle on an older database counts every event as before.

**Injected inputs** (schema 10, `store/injected_inputs.rs`, `crates/openmoat-cli/src/taint/injected.rs`,
ADR-057). Each row holds the host, the session, a fingerprint and the source that brought
it in: the first 128 bits of an HMAC-SHA-256 under `proxy.key`, with the domain
`openmoat-injected-input-v1`, over one token's kind and text. The text itself is never
stored. There is one row per fingerprint and session (`UNIQUE`), the first source wins,
and a session holds at most 4096. Adding rows prunes those older than 30 days and all but
the newest 200 000, every 64 rows, as `session_writes` does. A lookup is one probe of the
unique index. A call's host costs one lookup per spelling and kind, and one per parent
domain down to two labels (ADR-063 §4). Hosts are kept in one spelling per address since
ADR-063; the fingerprint format did not change, and a host an older row holds in another
spelling (`3405803783`) is still found, because a call's host is also looked up as
written. A read-only handle on an older database reads the table as empty. The
step runs after version 9's MCP flow table (ADR-058), so a version-8 database gets both
and a version-9 one gets this table.

**Phase times** (schema 13, `crates/openmoat-audit/src/store/phases.rs`, ADR-130). The
column `phases_us` of `events` holds, for a call `openmoat guard` recorded, a JSON list
of `[phase, microseconds]`: the time the call spent in each of the guard's phases
(`crates/openmoat-cli/src/hangs/times.rs`) up to the row's write. Only names of
lowercase ASCII letters, at most 16, are stored. The column is not in the hash chain,
the MAC or an export. Rows from before version 13 and rows of other writers hold
`NULL`, which every reader takes as no times; a read-only handle on an older database
reads it as `NULL` too. Adding the column copies no row.

**Export** (`openmoat audit export`, `crates/openmoat-audit/src/store/export.rs`). JSON Lines,
oldest first, one object per chained event with the filters `--since`, `--host` and
`--session`. Every line has `"format": "moat-audit-export-v1"` and the fields `id`
(hex), `ts_ms`, `host`, `session_id`, `call_id`, `cwd`, `tool`, `action`, `verdict`,
`rules`, `reasons`, `latency_us`, `prev_hash` and `hash`. `action`, `rules` and
`reasons` are the stored JSON text embedded byte for byte, not re-serialised, so the
line holds exactly the cells the chain hashed; a field outside this list makes the
line invalid. Cells are already redacted in the store and are not touched again, so
an export holds no more than the database. Events from before the chain have no hash
and are left out. A new line format gets a new `format` value: an event with an
audit-key MAC is a `"moat-audit-export-v2"` line, which adds `mac` and `key_id`, a name
for the key (the first 8 bytes of its HMAC of a fixed text, in hex) that does not show
it. Live delivery records keep `hash` and `prev_hash` and carry no MAC: their cells are
masked again, so they no longer hash, and the chain is checked from an export.

**Verify** (`openmoat audit verify`, `store/export_verify.rs`). It works without the
database. Every line must hash to its `hash`, ids must rise, and a line whose id
follows the previous line's id must carry that line's hash as `prev_hash`. A jump in
ids is a gap, which is counted and not failed: a filtered export has gaps, and so
does deleting events. The first failing line is named and the command exits 64. The
head is the last line's `hash`. `openmoat doctor` prints the database head. With
`--anchor <hash>`, verify also fails unless a verified line carries that hash.
Without one, the result says the export is not anchored (`"anchor": "not_anchored"`
in JSON), and `--require-anchor` turns that into exit 64. A file names one audit key
at most: a line naming another than the lines before it fails (`key_mismatch`). On a
machine with an audit key, a file that names no other key is taken as its log: every
line with a MAC must verify with the key whatever its `key_id` says (`mac_mismatch`),
and every line past the key's start must carry one (`mac_missing`); `keyed` counts the
lines checked so. A file that names only another key is another log's and its MACs are
counted in `keyed_unchecked`, unless a line before verified with this key
(`key_mismatch`). Verify says when no line verified with this machine's key. Without a
key, version 2 lines are counted in `keyed_unchecked` and checked by their hashes
alone. What an export proves without the
key is what the unkeyed chain proved: no event was edited on its own and the lines
link, not that the file was not rewritten as a whole, since anyone can recompute the
hashes; an anchor recorded off the machine still shows a rewrite up to it.

**Anchors** (`openmoat audit anchor`, `crates/openmoat-cli/src/anchor.rs`, ADR-031). A
person-only command records the database head (`Store::head`: newest event id, its
time and hash) after `verify_chain` finds no break, as one JSON line `{"format":
"moat-audit-anchor-v1", "event", "hash", "event_ms", "anchored_ms"}`. With `--file` the
line is appended to a file the person keeps. With `--git <repo>` it is appended to
`anchors.jsonl` in the tree of `refs/moat/anchors` in that repository, as a new commit
built with plumbing only (`hash-object`, `mktree`, `commit-tree`, then `update-ref`
against the old tip), with a `Signed-off-by` trailer from git's committer identity; the
working tree, index, `HEAD` and branches are not touched, and nothing is pushed.
`~/.moat/anchor.json` remembers the last anchor for `openmoat doctor`. `openmoat audit verify
--against <repo|file>` reads every anchor back and checks each, oldest first, against
the database: the event must still exist (`Store::hash_of`) with the anchored hash, and
the chain must not break at or before it. The first anchor that fails is named
(`missing`: deleted, `rewritten`: another hash, `chain_broken`) and the command exits
64. No code here opens a network connection.

**Team report** (`openmoat audit report <file>…`, `crates/openmoat-cli/src/commands/team.rs`).
It verifies every file first and refuses (exit 64) if one fails. Events with the
same `hash` are counted once, so overlapping exports do not double-count. The report
starts with the `openmoat report` summary (`Summary::of`), then shows each file's head,
verdicts per host, reviews and denies per rule, and the most frequent reviewed and denied
actions. False-positive candidates are actions that needed review and were also allowed by
an `approved-…` rule (`openmoat allow`), which suggests the review rule is too broad.
`--format json` gives the same data.

**Compliance evidence** (`openmoat audit evidence`, `commands/audit/evidence.rs`, ADR-051).
It reads the window with `Store::export`, as `audit export` does, cut at `--until`, and
verifies the whole chain. `compliance.rs` maps rule ids to groups and each group to
controls; `evidence/build.rs` counts each event once per group and per control, picks
samples (stricter verdicts, then newest), marks a mapped default rule the policy in force
lacks, and lists the rules that map to no control. The policy hash, lock and protection
levels (`protection.rs`) are read when the report is made. [COMPLIANCE.md](COMPLIANCE.md).

The upgrade from schema 1 adds the two columns and records the last existing id as
`legacy_last_id` in a `meta` table. Existing events are not hashed: they were written
unprotected, and hashing them during the migration would vouch for whatever they hold
at that moment. `doctor` counts them as not covered; an event without a hash after
`legacy_last_id` is a break. What the chain does not detect is in [THREAT_MODEL.md](THREAT_MODEL.md) §5.

Migrations run on the first writable open after an upgrade, which is usually a
`guard` inside its 30 s budget, so no step may copy the log. A step that admits a new
verdict (`defer` in version 3, `review` in version 8) widens the `CHECK` in place: it
edits the table's text in `sqlite_master` under `writable_schema` and moves
`schema_version`, the procedure SQLite documents for a constraint every stored row
already meets, and costs milliseconds at any size (`store/schema.rs`, `widen_check`).
Only a table whose `CHECK` is not the text the ladder wrote is rebuilt instead.

## 8. Files on disk

```
~/.moat/                       ($MOAT_HOME overrides; directory 0700, files 0600 on macOS and Linux; on Windows inherited permissions)
  policy.yaml                  user policy (openmoat init writes the default once)
  policy.yaml.bak              the policy before the last `openmoat policy edit` applied a change
  policy.base.yaml             the shipped default the policy started from or was last upgraded to
  policy.yaml.before-upgrade   the policy before the last `openmoat policy upgrade` (and the base's copy)
  policy.yaml.before-migrate   the policy before the last `openmoat policy migrate` (ADR-103)
  policy.d/approved.yaml       standing rules from `openmoat allow --always/--site`, directory grants from `--dir`, and the end `--for` gave any of them
  approvals.json               session grants from `openmoat allow` (24 h each)
  hosts.json                   the agent config directories `openmoat init` used, and the backups and rules it wrote
  trust.json                   repository policies trusted with `openmoat trust`: root → SHA-256
  allowed_signers              keys trusted with `openmoat policy trust-key` (OpenSSH format)
  packs.json                   installed policy packs: name → SHA-256, signer, time
  policy.d/packs/<name>.yaml   each installed pack, and its `.yaml.sig`
  environment.json             search path and program locations recorded at init
  policy.lock                  digests of the files above and of installed hook files
  audit.db                     audit log
  anchor.json                  when and where `openmoat audit anchor` last recorded the head
  witnesses.json               witness keys a person added (`openmoat audit witness add`, ADR-142)
  delivery.yaml                where the audit log is delivered live (ADR-081); pinned by the lock
  delivery/                    each sink's cursor and failures (<sink>.json), run.lock, hold, and the keys a person keeps there
  mcp/                         `openmoat mcp proxy` tool pins, per server
  guard-hangs.log              calls the guard denied because no decision came in time
~/.claude/settings.json        Claude Code hooks and sandbox block ($CLAUDE_CONFIG_DIR overrides)
~/.codex/hooks.json            Codex hooks ($CODEX_HOME overrides)
~/.codex/config.toml           Codex [permissions.moat] profile, default_permissions
<file>.moat-backup             each hook file before OpenMoat's first hook edit
<file>.moat-sandbox-backup     each host file before OpenMoat's first sandbox edit
                               (both listed in hosts.json; uninstall deletes only those)
~/.cursor/hooks.json           Cursor hooks ($CURSOR_CONFIG_DIR overrides)
~/.cursor/sandbox.json         Cursor sandbox keys, next to hooks.json
~/.gemini/settings.json        Gemini CLI hooks ($GEMINI_CLI_HOME/.gemini when set)
~/.openclaw/openclaw.json      OpenClaw plugin entries ($OPENCLAW_STATE_DIR overrides)
~/.openclaw/openmoat/          OpenMoat's OpenClaw plugin
~/.copilot/hooks/openmoat.json GitHub Copilot CLI hook file of OpenMoat's own ($COPILOT_HOME overrides)
~/.pi/agent/extensions/openmoat.js  pi extension ($PI_CODING_AGENT_DIR overrides)
~/.config/opencode/plugins/openmoat.js  OpenCode plugin ($OPENCODE_CONFIG_DIR or $XDG_CONFIG_HOME/opencode when set)
<project>/.moat/policy.yaml    repository policy, committed by the team (ADR-022)
<project>/.moat/policy.yaml.sig  its optional detached signature (ADR-031)
```

Host sandboxes and `openmoat proxy` are generated from the user policy only. Repository
rules apply in the hook.

## 9. Invariants

The full list, with the tests that hold each one, is AGENTS.md §3. In short: deny is
absolute; strictest wins; unparseable is never `allow` (`review`, or `defer` under an allow or defer catch-all); every error path in `guard` is a deny
with exit 2; exit codes 2 and 3 mean nothing else; nothing persisted skips
redaction; the core stays pure; `openmoat init` never overwrites a policy or duplicates a
hook; the lock is checked before any decision.

## 10. Repository layout

The Linux fork's `commands/init/publication.rs` handles OpenCode user settings
on stdin. With one explicit host, `--policy`, `--no-mcp-proxy` and JSON output,
`--publication plan --dry-run` reports target paths, a server change count and
a digest. The digest binds the current installation, executable, search path,
rendered files and MCP changes. Only the anchored installer can apply that
digest with the same input. The existing policy review still checks widening.
An enrolled authenticator requires the interactive workflow.
The lock pins the whole opencode.json file. Existing settings must have mode
0600. The plan binds their inode and parent and refuses other hook owners,
including hooks left behind by a previous engine version.

`integrity/publication.rs` locks the state directory on Linux and stores prior
bytes in an owner-only undo log before each replacement. Guard, status and
doctor refuse a pending generation. Removing the log commits the generation.
After interruption the anchored installer runs `--publication recover` before
planning again. Recovery re-derives its destinations and refuses a third
version of any file. Audit history and keys survive a failed publication.

Codex's shell-string hook layout is `openmoat-hosts/src/host/codex/hook_file.rs`.
The host's `host/codex/trust.rs` interprets its separate approval record through
`InstallSpec::hook_trust`; the CLI's generic `install/hook_trust.rs` supplies parsed
TOML and hashing. The result is advisory in status and doctor, never enforcement;
`install/migrate_hooks.rs` repairs existing hooks during policy upgrade and sandbox
sync. `commands/miswired_hook.rs` refuses hook JSON delivered to bare `openmoat`
with exit 2 and a stderr reason, before the home screen reads state.

```
crates/openmoat-core/          decision core; policies/default-v1.yaml is the shipped policy
crates/openmoat-hosts/         host adapters; src/host/<module>/fixtures/ holds each host's
                               real payloads
crates/openmoat-audit/         audit store
crates/openmoat-proxy/         egress proxy; tests/proxy/ runs it on loopback
crates/openmoat-cli/           the openmoat binary; tests/e2e/ runs it in isolated homes;
                               moatbench/ holds the MoatBench scenarios `openmoat bench` bundles
crates/openmoat-sdk/           the SDK for other agent products; examples/agent_loop.rs
crates/openmoat-wasm/          the SDK as a WebAssembly module, for sdk/js
sdk/js/                        @openmoat/sdk: the JavaScript package over that module;
                               examples/agent-loop.js, tests run with node --test
tests/conformance/             attacks.yaml, review.yaml, benign.yaml: one tool call each,
                               with the verdict the default policy must give
tests/differential/            differential scenarios and hostile scripts (EVIDENCE.md)
fuzz/                          cargo-fuzz targets: decide_shell, policy_parse,
                               host_payload, literal_pattern, proxy_parse,
                               tunnel_exchange, openclaw_json5, repo_policy_merge,
                               mcp_relay_framing, check_diff_parse
                               (separate workspace)
docs/                          this document, INSTALL, USAGE, DEMO, SANDBOX, POLICY,
                               SDK, THREAT_MODEL, ROADMAP, CHALLENGE, MOATBENCH,
                               BENCHMARKS, ADDING_AN_AGENT, COVERAGE and EVIDENCE
                               (generated), adr/
scripts/ci/quality-gate.sh     fmt, clippy and tests, as CI runs them; the pre-push hook runs it
scripts/ci/sdk-js.sh           builds the WebAssembly module and runs the JS SDK's tests
scripts/bench/external.py      outside benchmark datasets as tool calls, decided by
                               `openmoat policy check`, and with --session-host through
                               `openmoat bench --calls` (docs/BENCHMARKS.md, ADR-145)
scripts/bench/agentdojo_openmoat.py
                               AgentDojo with OpenMoat before each tool call (a preview)
```

### Module map

What each module holds. The rules for each path are in `AGENTS.md` §2.

| Path | Contents |
|---|---|
| `crates/openmoat-core` | `engine/explain.rs` (matched-pattern provenance and rule hints), `pattern/inspect.rs` (command/pipeline scope and pattern inspection), policy model (`policy.rs` with `policy/text.rs` a rule's `title` and `why` and the person's own groups, ADR-059; `policy/schema.rs` the policy schema version read before the rest and its errors, ADR-103; `policy/error.rs` why a policy cannot be used; `policy/approval.rs` the `approval:` section; `lint.rs` with `lint/ports.rs` ports written as no port, `lint/requests.rs` request rules no allow rule reaches or that need a proxy CA and `lint/titles.rs` the deny and review rules without a title, `lint/taint.rs` the MCP tools a policy adds to the metadata tools and `@data-flow` patterns outside deny and review groups; `repo.rs` repository policy merge, which drops a repository's titles), the never-widen check (`widen.rs`: `widen/corpus.rs` the cases and the conformance-file reader, `widen/generate.rs` cases from both policies' rules, `widen/samples.rs` a glob's matches and near misses, `widen/nfa.rs` globset's regexes read as byte automata, `widen/proof.rs` the product search with `proof/side.rs` one policy's lists and verdict at a state, `proof/conditional.rs` how it bounds `when` groups (ADR-113), `proof/place.rs` a matcher's place in a product state, packed so a state hashes as one run of bytes, `proof/shell.rs` shell patterns as automata over words with `proof/words.rs` the classes of words their predicates tell apart, and `proof/requests.rs` request rules over methods and segments (ADR-143), `widen/settings.rs` rule and setting changes; ADR-111; `engine/sections.rs` the compiled rule lists it reads), popular-package lists and the near-miss check (`packages.rs`, data in `data/top-packages/`, ADR-030), lexer (`lexer/`), classifier (`shell/`; `shell/push.rs` the pushes a command makes, `shell/installs/locked.rs` the installs that read a lockfile or requirements file and where each starts (ADR-139), `shell/replaced.rs` the files a command creates or replaces with content of its own (ADR-072), `shell/executes.rs` the files a command runs as code, with `executes/interpreters.rs` each interpreter's options and `executes/inline.rs` the modules inline code loads (ADR-039), `shell/commands/payload/opaque.rs` inline code that builds the names it opens, `payload/calls.rs` the commands inline Python and Node code runs through literal calls (ADR-144), `shell/lookups.rs` names built from a command's output or carrying data that a resolver or client looks up (ADR-144), `shell/upload.rs` files curl and wget send, `shell/commands/fetch.rs` curl and wget calls that send nothing, decided like a fetch (ADR-035), `shell/options/transfer.rs` one reading of curl and wget options, shared by that check and the files they write, `shell/in_place.rs` files edited in place, `shell/installs.rs` package installs, `shell/kills.rs` the `pkill`/`killall` patterns that could match an OpenMoat process name or a system process, and `kill` of pid 1, every process or the pids `pgrep` finds for one (ADR-112), `shell/process_env.rs` the `ps` and `pargs` options that print other processes' environments, `shell/wsl.rs` the commands that hand work to WSL from Windows (ADR-083), `shell/commands/filters.rs` the pipe consumers that keep only an environment listing's names, `shell/commands/pipelines.rs` pipeline atoms and the canonical `<stages> | <interpreter>` form of a consumer that runs its stdin or of a command substitution a shell runs as its program (`sh -c "$(curl …)"`), `shell/commands/wrappers/launchers.rs` launchers that run a command (`taskset`, `unshare`, `systemd-run`, `launchctl submit`, …), `shell/copy/links.rs` whether `ln` or `cp` makes hard links, `shell/extract.rs` where `tar -x` and `unzip` extract to, `shell/fold.rs` command substitutions whose output is known text, `shell/commands/locals/slice.rs` `${name:offset:length}` cuts of known values, `shell/powershell.rs` the PowerShell reader (ADR-116, ADR-144) with `powershell/lex.rs` its tokens, `powershell/names.rs` the names and words it does not read, `powershell/statement.rs` and `statement/cmdlet.rs` statements as POSIX commands, `powershell/cmdlets.rs` the cmdlet table and `powershell/encoded.rs` encoded commands and base64 literals, `shell/error.rs` why a line cannot be classified), the obfuscation score (`obfuscation.rs` with `obfuscation/posix.rs` and `obfuscation/powershell.rs`, MITRE DET0505's signals, ADR-116), patterns (`pattern/`; `pattern/sequence.rs` linear word matching, `pattern/built.rs` the globs of one compile, `pattern/lazy.rs` a glob built when a call first needs it, ADR-132), URL hosts (`host.rs`, with `host/web.rs`: a URL as a browser reads it, ADR-047; `host/canonical.rs`: one spelling per address and a name's parent domains, for injected input, ADR-063), known token formats (`token.rs`; `token/credentials.rs` the kinds found only in context: an AWS secret key by name, a PEM private key, a JWT, a database URL with a password, ADR-112; `token/decode.rs` the texts a value stands for once URL encoding, base64, hex and zero-width characters are undone, ADR-123), the content checks of `openmoat policy check-diff` (`diffscan.rs`, ADR-055: the rule table and levels; `diffscan/{manifest,lockfile,ci,backdoor,keys,hosts}.rs` the checks, with `lockfile/resolved.rs` each locked entry's name and recorded install script and `lockfile/go.rs` `go.sum` (ADR-125), `diffscan/files.rs` what kind of file a path names), MCP cross-server flow (`mcp_flow.rs`: the pieces of a text, what a tool does, the `mcp-cross-server` review, ADR-058), card numbers and mail address lists (`personal.rs`, ADR-052), brokered secrets (`secret.rs`: the policy's `secrets:` schema), `requests.rs` (the `requests:` schema and the compiled rules the hook and the proxy hold, ADR-062) with `requests/command.rs` and `requests/command/others.rs` (the method, host and path of each request `curl`, `wget`, HTTPie, `xh`, `gh api` and `gh gist` send, read from a simple command's words, apart from the shell classifier) and `requests/hook.rs` (the hook's deny or review for them), HTTP request rules (`route.rs`, shared: the `METHOD /path` rules a secret's `allow` and `requests:` use, a path known only in part, and the request paths they refuse instead of matching, ADR-043; moved out of `secret/` for ADR-062), paths, YAML reading (`yaml.rs`, ADR-024), engine (session taint in `engine/taint.rs`, injected input in `engine/injection.rs` with the candidate tokens of untrusted text in `injection.rs` (ADR-057), tokens, placeholders and personal data sent off their service or the machine in `engine/egress.rs` (long encoded values after a secret read in `egress/encoded.rs`; encoded bytes in a host's labels in `host/data.rs`, ADR-123), a session's collection outside the project and the `@staging-egress` atom of a later send in `engine/staging.rs` with the `staging:` section in `staging.rs` (ADR-061, accepted by ADR-113), the lethal trifecta's private reads, ways out (by kind of sink) and review in `engine/trifecta.rs` (ADR-113), data labels by source and the `@data-flow` atoms of a later sink in `engine/labels.rs` (ADR-126), `when:` argument conditions in `engine/arguments.rs` with their policy model and lint in `predicate.rs` and a call's flattened argument values in `arguments.rs` (ADR-113), the atoms of URLs a tool names or opens in `engine/atoms/urls.rs`, other spellings of a command that runs OpenMoat's own binary in `engine/aliases.rs`, the folder rule (`protected-contents`, ADR-038) in `engine/contents.rs`, the `kernel-error` deny of a compile whose glob did not build on first use in `engine/unbuilt.rs` (ADR-132), the policy's `taint:` section in `taint.rs`), policy compiler (`ir/`), executable pins (`programs.rs`, `ProgramResolver`), symlink resolution and glob operand expansion (`realpath.rs`, `PathResolver`, `expand.rs`), the files a Codex `apply_patch` names (`patch.rs`), agent provenance for commits (`attribution.rs` with `attribution/{note,hunks}.rs`: which recorded writes account for a commit's files and lines, the note format and its comparison with the log, ADR-056), decoy keys (`canary.rs`: the `canary` deny group of their paths, first in the policy the guard decides with, and the search for their values in a call, ADR-106, also through quotes, variable splits and encodings in `canary/views.rs`, ADR-144), the sandbox boundary record of one `openmoat run` (`boundary.rs`, pure data the CLI fills and the audit row holds, ADR-089; `boundary/vm.rs` the VM boundary's record section, vsock ports and score table, ADR-128, ADR-146), the `sandbox.vm` image definition and its checks (`vm.rs`, ADR-128, ADR-146), every rule id OpenMoat's own code names, written once, with its own checks' block-message words (`rule_id.rs` with `rule_id/words.rs`; `openmoat-hosts` `tests/architecture/rule_ids.rs` keeps every crate to it), actions, verdict |
| `crates/openmoat-hosts` | host adapters: `host/<id>.rs` per host with its `SPEC` (`host/claude_code.rs` with `claude_code/config_change.rs`, `host/codex.rs` with `codex/windows_sandbox.rs` (which Windows sandbox mode its `config.toml` selects, `SandboxSpec::windows_modes`, ADR-083) and `codex/tools.rs` (its `read_mcp_resource` and `view_image`, and `tools/stdin.rs`: a start of a program that `write_stdin` would type into unhooked), `host/continue_cli.rs`, `host/cursor.rs`, `host/openclaw.rs` with `openclaw/tools.rs`: OpenClaw's `before_tool_call`, through OpenMoat's plugin, ADR-033; `host/copilot_cli.rs` with `copilot_cli/tools.rs`: GitHub Copilot CLI's `preToolUse`; `host/pi.rs` with `pi/tools.rs`: pi's `tool_call`, through OpenMoat's extension; `host/gemini_cli.rs` with `gemini_cli/tools.rs`: Gemini CLI's `BeforeTool`; `host/hermes.rs` with `hermes/tools.rs`, `hermes/hook_file.rs`, `hermes/consent.rs` (its `shell-hooks-allowlist.json`), `hermes/location.rs` and `hermes/settings.rs` (its pinned form, and the settings that approve a review unseen): Hermes Agent's `pre_tool_call`; `host/opencode.rs` with `opencode/tools.rs` (`tools/v1.rs`, `tools/v2.rs`): OpenCode 1's `tool.execute.before` and OpenCode 2's `execute.before`, through OpenMoat's one plugin, ADR-040; `host/cline.rs` with `cline/tools.rs`, `cline/mcp.rs` and `cline/result.rs`: the Cline CLI's `PreToolUse` file hook and its `PostToolUse` file (what a call returned, ADR-057), through OpenMoat's script; `host/goose.rs` with `goose/tools.rs`, `goose/hook_file.rs` (OpenMoat's plugin `hooks.json`), `goose/location.rs`, `goose/mcp.rs` and `goose/project_settings.rs`: goose's `PreToolUse`, through OpenMoat's plugin; each host's `doc.rs`: its README row and tool mapping rows); `host.rs` (the one list of hosts); `registry.rs` (the `hosts!` macro: `Host`, `Host::EVERY`, `Host::ALL`, each host's spec and adapter); `contract.rs` (`HostSpec`, `Reviews`, `InstallSpec`, `HookSpec`, `HookLayout`, `GUARD_BUDGET_S`, the `HostAdapter` trait, and what each host receives for `defer` and `review`; `contract/docs.rs`: `HostDocs`, `ToolRow`; `contract/weekly.rs`: `Weekly`, how CI's weekly latest-release check runs the host (each host's `host/<id>/weekly.rs`), which `tests/docs/weekly.rs` writes into `scripts/ci/latest-agents/agents.json`; `tests/docs/` generates the host tables in README, INSTALL, ARCHITECTURE §3 and THREAT_MODEL from the specs, and `docs/PROTECTION.md` from them and the evidence marks (`tests/docs/{protection,matrix,marks,cfg,weekly}.rs`, ADR-079 decision 5); `tests/captured.rs` parses every payload captured from a real agent (`fixtures/captured-*.json`); `contract/heartbeat.rs`: `Heartbeat`, how a plugin host's plugin reports loading, ADR-042, and `Liveness`, where a hook host writes its sessions or why that is unknown, ADR-104, with `Started`, how its session start reaches the guard for the faster check, ADR-109; `contract/ledger.rs`: `Ledger` and `PluginHooks`, a host's project hook files and installed plugins for the foreign-hook ledger, ADR-109; `contract/hook_failure.rs`: `HookFailure`, what a host does with a call when the hook cannot start, crashes, times out or is turned off, with its sources, ADR-079; `contract/linux_sandbox.rs`: `LinuxSandboxNeeds`, what a host's own Linux sandbox needs to start a command (programs on `PATH`, user namespaces), what the host does without it and `UsernsProfileFix`, the fix its documentation gives for Ubuntu's AppArmor restriction, `SandboxSpec::linux_needs`; `contract/convention.rs`: `Convention`, a folder several hosts load by one convention (`AGENT_SKILLS`, the shared `.agents/skills`), named by each host's `HostSpec::conventions` and generated once, and `every_runs_later()`, ADR-095; `contract/system_settings.rs`: `SystemSettingsSpec`, where a host reads the system-wide settings that outrank the person's, ADR-068; `contract/hook_off.rs`: `HookOff`, whether a project's files turn a host's hook off at start (with one example file the tests write), the option that keeps it on for one session, and where an administrator's hooks live, each with its source, one `host/<id>/hook_off.rs` per host, ADR-098; `contract/workspace.rs`: `WorkspaceSpec`, the directories a host's settings add to a search that names none, and the typed mark (`Unchecked::WorkspaceWide`) whose text the spec gives; `tests/js_plugins/` runs each host's JavaScript plugin under Node against a stand-in for the host and the guard, and `jsconfig.json` holds their `// @ts-check` settings); `wire/pre_tool_use.rs` (the format Claude Code, Codex and the Continue CLI send), `wire/pre_tool_use/artifact.rs` (the files Claude Code's `Artifact` and `ArtifactData` upload or save), `wire/guard_command.rs` (`GuardCommand`: what every hook of OpenMoat's runs, `guard --host <id> --home <state directory>`, and the state directory as one word no shell changes, ADR-071), `wire/hook_file.rs` (the `HookFile` trait: OpenMoat's entries among the person's own in a hook file, as pure edits of the parsed document; `wire/hook_file/nested.rs` Claude Code's exec-form layout, `host/codex/hook_file.rs` Codex's shell-string layout, `wire/hook_file/yaml.rs` the same entries edited as text in a YAML file, each other layout in `host/<id>/hook_file.rs`), `contract/consent.rs` (the `ConsentFile` trait: a host's record of consent to a hook command), `wire/plugin_config.rs` (the `PluginConfig` trait: a host's configuration that loads OpenMoat's plugin, as pure edits of the parsed document, `host/openclaw/plugin_config.rs` for `openclaw.json`), `wire/owned_file.rs` (files OpenMoat owns whole: `host/openclaw/integration/openmoat.mjs`, the plugin `openmoat init` installs for OpenClaw, `host/pi/integration/openmoat.js`, the extension it installs for pi, and `host/cline/integration/PreToolUse.sh`, the POSIX shell hook script it installs for the Cline CLI (`HookLayout::Script`, its binary line `Syntax::PosixShell`); no dependencies, all fail closed), `wire/mcp.rs` (MCP arguments; `wire/mcp/browser.rs` a call that only opens one web page, ADR-047), `wire/mcp_call.rs` (one MCP call as the hook and `openmoat mcp proxy` both read it, the same text for the same arguments, ADR-045), `wire/unknown.rs` (what the arguments of a tool an adapter does not map name, for every host), `glob.rs` (where a glob pattern's `..` climbs to, and whether a brace group makes that unknown); `request.rs` (a call decided from the session's directory as running in the tool's, `HookRequest::from_session_dir`, and a workspace-wide search reading the directories a host's settings add); `bench.rs` (what `openmoat bench` needs from a host); `block.rs` (the block message every host's reason field carries for a deny or review with a `Notice`, and the one `moat:` line otherwise; `reason_line`, `rule_page`, ADR-059) |
| `crates/openmoat-audit` | `key.rs` (the audit key: each event's MAC of its chain hash, the key file's text, and the HMAC-SHA-256 the CLI's credentials and signatures use too, ADR-101), `checkpoint.rs` with `checkpoint/{merkle,note,encoding}.rs` (signed checkpoints, ADR-110: the RFC 6962 frontier, the C2SP signed note and Ed25519 keys over `ring`, hex and base64) and `checkpoint/{proof,witness}.rs` (ADR-142: RFC 9162 consistency proofs, witness keys, cosignatures and the `tlog-witness` request; `testing/witness.rs` a test witness behind `test-support`); `store/checkpoint.rs` the leaves read from the log; `store/shown.rs` a held call found when it ran), SQLite store (`store/`: schema, hash chain, export, session cache, `select.rs` the event query per schema version, `phases.rs` the guard's phase times beside `latency_us` (ADR-130), `provenance.rs` file provenance rows, `file_labels.rs` the data labels files carry (ADR-140), `session_writes.rs` the files each session wrote (also read by `openmoat provenance`, ADR-056), `injected_inputs.rs` the keyed fingerprints of untrusted output each session read (ADR-057), `mcp_tickets.rs` the MCP calls the hook let through, which `openmoat mcp proxy` matches (ADR-045), `mcp_flow.rs` hashed pieces of each wrapped server's tool results per session (ADR-058), `seen.rs` a host's newest decision since a time, `package.rs` the events a package of an agent's plugin channel decided, left out of it, ADR-099), time-window and session queries (`query.rs`; `after`, `between` and `latest_held` for `openmoat watch` and `why`), redaction and token formats (`redact.rs`), live delivery's bodies (`delivery.rs`: `Delivered` records masked again, `pack`, the webhook body, `Gap`; `delivery/otlp.rs` OTLP/HTTP JSON logs; the batches come from `store/export.rs`'s `export_after`, ADR-081) |
| `crates/openmoat-proxy` | egress proxy behind `openmoat proxy`: `request.rs` (HTTP head), `sni.rs` (ClientHello), `decide.rs` (host and address checks; `decide/ports.rs` which ports of a host), `upstream.rs` (DNS, connect), `server.rs` with `server/{wire,limits,capacity,unauthenticated,recheck}.rs` (reading a head or ClientHello in time and answering a refusal; resource limits; recording refusals at accept; recording `407`s and unreadable heads, counted; session taint at open and again while relaying), `server/helper.rs` (the `MOAT-HELPER/1` line a tool's local helper sends, answered for the session's own processes and recorded before the value is sent, ADR-118), `coalesce.rs` (refusals any local process can cause, recorded at most once per 10 s per kind with their count; also the hook relay's wrong tokens, ADR-070), `tunnel.rs`, `audit.rs` (`Recorder` trait), `broker.rs` (secret injection and leak blocking; `broker/route.rs` a secret's `allow` rules at the proxy, `broker/echo.rs` a value coming back in an answer, terminated or plain HTTP, `broker/value.rs` a value renewed while the proxy runs and its deadline, ADR-087, `broker/helper.rs` which helper may be handed which value, ADR-118), `requests.rs` (the proxy's half of `requests:`: the request head read again and checked with the core's rules, and what `requests_untrusted` does with a connection it cannot terminate, ADR-062), `tls.rs` with `tls/{ca,date}.rs` (the CA and its leaves, upstream TLS, ADR-043), `exchange.rs` with `exchange/response.rs` (one request inside a terminated tunnel, and its answer), `request/origin.rs` (a request head inside a tunnel), `server/terminate.rs` (which CONNECT requests a session's trust lets it terminate, a CONNECT handed to `exchange.rs`, and a tainted session's read-only tunnels to `requests:` hosts), `session.rs` (per-session credentials and taint, the credentials it holds for `openmoat run` (ADR-027) and the `Verify` trait for those the standalone proxy checks (ADR-044)), `slots.rs` (each session's share of the connections), `local.rs` (`LocalService`: a service of the proxy's own process on its port, ADR-028), `post.rs` (`Poster`, `Endpoint`: live audit delivery's one `POST`, https or loopback http, every resolved address checked, no redirect, ADR-081) with `post/body.rs` (an accepted answer's body, at most 64 KiB, for OTLP's `partial_success`) |
| `crates/openmoat-cli` | the `openmoat` binary: `cli.rs` grammar (`cli/{mcp,policy,audit,timeline}.rs` for those command groups), `commands/{overview,init,uninstall,guard,show,status,doctor,allow,edit,secret,trust,mcp,replay,report,audit,team,policy,proxy,sandbox,run}.rs`, `commands/{snapshot,restore}.rs` with `snapshot.rs` and `snapshot/{git,capture,lock,paths,restore,retention,session}.rs` and `snapshot/paths/{unix,other}.rs` (workspace snapshots, ADR-085: the shadow git store under the state directory run with no project or person git configuration, what a snapshot leaves out, the store's lock that takes, prunes and restores hold, the link-safe restore, made relative to each folder held open on Unix and checked again before each change elsewhere, the retention, and `openmoat run`'s snapshots before and after the agent), `commands/watch.rs` with `watch/{row,liveness,foreign_hooks}.rs` (`openmoat watch`: the audit log followed read-only, one row per call, ADR-059, a line when an agent's plugin or hook turns missing or comes back, ADR-104, and one when the foreign-hook ledger finds a new or changed entry, ADR-109), `commands/why.rs` with `why/explain.rs` (`openmoat why`: one decision explained, ADR-059), `commands/serve.rs` with `serve/{address,token,request,response,routes,page}.rs` (`openmoat serve`, ADR-066: the loopback-only address, the run's token, the request checks before anything is read (`Host`, `Origin`, `Sec-Fetch-Site`, `GET`, token), the strict headers, the read-only views built by `status`, `show`, `report` and `why`'s own JSON functions, and the escaped pages), `notice.rs` (the words of the block message: the deciding rule's title from the person's policy, or OpenMoat's own check's from `openmoat_core::rule_id`, the call and reasons masked, ADR-059), `commands/guard/capture.rs` (a `capture-payloads` build's copy of each hook payload, for captured fixtures; no release has the feature), `commands/guard/{config_change,drift,placed,post_tool_use,session_start,unseen}.rs` (the ConfigChange decision; Claude Code's PostToolUse, which keeps the fingerprints of untrusted output (ADR-057); settings drift the guard decides through; what the guard adds to a request before deciding it: the session's directory for a host whose payload names the tool's (Codex), the workspace directories a host's settings add, whether OpenMoat's sandbox confines a call the host sandboxes; Claude Code's SessionStart, which issues the session its `openmoat proxy` credential (ADR-044); whether the host would approve a review unseen), `proxy_session.rs` with `proxy_session/hmac.rs` (the standalone proxy's signed session credentials and their key, ADR-044), `key_file.rs` with `key_file/{unix,other}.rs` (a private key read only when no other user may read or replace it: `proxy.key`, `audit.key`, `audit.key.ed25519` and the proxy CA's key), `audit_key.rs` (the audit key's file and the audit log handles that write with it, ADR-101), `audit_signing.rs` (the checkpoint signing key's file, the checkpoints in `~/.moat/checkpoints/` and the guard's every-1000th-event checkpoint, ADR-110) with `commands/audit/checkpoint.rs` (`openmoat audit checkpoint`, `audit verify --checkpoint`), `audit_witness.rs` (the witness keys in `~/.moat/witnesses.json` and the `tlog-witness` request, ADR-142) with `commands/audit/witness.rs` (`openmoat audit witness add|remove|list`, `audit checkpoint --witness`, the cosignatures `audit verify` reports) and `commands/doctor/signing.rs` (the public key and the newest checkpoint's check), `commands/guard/shown.rs` (the prompt's text on a held call's row and the `ran-after-review` row, ADR-110), `commands/proxy/ca.rs` (`openmoat proxy ca init`, ADR-043), `proxy_ca.rs` with `proxy_ca/trust.rs` (the proxy CA's files, pins and loading for `openmoat run` and, for `requests:` hosts, the standalone proxy; the trust files and variables the agent gets, a run's or a session's, ADR-043, ADR-062), `commands/audit/anchor.rs` and `commands/policy/pack.rs` (`openmoat audit anchor`; `openmoat policy trust-key`, `install`, `remove`), `commands/policy/diff.rs` with `diff/{parse,gate,source,output}.rs` (`openmoat policy check-diff`, ADR-050: reading a unified diff, deciding each changed path with the engine, git read-only and the policy files at the base revision, text, JSON and workflow annotations) and `diff/gate/content.rs` (the core's content checks at the policy's levels, new hosts decided by the compiled policy, ADR-055), `commands/provenance.rs` with `provenance.rs` and `provenance/{collect,git,notes,review}.rs` (`openmoat provenance`, ADR-056: the audit log's writes of a repository's files and what each session had read first, the commits and notes through git, a note built, encoded and verified against the log, and the section `policy check-diff` prints from the notes), `delivery.rs` with `delivery/{config,state,flush,send,sign,detach}.rs` and `commands/audit/deliver.rs` (live audit delivery, ADR-081: the pinned `delivery.yaml`, each sink's cursor and backoff, a run under `delivery/run.lock` with the backlog bound and its overflow row, one request per batch, the webhook's HMAC headers, the detached start after the guard's answer; `openmoat audit deliver status`, `test`, `flush`), `compliance.rs` (the rule → control map, ADR-051) and `commands/audit/evidence.rs` with `evidence/{build,text}.rs` (`openmoat audit evidence`: the counts and samples, and the Markdown), `commands/audit/stats.rs` over `disturbance.rs` (`openmoat audit stats` and `openmoat bench`'s `ordinary_work`: decision time percentiles, verdicts per 100 calls, held calls allowed later and the guard's own failures, per agent, docs/DISTURBANCE.md), `protection.rs` (each agent's protection level for `status`, `doctor` and the home screen) with `protection/os_sandbox.rs` (the exact `openmoat run` command for an agent OpenMoat writes no sandbox for, or why there is none, ADR-076) and `protection/os_sandbox/listen.rs` (the port an agent that serves one listens on, found as the agent finds it, for `--listen`, ADR-108 §7), `protection/hook_failure.rs` (what an agent whose hook is in place does with a call when the hook fails, the `doctor` row for one that fails open with its fix, ADR-079, and strict mode's `hook-fails-open` deny, ADR-149) and `protection/required.rs` (the level `require:` asks of an agent, ADR-064: whether a level meets it, what is missing and the fix, the level the guard can see of a call, and the `protection-required` deny), `commands/guard/required.rs` (the guard's check of that level, ungoverned tools included), `commands/guard/unbuilt.rs` (the guard's read, after its session checks, of a glob that did not build on first use, ADR-132), `commands/run/{macos,linux,windows,unsupported}.rs` (`openmoat run` per OS; the VM boundary in `commands/run/vm.rs` (`--vm`'s refusal where it is not built, ADR-128) with the VM monitor each OS would use in `commands/run/vm/{linux,macos,other}.rs`, and on macOS the Isolated tier's guest (ADR-146): `vm/image.rs` the image's digests before the boot, `vm/cmdline.rs` the kernel's command line, `vm/spec.rs` what the host tells the guest's init (shares, covers from `sandbox/bwrap.rs`'s mount list, placeholders, the agent's environment), `vm/bridge.rs` the vsock bridges (proxy, guard relay requests only, the init's reports), `vm/guest.rs` the init's steps over its system calls, `vm/macos/boot.rs` the run's side of the guest and `vm/macos/vz.rs` Virtualization.framework through `objc2`, and `commands/run/linux/guest.rs` with `linux/guest/sys.rs` `openmoat vm-init`, the guest's first process; on Windows the write-restricted token and job object, ADR-115, with `commands/run/windows/win32.rs` its Win32 calls, `commands/run/windows/acl.rs` the access-list entries it sets and takes out, `commands/run/windows/account.rs` with `account/{manage,system,registry,logon}.rs` the agent account of ADR-129 (`openmoat agent-account`, dispatched by `commands/agent_account.rs`, grammar in `cli/agent_account.rs`; the record and drift check in the pure `agent_account.rs`, its network filters' record, drift and port choice in the pure `agent_account/wfp.rs`, the account's entries per run in the pure `sandbox/write_token/account.rs`), the files there with `unsafe` being `win32.rs`, `acl.rs` and `account/{system,registry,logon,filters}.rs` (`filters.rs`: the Windows Filtering Platform calls), `commands/run/proxy_port.rs` the proxy's port (the filters' range as the agent account), `commands/run/notice.rs` what a run says before the agent starts, and `commands/run/command_line.rs` the command line and environment block it starts the agent with), `commands/run/isolation.rs` (the tier `openmoat run` starts: the Isolated one by default on Linux where bubblewrap works, `--no-isolate`, the audit row of a weaker run, ADR-080), `commands/run/hook_off.rs` (the check before the agent starts: the host's session override on every run where it has one, unless the person passes their own or their own settings turn hooks off; otherwise a project file that turns its installed hook off refuses the run unless OpenMoat's managed hook outlasts it or the person's lock-pinned `sandbox.project_hook_off: start`; the audit rows, the refusal's included, ADR-098), `managed/mode_{unix,other}.rs` (a managed file written in place readable by every account), `commands/run/release_age.rs` (the npm and uv release-age variables `openmoat run` sets, kept off only by the person's own setting or a stricter one in the project), `commands/run/required.rs` (`openmoat run` refuses a program it cannot bring to the required level, or a run without its full boundary, ADR-077), `commands/run/env.rs` (the allowlist of inherited environment variables under `require.run: full-boundary`), `commands/run/temp.rs` (the run's own temp directory, the agent's `TMPDIR`), `commands/run/tool_shell.rs` (the wrapper that keeps the relay token from a host's tool commands, ADR-075), `commands/run/inherited.rs` (every descriptor from 3 up marked close-on-exec before the sandboxed program starts, or the run refused; the crate's only `unsafe`, ADR-088), `commands/run/linux/isolate.rs` (`openmoat run --isolate`, the Isolated tier on Linux), `commands/run/linux/netns.rs` (`openmoat run`'s network namespace on Linux: loopback and a relay to the proxy), `commands/run/linux/serve.rs` (`--listen`'s port forwarded from this machine's loopback into the namespace, ADR-108 §7), `commands/run/listen.rs` (`--listen` refused where the tier holds no network, and the note for an agent that serves a port started without it), `commands/run/tier.rs` (what the Lightweight tier on Linux covers inside the project and leaves open, as `openmoat run` and `doctor` say it, ADR-090), `commands/run/linux/abi.rs` (the kernel's Landlock ABI, read without restricting anything, ADR-082), `commands/run/boundary.rs` (the run's boundary record from `openmoat_core::boundary`: planned before the start, its `run-boundary` audit row once the agent started, `--print-boundary`, ADR-089) and `commands/run/linux/launch.rs` (the thread that applies the Landlock rules and seccomp filters, keeps `restrict_self`'s report, starts the agent and checks its `/proc/<pid>/status`, stopping it on a gap) with `launch/report.rs` (the launch report `openmoat isolated` sends from inside bubblewrap on a nonce-authenticated socket, and the run's go or stop reply) and `launch/tree.rs` (a process and everything it started stopped, found in `/proc` by parent), `render/boundary.rs` (the record's human form),  `commands/demo.rs` (`openmoat demo`: verdicts for example calls, nothing runs), `commands/service/` (user services, one `Job` each in `job.rs`: `openmoat proxy install` and `openmoat approvals install`, ADR-094; `macos.rs` launchd agent from `plist.rs`, `linux.rs` systemd user unit from `unit.rs`, `unsupported.rs`; `read_back.rs` what `doctor` and `status` find in the installed file that the install command would not write, `lines.rs` their lines; `check_started` whether a process runs as the installed service), `commands/bench/` (`openmoat bench`: `hosts.rs` host payloads and how each host reads a hook reply, `hook.rs` the throwaway home and time limit, `calls.rs` `--calls`, JSON-line tool calls sent through `openmoat guard` in their sessions with the audit log's verdict answered per line (ADR-145), `scenario.rs` reads the bundled scenarios, `score.rs` the scorecard; `proof.rs` with `proof/{promises,status,os,net,fails_closed,render}.rs` the proof report of `--report`, ADR-065: the promises table, the PASS / FAIL / NOT TESTED HERE fold, the attacks run under `openmoat run` (`os/{macos,linux,unsupported}.rs` the backend per OS), the proxy's decision, the failed-hook check, text and Markdown; scenarios in `moatbench/<category>.yaml`), `install.rs` with `install/{hook_file,binary,dirs,on_failure,bundled,plugin_config,owned,yaml,consent}.rs` (`dirs.rs`: the recorded agent config directories; `on_failure.rs`: whether every copy found of a host whose entries ask for it reads the flag that blocks a failed hook's call (Claude Code's `onFailure`), from the version its spec names; `bundled.rs`: the copies editor extensions bundle, from their `extensions.json`, ADR-060; `plugin_config.rs`: a plugin file OpenMoat owns and the host's configuration that loads it, which the host's `PluginConfig` edits; `owned.rs`: a hook file OpenMoat owns whole, pi's extension; `yaml.rs`: a YAML hook file edited as text, Hermes Agent's `config.yaml`; `consent.rs`: a host's record of consent to the hook, Hermes Agent's allowlist), `sandbox/` (backends from the IR, reached through `backend.rs`, one `SandboxBackend` per `SandboxFormat`, each in its own `<format>/backend.rs` and listed once, in `backend_of` in `sandbox.rs`; `plan.rs` the Standard tier's `Plan`, one generated `Output` per host whose spec names a sandbox, which renders, reports, checks and lists the writable directories of that host's settings: Standard tier `claude`, `codex`, `cursor` and `install.rs` file I/O, `claude/mask.rs` whether Claude Code's own broker masks each policy secret, `claude/nodes.rs` the directory nodes left out of `denyWrite` and the `Edit(./…)` rules that keep them in place, `claude/state_dir.rs` the state directory hidden whole on Linux; Lightweight tier `seatbelt` (`seatbelt/braces.rs` brace expansion, `seatbelt/filter.rs` globs as path filters, case-folded for denies on a case-insensitive disk), `landlock` (`landlock/abi.rs` the Landlock ABI ladder, ADR-082; `landlock/entries.rs` the project granted entry by entry where no mount can cover inside it, and which denied paths that leaves open, ADR-090), `seccomp`; `linux_needs` whether each agent's own Linux sandbox can start commands on this machine (the user-namespace settings, the programs on `PATH`, `openmoat run`'s bubblewrap probe; `linux_needs/apparmor.rs` which AppArmor profile applies to `/usr/bin/bwrap`, Ubuntu's `bwrap-userns-restrict` under which Claude Code's sandbox fails, #784), for `doctor` and `status`; Isolated tier `bwrap` (`bwrap/globs.rs` the entries of a granted folder a deny with a glob in its last name matches; `bwrap/hook_settings.rs` the agents' hook settings and configuration folders missing in the project, created read-only for the session; `bwrap.rs` also gives `openmoat run`'s network namespace the same masks over the project, ADR-090); `kerberos.rs` the `kerberos-tickets` rule applied in `openmoat run`'s sandbox, with the cache `KRB5CCNAME` names; `shared_temp.rs` the shared temp directories left out of `openmoat run`'s read roots; `write_token.rs` the access-list entries of the Windows tier's write roots and denies, ADR-115; `patterns.rs` classifies IR patterns for hosts without a project of their own; `links.rs` writes an absolute pattern where the filesystem resolves it, so a deny is compared with the resolved grants of `openmoat run` (Seatbelt, Landlock, `bwrap`); `differential.rs` checks every backend against the IR's reference semantics, `differential/grant_masks.rs` the `grant_masks` outputs, each host backend's `tests/differential.rs` its own; `exposure.rs` whether `openmoat run`'s grants hold or lie inside the state directory, which makes `openmoat run` on Linux refuse), `home.rs` with `home/pinned.rs` (the state directory the guard's `--home` names, and the `MOAT_HOME` it refuses, ADR-071), `context.rs`, `project.rs`, `repo.rs` with `repo/worktree.rs` (repository policy file and whether it is trusted; a linked worktree's identity is validated, its `.git` file, `commondir` and reverse `gitdir` pointer leading back to the main checkout, before it inherits that checkout's `.moat/policy.yaml`), `project_settings.rs` (what a project's `.claude/settings*.json` turns off or runs: the ConfigChange veto and the doctor/status warning), `project_settings/git_config.rs` (the keys of a repository's `.git/config` that make git run a program, read as text: the doctor/status warning), `project_settings/system.rs` (the agents' system-wide settings that keep the hook from running, read-only for `status` and `doctor`, ADR-068), `project_settings/preflight.rs` (each project file of a host's spec that turns its hook off, read by the host's reader, and whether a session override covers it, for `openmoat run`, ADR-098), `managed.rs` with `managed/command.rs` and `commands/init/managed.rs` (`openmoat init --managed`: OpenMoat's hook in a host's managed hook file, kept under `~/.moat/managed` with the printed root command where it needs one, an administrator's own file never edited, removed by `uninstall`, reported by `doctor`; `MOAT_TEST_SYSTEM_ROOT` in debug builds only, ADR-098), `time.rs`, `os_version.rs` (the macOS version: `openmoat run`'s macOS 13 floor, `doctor`, the bug-report bundle; WSL and what `doctor` says about it, ADR-083; the system and its version for `bench --report`, read per OS in `os_version/{macos,linux,unsupported}.rs`), `environment.rs` (search-path snapshot), `realpath.rs` (symlink resolution), `integrity/` (policy lock; `accepted.rs` the copy of the policy each re-pin keeps, trusted while the lock pins its digest, which a re-pin over a changed policy shows the change against; `digest.rs` what a file is pinned by, `forms.rs` which files the lock pins in a host's pinned form (`pinned_forms`), `kept.rs` the bytes the lock check read, which the rest of the call parses, `keys.rs` the top-level keys drift names, `owner.rs` the host whose hook file each pinned file is (`hook_owners`), whose spec alone says which of its keys may drift, `relaxed.rs` the drift in a host's relaxed keys the guard decides through (compared key by key; `spec_keys.rs` by the rest of the file), `checkpoint.rs` the lock as a person's command found it before its question, which its re-pin checks again, `binary.rs` the guard's own file against the digest the lock recorded, ADR-071), `mcp.rs` with `mcp/{servers,pins,provenance,tools,relay,wrap,startup,outside,status}.rs` (ADR-026: MCP server definitions pinned in the lock, the `openmoat mcp proxy` JSON-RPC relay and its tool pins, `openmoat mcp wrap`, with `wrap/preview.rs` what wrapping would change, which `init` shows before it asks (ADR-076), and `wrap/form.rs` a definition's program read and written in the form its host's reader names (a `command` and `args`, OpenCode's one `command` list, goose's `cmd` and `args`) and why one cannot be wrapped; ADR-032: a new server's tools are held until accepted; ADR-049: `startup.rs` whether the proxy may start the command line it was given, `outside.rs` the servers that start outside OpenMoat for `status` and `doctor`; ADR-058: `flow.rs` the cross-server flow check, the pieces both the gateway and the hook read; ADR-069: `tools/surface.rs` a server's instructions, server information and prompt and resource listings, pinned with its tools; ADR-114: `tools/surface/modern.rs` its MCP 2026-07-28 `server/discover` answer and identity, `tools/schema.rs` a tool's `x-mcp-header` mappings and `$ref` bounds, `provenance.rs` the package release a server's command runs, read offline and pinned with its definition) and `mcp/relay/{host,server,frame,surface,modern,input}.rs` (ADR-045: what the relay does with each message from the host and from the server, and the stdio framing; ADR-069: the `initialize` answer and the prompt and resource listings checked against the pins; ADR-114: the protocol revision read per message, the `server/discover` answer and each result's `serverInfo` checked against the pins, and one check of what a server asks the host, as a request or in a result's `inputRequests`), `commands/mcp/gate.rs` (the gateway's decision on each call: the policy on its arguments, the hook's decision it matches, its audit row) with `gate/surface.rs` (the server's instructions kept as untrusted content of each session it serves, ADR-069), `commands/mcp/proxy/process.rs` with `process/{unix,other}.rs` (the server's bounded shutdown: its own process group on Unix, `SIGTERM` and then `SIGKILL`, ADR-107), `guard_relay.rs` with `guard_relay/{wire,client,service}.rs` (hook decisions inside `openmoat run`, ADR-028: framing, the sandboxed guard, the decision outside) and `guard_relay/inside.rs` with `inside/{macos,linux,windows,other}.rs` (whether the guard really runs in the run's sandbox, the only place it relays, ADR-070), `anchor.rs` with `anchor/git.rs` (audit anchors, ADR-031: the record, the file and `refs/moat/anchors` git plumbing, `verify --against`), `signing.rs` (OpenSSH signatures through the pinned `ssh-keygen`, namespace `openmoat-repo-policy` for repository policies and `openmoat-pack` for packs, ADR-037), `packs.rs` (signed policy packs: `packs.json`, `policy.d/packs/`, merged under `pack:<name>:`), `team.rs` with `team/{bundle,settings}.rs` and `commands/team_mode.rs` (team mode, ADR-119: the signed bundle read and verified in namespace `openmoat-team-bundle`, its rule files without allow rules and its settings that only raise, the layer merged under `team:<team>:<file>:` after packs, `~/.moat/team.json` and `~/.moat/team/` pinned like packs; `openmoat team join`, `update`, `leave`, grammar in `cli/team.rs`), `commands/inventory.rs` with `inventory/{collect,ocsf,check,deliver}.rs` (`openmoat inventory`: the redacted document, its OCSF 1.3.0 events, `--check`'s drift against a bundle, `--deliver` through the sinks that say `inventory: true`), `approvals.rs` (grants and overlay; `approvals/dirs.rs` the directory grants of `openmoat allow --dir`, whose write exclusions come from the policy each load, and the older `--dir` rules `policy upgrade` turns into grants, ADR-007 amendment; `approvals/expiry.rs` the windows `openmoat allow --for` gives overlay entries, which the policy load leaves out once ended, ADR-007 amendment of 2026-11-08, and `commands/allow/expiry.rs` `--for` and `--prune`), `secrets/` (brokered secret sources; `secrets/{command,program,refresh}.rs` the `command` source of ADR-087: running it, whether the agent could change it, renewing it; `secrets/mint.rs` with `mint/{github,aws,gcp,sigv4,rsa,encode}.rs` the `mint` source of ADR-118: each provider's call, signed in process and sent over `remote/https.rs`), `commands/credential.rs` (`openmoat credential git|aws`, the helper client that asks the run's proxy for a `helper:` secret, ADR-118) and `commands/run/helpers.rs` (the git and AWS settings `openmoat run` gives the agent for it), `remote.rs` with `remote/{request,settings,answer,store,gate,wait,live,listen,prompt,connect,channel,https}.rs` (approving a `review` from another device, ADR-078 and ADR-093: the request digest and signed request, the signed settings and each channel's signed settings, signed answers and buttons, the files under `~/.moat/remote` (a folder per channel) and the replay store, the guard's gate and its bounded wait for an answer (each host's limit from its spec's hook-failure facts) while the listener's signed beat is fresh, the channel-neutral loop of `openmoat approvals listen` (`remote/listen/run.rs`: its sending and long-polling halves on two threads), each prompt shaped to the channel's capabilities (buttons, reply codes, Deny only when the call cannot be shown whole), connecting, opening and disconnecting any channel, the channel contract (the `Channel` trait, the `Spec` with typed `Capabilities`, the `Registry`, approver ids qualified as `<channel>:<id>`), and the HTTPS transport the channels share), `remote/channels.rs` (the one registry of channels) with `remote/channels/<name>.rs` and `channels/<name>/` (one channel each, the only code that talks to a network: `telegram`; the core names none, which `crates/openmoat-cli/tests/architecture.rs` holds), `commands/approvals.rs` (`openmoat approvals`, channels taken from the registry) with `approvals/listen.rs` (`listen` at a terminal or as the service: its launch checks, the one-listener lock, ADR-094) and `approvals/service.rs` (`openmoat approvals install`/`uninstall`), `taint.rs` (session taint from the audit log; `taint/run.rs` links an `openmoat run`'s agent sessions to the run so its proxy applies their taint, ADR-027; `taint/issued.rs` the taint of a session the standalone proxy serves, ADR-044; `taint/provenance.rs` taint that follows written files, ADR-029; `taint/file_labels.rs` the data labels that follow them, ADR-140; `taint/injected.rs` the fingerprints of untrusted output and the review a call using one needs, ADR-057), `session_code.rs` (running a file the session wrote where no OS sandbox holds the command needs review, ADR-039), `push.rs` with `push/{git,range,scan}.rs` (the push check: git run read-only, which commits a push sends, what they add), `lock_install.rs` with `lock_install/files.rs` (the lockfile check before an install: which files the tool reads, their committed copies, the cache rows, ADR-139), `trust.rs` (trusted repository policies), `upgrade.rs` (`openmoat policy upgrade`: the default a policy started from, `merge.rs` the three-way merge; `migrate.rs` the text rewrite of `openmoat policy migrate` into the current policy schema, run by `commands/policy/migrate.rs`, ADR-103), `terminal.rs` (terminal check; `terminal/secret.rs` with `secret/unix.rs` a secret read with the terminal's echo off, ADR-094; `terminal/ancestry.rs` whether an agent is among the parent processes, `terminal/own_binary.rs` whether the running executable is the one the lock in `MOAT_HOME` and in `~/.moat` records, started as `openmoat` or `moat`), `install/trust_note.rs` (a host's trust step after `init` writes its hook), `hangs.rs` (the guard-hangs side file and the phase a slow call reached) with `hangs/times.rs` (the time the guard spent in each phase, recorded in the call's audit row, ADR-130), `hook_ledger.rs` with `hook_ledger/sources.rs` (the foreign-hook ledger: every hook command, plugin hook, program-running setting and git program an agent loads besides OpenMoat's hook, read from the host specs, pinned in the lock's `hook_ledger`, classified by the shell classifier; a new or changed one is reported by `status`, `doctor` and `watch` until `openmoat hooks accept`, and denies the agent's calls, rule `foreign-hook`, only when its command is denied, or holds them for any under the person's `hooks.foreign: hold`, ADR-109), `gate.rs` with `gate/{totp,secret,state,ledger}.rs` and `commands/gate.rs` (the possession gate on every loosening, ADR-117: RFC 6238 codes over `ring`'s HMAC-SHA-1, the secret's file, base32 and `otpauth://` URI, the last step taken and the rate limit in `gate.json`, the `policy-changes` ledger rows; `openmoat gate setup`, `status`, `remove`), `heartbeat.rs` with `heartbeat/{hook,scan,wording}.rs` (a plugin's report that its host loaded it, `guard --heartbeat`, and whether the host has loaded it since it last changed, for `status`, `doctor` and the protection level, ADR-042; for a hook host, whether a call came since its hook, settings or program changed while it wrote sessions, a warning only, ADR-104), `render.rs`, `report.rs` with `report/{style,paths,agents}.rs` (the human layout `init`, `doctor` and `status` share: rows with one mark set and a fix, what needs the person first, colour only on a terminal without `NO_COLOR`, paths as `~/…`, the agents table), `commands/doctor/{rows,human,hooks}.rs` (each check's JSON row and where the text output places it; the hook rows), `commands/doctor/hook_failures.rs` (under strict mode the problem for each agent whose hook fails open, and `--verbose`'s row of every agent's hook-failure state, ADR-149), `commands/doctor/accept.rs` and `commands/repin_review.rs` (`doctor --accept`, and `init` over drift: a changed policy's diff against the last accepted one and the never-widen check before the re-pin, `--accept-widening` for a loosening), `commands/doctor/state_files.rs` with `state_files/{unix,windows,other}.rs` (the mode and owner of each state file, ADR-071; on Windows the state directory's access list, ADR-083), `state_acl.rs` with `state_acl/windows.rs` and `state_acl/windows/win32.rs` (the access list `init` gives the state directory on Windows, set and read back through Win32 calls, the one file there with `unsafe`, and judged as SDDL with full SIDs, ADR-083), `commands/status/agents.rs`, `commands/init/{ask,summary}.rs` (one line and question per agent, skipped when a yes would change nothing; the agents protected and the steps left), `commands/init/state.rs` (OpenMoat's own state: the directory, the default policy, the audit log and its keys, the search-path snapshot), `commands/init/json.rs` (`init --format json`: the document, and its refusal without `--hosts`, `--yes` or `--dry-run`), `commands/init/opt_in.rs` and `commands/uninstall/opt_in.rs` (the two opt-in questions of ADR-106 and their undo), `canary.rs` with `canary/decoys.rs` (decoy keys: where they go, their values, `canaries.json`), `start.rs` with `start/{shim,rc}.rs` (sandboxed start: the shims in `~/.moat/bin`, the two lines in the shell's start-up file, `start.json`) and `start/enable.rs` (turning it on for the agents chosen, with the score each gains, for `init` and `openmoat confine`), `commands/confine.rs` (`openmoat confine` and `--off`, ADR-108 §8), `opt_in.rs` (their `status` and `doctor` rows), `commands/policy/upgrade/widening.rs` (what an upgrade widens, applied only with `--accept-widening`, ADR-111), `commands/policy/compare.rs` (`openmoat policy diff [--widen]`), `widen.rs` (the never-widen check's contexts, bundled MoatBench cases and text), `commands/policy/upgrade/summary.rs` (the upgrade's changes grouped by what they do, read from the policy before and after; a pattern a broader one of its rule still covers is counted, not named) and `upgrade/grants.rs` (the older directory grants the upgrade brings up to date), `arguments.rs` (an MCP call's JSON arguments flattened for `when:` conditions, ADR-113), `exit.rs` |
| `crates/openmoat-sdk` | `lib.rs` (the public surface and versions), `action.rs` (the stable action shapes and their JSON form), `context.rs`, `facts.rs` (filesystem facts as the core's resolvers), `session.rs` (session taint), `policy.rs` (parse, repository merge), `engine.rs` (`Engine`: decide, `paths`), `decision.rs`, `error.rs`, `fs.rs` (`fs` feature); `tests/conformance.rs` (every fixture against the engine, and the vectors for the JS run); `examples/agent_loop.rs` |
| `crates/openmoat-wasm` | `lib.rs` (exports), `buffers.rs`, `protocol.rs` (the requests, `ABI_VERSION`), `engines.rs`, `json.rs` |
| `sdk/js` | `src/index.js` and `src/index.d.ts` (`load`, `OpenMoat`, `Engine`, `Session`, `OpenMoatError`), `src/adapters/` (`guard.js`, the verdict handling, timing and session every framework adapter shares, and one file per framework: `claude-agent-sdk`, `openai-agents`, `ai-sdk`, `mastra`, `langchain`, each a package subpath importing no framework), `test/` (API, conformance against the engine's vectors, the example, one `adapter-*.test.js` per adapter driving it as its framework does), `examples/agent-loop.js`; `dist/` is built by `scripts/ci/sdk-js.sh` and not committed |
| `plugins/` | generated, never edited (ADR-099): one package per agent's own plugin channel, from `HostSpec::plugin` (`openmoat-hosts/src/contract/plugin.rs`, each host's `host/<module>/plugin.rs`; the shared builders in `wire/plugin_package.rs`: the POSIX guard script a hook-command package runs in place of the binary, the hook file in the host's own `HookFile` layout, `init`'s `OwnedFile` plugin finding `openmoat` on the search path; Hermes Agent's Python plugin is `host/hermes/integration/plugin.py`), the marketplace files and `README.md`, written by `openmoat_hosts::plugin::files` and compared by `openmoat-hosts/tests/plugins.rs` (`OPENMOAT_TEST_UPDATE_PLUGINS=1`); `commands/guard/plugin.rs` is `guard --plugin` (a `MOAT_HOME` other than `~/.moat` refused; stand aside where `init`'s pinned hook for the hook file this environment reads (`HostConfig::for_environment`, never `hosts.json`) decides, no settings file turns that hook off by name (`project_settings/switched.rs`) and, for a plugin host, `init`'s plugin itself reported loading (`heartbeat::reported_since_change`)), `commands/guard/loaded.rs` the `--heartbeat` report, `plugin_record.rs` what `doctor` reports of each package, and `openmoat-audit`'s `store/package.rs` the events a package decided; each package's installed folder is in `kernel-self` from `PluginSpec::installed` (`tests/protect.rs`) |
| `crates/openmoat-core/policies/default-v1.yaml` | shipped default policy |
| `crates/openmoat-core/policies/{policy,repo-policy}-v1.schema.json` | JSON Schemas of policy schema version 1 for editors (the person's policy; repository policies and packs), hand-written; `tests/policy_schema/` holds them to the model (ADR-103) |
| `tests/conformance/{attacks,benign,review}.yaml` | executable security claims |
| `crates/openmoat-hosts/src/host/<module>/fixtures/*.json` | real host payloads |
| `tests/fixtures/sandbox/` | generated host sandbox settings and Seatbelt profile for the default policy |
| `crates/*/tests/` | end-to-end tests of the binary in one target, `crates/openmoat-cli/tests/e2e/` (one module per area: `cli`, `alias`, `guard`, `cursor`, `cursor_sandbox`, `deliver`, `copilot_cli`, `openclaw`, `pi`, `gemini_cli`, `opencode`, `hermes`, `cline`, `config_change`, `lock`, `lock_settings`, `install_path`, `binary_path`, `approvals`, `allow`, `allow_expiry`, `allow_files`, `anchor`, `edit`, `escapes`, `heartbeat`, `home_screen`, `hosts`, `human_only`, `listings`, `mcp`, `mcp_gateway`, `packs`, `permission_mode`, `protection`, `provenance`, `audit`, `export`, `team`, `paths`, `policy_upgrade`, `policy_migrate`, `upgrade_path`, `push`, `replay_report`, `moatbench`, `sandbox`, `sandbox_sync`, `sandbox_exec`, `run`, `run_guard`, `uninstall`, `canary`, `check_diff`, `closed_pipe`, `codex`, `continue_cli`, `host_failures`, `proxy`, `proxy_ca`, `proxy_session`, `proxy_tls_sessions`, `remote_approvals`, `repo_policy`, `secret`, `session_code`, `taint`, `taint_answered`, `trust`, and `differential/` for the same scenarios against every enforcement layer, with `differential/agents` running the pinned real Claude Code against a scripted fake API; `common` is the shared helper module), conformance runner, the README and USAGE verdict tables checked against the default policy (`openmoat-core/tests/doc_tables.rs`), architecture invariants (`openmoat-core`, `openmoat-hosts`, and `openmoat-cli/tests/architecture.rs` for the approval channels) |
| `docs/` | INSTALL, USAGE, DEMO, SANDBOX, POLICY, SDK, ARCHITECTURE, THREAT_MODEL, ROADMAP, CHALLENGE, ADDING_AN_AGENT, MOATBENCH, BENCHMARKS, COVERAGE and EVIDENCE (generated), `adr/` |
| `scripts/ci/quality-gate.sh` | the local gate: fmt, clippy and tests, as CI runs them |
| `scripts/bench/` | `external.py`: outside benchmark datasets (RedCode-Exec, agent-egress-bench) turned into tool calls and decided by `openmoat policy check`; `redcode.py` and `egress.py` convert each dataset, `decide.py` runs the binary in a throwaway home, `report.py` scores and writes the tables (`docs/BENCHMARKS.md`); `calls.py` the same calls as `openmoat bench --calls` lines, `guard_session.py` drives `openmoat bench --calls -`, `session.py` the session-driven run and its comparison with the engine-only one (ADR-145); `agentdojo_calls.py` AgentDojo's tool calls as OpenMoat calls and what runs, `agentdojo_openmoat.py` the AgentDojo runner (needs AgentDojo, a preview); `test_*.py` and `samples/` (cases in the suites' formats written for the tests) test them offline; standard library only outside the AgentDojo runner, the datasets are passed in and never run |
| `scripts/smoke-real-agents.sh` | a person's check of the protections with their own Claude Code, Codex, Gemini CLI, pi and GitHub Copilot CLI in a throwaway home (CONTRIBUTING "Testing with real agents") |
| `scripts/ci/latest-agents.sh`, `scripts/ci/latest-agents/` | the weekly check of each agent's latest release in a throwaway home; `agents.json`, generated from each host spec's `weekly` (`host/<module>/weekly.rs`, `tests/docs/weekly.rs`), records each agent's install, the release its adapter was checked against and its golden shell payload; `hosts/<agent>.sh` holds each record's own steps; `README.md` says what each agent's run proves |

## 11. Testing layers

| Layer | Where | Runs |
|---|---|---|
| Unit | next to the code (`#[cfg(test)]`, `tests.rs` modules) | every PR, all OS |
| Architecture invariants | `crates/openmoat-core/tests/architecture.rs` | every PR |
| Conformance (decide) | `tests/conformance/` through `crates/openmoat-core/tests/conformance/main.rs`; generates `docs/COVERAGE.md` and fails on a threat class without an attack fixture | every PR, all OS |
| Policy compiler | `crates/openmoat-core/tests/ir_consistency.rs` (IR against the engine on the conformance fixtures), `ir_never_widens.rs` (generated policies) | every PR, all OS |
| Policy JSON Schemas | `crates/openmoat-core/tests/policy_schema/`: each closed object, choice and enum of the schemas against the fields and variants serde names, and the default policy, the packs and POLICY.md's examples against the schemas, with a validator for the keywords the schemas use | every PR, all OS |
| Golden host payloads | `crates/openmoat-hosts/src/host/<module>/fixtures` | every PR |
| Protection matrix (ADR-079 decision 5) | `crates/openmoat-hosts/tests/docs/` (`main.rs` and `{protection,matrix,marks,cfg,weekly}.rs`): `docs/PROTECTION.md` from the host specs, the end-to-end tests marked `// protection: <claim> <agents> <oses>` (a mark checked against the test's `#[cfg]`) and the weekly records' `proves`; fails when the page differs or a mark is wrong | every PR, all OS |
| End to end | `crates/openmoat-cli/tests/e2e/` (real binary, isolated `HOME`/`MOAT_HOME`) | every PR, all OS |
| Differential (ADR-019) | `crates/openmoat-cli/tests/e2e/differential/` runs `tests/differential/scenarios.yaml` (attacks, benign work, CVE replays) against every enforcement point: the hook decision, and each host sandbox whose binary is present. A layer that disagrees with a scenario's recorded verdict fails the suite; a missing host binary skips that layer visibly, or fails it with `MOAT_REQUIRE_HOST_BINARIES` set. `MOAT_CLAUDE_BIN` and `MOAT_CODEX_BIN` (`scripts/ci/host-binaries.sh` fetches the pinned ones) point it at the host binaries. Its `scripts` list runs hostile project scripts as `npm test` under `openmoat run`, Claude Code's sandbox and `codex sandbox -P moat` and asserts the OS outcome; `docs/EVIDENCE.md` is generated from it (`OPENMOAT_TEST_UPDATE_EVIDENCE=1`) | every PR: hook layer and `openmoat run` (macOS, Linux), where the host layers skip visibly; the host layers by hand |
| Stock Linux `openmoat run` | `crates/openmoat-cli/tests/e2e/run/` and the hostile scripts' column without bubblewrap (`landlock-port-only`, which CI also runs with the namespace turned off in a test build, `MOAT_TEST_NO_NETNS`), with `MOAT_TEST_STOCK_LINUX=1` on a machine without bubblewrap and with unprivileged user namespaces restricted: the port-only notice and `doctor` warning, `--netns=require` exiting 64, `--isolate` and a `--write` outside the project refused, every script meeting `scenarios.yaml`; elsewhere `stock_linux.rs` skips, and every other Linux run must get a network namespace | by hand |
| Proxy | `crates/openmoat-proxy/tests/proxy/`: a real listener and a local upstream on loopback, names mapped by a test resolver, no external network | every PR, all OS |
| SDK conformance | `crates/openmoat-sdk/tests/conformance.rs`: every fixture through the Rust SDK equals the engine's decision (verdict, rules, reasons, context); `scripts/ci/sdk-js.sh` runs the same fixtures through the WebAssembly module under Node | every PR (Rust); the JS run before each npm publish (`release.yml`) |
| Fuzz | `fuzz/` (CONTRIBUTING "Fuzzing") | by hand |
| Latest agents | `scripts/ci/latest-agents.sh` per agent of `scripts/ci/latest-agents/agents.json`: the agent's latest release, `openmoat init`, `status` and `doctor`, the real agent loading the hook against a local fake model API where it runs without an account, and guard payloads in its format; a newer release than the adapter was checked against is reported, a failure opens one issue per agent | weekly and by hand, `latest agents` workflow (not required) |

CI (`.github/workflows/ci.yml`, CONTRIBUTING "CI") runs `cargo fmt --check` and clippy on
Linux and `cargo test --workspace --all-features` on macOS, Linux and Windows, plus CodeQL
(Actions, JavaScript, Python and Rust, pull requests from forks included).

## 12. Egress proxy

`openmoat proxy [--listen 127.0.0.1:<port>]` is the default-deny network exit from ADR-020.
Without `--listen` it binds `127.0.0.1` and the policy's `sandbox.proxy_port` when that
is set, the port the host sandboxes then send their commands' traffic to (§13; run it as
a user service), and `127.0.0.1:18080` otherwise. `openmoat run` serves the same proxy, brokered secrets included, from a thread
on an ephemeral loopback port and makes it the agent's only way out (§14). It is our own code on
`std::net` and `httparse` rather than `codex-network-proxy` or `sandbox-runtime` (#171):
the first is not on crates.io and would add over a hundred crates, the second would put
Node.js in the trusted base, and neither checks the ClientHello's SNI against the CONNECT
host outside TLS termination. It decrypts only where a brokered secret says `tls:
terminate`, in `openmoat run` (step 4, ADR-043), and where a `requests:` entry the proxy
holds names the host (ADR-062): in `openmoat run`, and in the standalone proxy for a
session whose credential carries the trust mark (`openmoat_proxy::Trust`). A connection
to such a host it cannot terminate is refused or relayed as `requests_untrusted` says
(`server/terminate.rs`); the rules themselves are `openmoat-core/src/requests.rs`'s, the
same the hook reads commands with (`requests/{command,hook}.rs`).

- **Start-up.** It refuses a non-loopback listen address, a missing installation and a
  drifted policy lock (exit 64). It compiles the policy once, so restart it after a policy
  change. It writes to the audit log under one session id per run (`proxy-<ms>`).
- **Sessions only** (ADR-027, ADR-044). Every request must carry a session credential,
  `Proxy-Authorization: Basic base64(<user>:<password>)` (the agent's proxy URL holds it as
  userinfo), and is recorded under that session (`openmoat-proxy/src/session.rs`).
  `openmoat run` holds its run's one credential. The standalone `openmoat proxy` checks
  credentials it never saw through the `Verify` trait the CLI implements
  (`proxy_session.rs`): Claude Code's `SessionStart` hook issues each session
  `v2.<host>.<expires>.<session>.<t|n>` with its HMAC-SHA-256 under `~/.moat/proxy.key`
  (`commands/guard/session_start.rs`, written to `CLAUDE_ENV_FILE`), and the proxy
  recomputes it; `t` marks a session the hook also gave the proxy CA's trust files
  (`$TMPDIR/moat-session-<id>-ca/`, `proxy_ca/trust.rs`, ADR-062), only when the policy has
  `requests:` hosts the proxy holds and a pinned CA exists. `v1.<host>.<expires>.<session>`
  is still accepted for one release, never trusted. `sandbox.proxy_serve_without_credential` also serves a request that
  carries none, with no session; the stderr note at start-up says which applies.
- **Brokered secrets** (POLICY.md §2.1). `commands/proxy.rs` has `secrets/` read each
  source (a file, an env var, or a keychain item through the OS tool by absolute path)
  into a zeroed-on-drop buffer and hand it to `openmoat_proxy::Broker`. A source that cannot
  be read stops start-up. Only ids, hosts, headers and placeholders are printed. A
  `command` source (ADR-087) is checked by `secrets/program.rs` (a deny `fs.write` rule or
  an administrator-only file, never under `/tmp`), pinned by digest and run by
  `secrets/command.rs` (bare environment, no input, time and size limits, output never
  quoted); `secrets/refresh.rs` renews it on its own thread through the broker's
  `Rotation` handle (`broker/value.rs`: each value's deadline on two clocks, the values it
  replaced kept for the leak and echo checks) and hands the audit writer new masks before
  the new value is used. Past a deadline `Broker::admit` refuses the request
  (`proxy-secret-expired`). A `mint` source (ADR-118) renews the same way through the
  same `Fetch` trait: `secrets/mint.rs` reads the person's credential file, signs the
  provider's request (RS256 JWTs, SigV4) and sends it to the provider's fixed endpoint,
  never through the agent's proxy. A secret with `helper:` is also handed to a tool's
  helper: `openmoat credential` sends `MOAT-HELPER/1` with the session credential on
  the proxy's port, `Broker::hand_out` checks the tool, the host and the deadline, and
  the answer is an audit row (`proxy-helper`) before the value is sent.
- **Per connection,** in this order:
  1. Read the request head, at most 16 KiB within 10 s. Two forms are served:
     - `CONNECT host:port`
     - one absolute-form `http://` request

     In session mode, verify the credential next (constant-time comparison; two
     `Proxy-Authorization` headers are malformed). A missing, malformed or wrong one gets
     `407` with `Proxy-Authenticate: Basic realm="moat"` and a `proxy-session` row without
     a session; nothing else happens. Then take the session's share of the connections
     (below), or answer `503`.

     Refuse (`proxy-secret`) a request whose head, or body bytes read with it, carries a
     brokered secret's placeholder or value when the host is not that secret's own.
  2. Decide the host as a `fetch` atom through `CompiledPolicy` (POLICY.md §4). Only
     `allow` passes. A `review` or a `defer` is refused, because the proxy cannot prompt.
     `metadata.google.internal` and `metadata.goog` are refused by name whatever the
     policy says. Then the port (`decide/ports.rs`): a host allowed by a pattern without
     a port passes on 443 and 80 only; `host:port` as a `fetch` atom, against a second
     policy compiled at start-up from the deny rules and the allow rules' `host:port`
     patterns, allows that port or refuses it; any other port is `proxy-port`.
     `openmoat run` decides with the user policy plus the project's repository deny rules
     (`repo::with_repo_denies`), never its review or allow rules. In session mode, the session's taint applies next
     (`decide::tainted`, through `CompiledPolicy::with_taint`). After the session read
     secret material, a host other than that secret's own is refused (`session-taint`),
     because the proxy cannot prompt. The taint is the fold of every agent session linked to
     the run (§14), read through the `TaintLookup` the CLI passes in
     (`taint/run.rs`); at the standalone proxy, the fold of the session itself, with the
     effective policy of the directory its credential was issued in (`taint/issued.rs`).
     A history that cannot be read refuses (`proxy-session`).
  3. Resolve the name with the system resolver (IP literals skip it), as a fully
     qualified name (`name.`) so no search domain is tried first; on Windows as written
     (`upstream::resolver_name`). Refuse the
     connection when any resolved address is loopback, link-local, a cloud metadata
     address (`100.100.100.200`, `fd00:ec2::254`; NAT64, IPv4-mapped, IPv4-translated,
     6to4 and Teredo forms included)
     or not unicast. Also refuse it when an address is private, CGNAT, benchmarking,
     reserved (`240.0.0.0/4`), unique-local or site-local (`fec0::/10`) and no allow
     rule names that address (POLICY.md §5.2). Those rules are
     compiled once at start-up into a second policy that holds only address patterns.
     Each resolved address is also matched against the policy's deny rules (in canonical
     text form, and a NAT64, IPv4-translated, 6to4 or Teredo address also as the IPv4 addresses it
     carries); a match refuses
     the connection (`proxy-address`, the deny rule's id in the reasons), while allow rules
     on addresses never open more here. Connect only to an address that was checked. A
     connection whose own end has the address it reached went to this machine (its LAN
     or public address, where services on every interface answer) and is closed before
     a byte is sent (`proxy-address`).
  4. For CONNECT:
     - answer `200`, then read the TLS `ClientHello` (up to 64 KiB, reassembled across
       records);
     - its SNI must equal the CONNECT host. For an IP-literal host there must be no SNI.
     - Anything else, including non-TLS bytes, closes the tunnel before one byte is
       forwarded.
     - In `openmoat run`, or in the standalone `openmoat proxy` with
       `sandbox.proxy_tls_sessions` for a session whose credential carries the trust
       mark (`Trust::All`, ADR-141 §4), when a secret of the host says `tls: terminate`
       and the request is an authenticated session's (a request served without a
       credential never is, ADR-044), the proxy does not connect yet: it records the CONNECT and terminates the tunnel
       (`server/terminate.rs`, `exchange.rs`, ADR-043). It finishes the handshake with a
       leaf its CA signs for the host (ALPN `http/1.1` only), reads one origin-form
       request (`request/origin.rs`: `Host` must name the tunnel's host and port,
       `Accept-Encoding` becomes `identity`, the plain-HTTP framing rules below), runs
       the leak check on its head and body (raw, and without chunked framing), the
       secret's `allow` rules (`proxy-secret-route`) and the session's taint, and only
       then resolves, connects and verifies the host's certificate against the
       system's roots with the CONNECT host as the name (`proxy-tls` when it does not
       verify). It records the request (`https://host:port`, the method as the tool),
       puts the value in, forwards the body, and relays the answer: head checked (no
       `101`, no coding but `chunked`), head and body searched for every brokered value
       with the end held back (`broker/echo.rs`), a chunked body sent in the proxy's own
       chunks; a value stops it (`proxy-secret`). One request per tunnel: nothing the
       agent sends after its body is read.
  5. For plain HTTP:
     - rewrite to origin form;
     - the `Host` header must match the target;
     - drop hop-by-hop headers (`Connection` and the headers it names, `Proxy-*`, `TE`,
       `Trailer`, `Upgrade`, `Keep-Alive`) and add `Connection: close`;
     - refuse `Content-Length` with `Transfer-Encoding`, more than one `Content-Length`,
       one over 2^31 - 1, a framing header spelled with `_` (`Transfer_Encoding`), and a
       port with anything but digits;
     - refuse an HTTP/1.0 request that carries `Transfer-Encoding` (RFC 9112 §6.1);
     - forward one request: its head and its body, delimited by `Content-Length` or
       `chunked` framing (a request with neither has no body). Whatever the client sends
       after that body, such as a pipelined request for another host, is read and
       dropped, never forwarded. Chunked framing the proxy cannot follow, including a
       chunk size over 2^31 - 1, is refused (`proxy-request`); when the relay finds it
       after the head, the connection closes and a second row records why;
     - before connecting, refuse a request that a secret going into it has `allow`
       rules for and that they do not name (`proxy-secret-route`, POLICY.md §2.1);
     - after the row is recorded, put the value of each brokered secret the host owns
       and that sets `plain_http` into the head of a request to its port (`port`, or 80;
       POLICY.md §2.1), except into a `TRACE`
       or `TRACK`, whose answer echoes the request. The head is zeroed once
       it is written. A secret without `plain_http` is not injected, and the row's reasons
       say so.
  6. Record one audit row: host `proxy`, the method as the tool, the action
     `net` `connect://host:port`, `http://host:port` or, for a request inside a
     terminated tunnel, `https://host:port` (never the path), and the verdict
     and rules. If the row cannot be written, the connection is refused.
  7. Relay bytes both ways. A connection is closed after 120 s with no bytes in either
     direction. A plain-HTTP client stream keeps being checked for brokered secrets,
     across read boundaries. A chunk that completes one is not forwarded: the
     connection closes and a second row (`proxy-secret`) is recorded. In session mode
     the relay asks every second, between reads, whether the session's taint (looked up
     at most a second ago, once per session, `Sessions::taint_within`) still allows the
     host; when it no longer does, a `session-taint` row is recorded and the connection
     closes (`server/recheck.rs`, `tunnel::Recheck`).
- **Rule ids of its own:**
  - `proxy-address`: refused destination
  - `proxy-sni`: SNI missing or mismatched, or not TLS
  - `proxy-request`: unparseable or unsupported request
  - `proxy-upstream`: DNS or connect failure
  - `proxy-secret`: a brokered secret sent towards a host other than its own, or a
    value in the answer to a terminated request
  - `proxy-secret-route`: a request that would get a brokered value and that the
    secret's `allow` rules do not name
  - `proxy-tls`: a terminated tunnel's handshake failed on either side, or the host's
    certificate did not verify
  - `proxy-port`: an allowed host on a port no rule names
  - `proxy-capacity`: connections answered `503` at accept, before a head was read;
    one row at once, then one per 10 s with the count (`server/capacity.rs`)
  - `proxy-session`: in session mode, no valid credential, the session's share of the
    connections used up, or its history unreadable; a missing or invalid credential,
    like an unreadable head (`proxy-request`), is recorded at once the first time, then
    counted, one row per 10 s with the count (`server/unauthenticated.rs`)
  - `proxy-audit`: written to stderr only, since the audit log is what failed
- **Limits:**
  - 256 concurrent connections; the next is answered `503`.
  - At most half of them per session, and half for the connections that have not
    presented a credential yet, counted together (`slots.rs`, #555); with
    `sandbox.proxy_serve_without_credential`, half for the requests served without one,
    counted together too (ADR-044).
  - 10 s to connect upstream.
  - One thread per direction of each connection.
- **Not yet:** TLS termination in the standalone `openmoat proxy` for brokered secrets
  by default (`tls: terminate`; it terminates `requests:` hosts for sessions that
  received the CA's trust files, ADR-062, and the secrets' hosts too only with
  `sandbox.proxy_tls_sessions`, ADR-141 §4, `server/terminate.rs`,
  `proxy_ca/sessions.rs`), keep-alive inside a terminated tunnel, a session credential for Codex's traffic through
  the standalone `openmoat proxy` (Codex's upstream cannot carry one, ADR-044), and a
  policy reload without restart.

## 13. Standard tier: host sandboxes

ADR-018's default tier configures each host's own sandbox from the policy, through the
one IR of ADR-019 (`openmoat_core::ir`, `crates/openmoat-cli/src/sandbox/`).

```
policy.yaml ─► ir::lower (project = placeholder) ─► Enforcement ─┬─► claude::generate ─► settings.json "sandbox"
                                                                 ├─► codex::generate  ─► config.toml [permissions.moat]
                                                                 └─► cursor::generate ─► sandbox.json
```

- **One plan from the specs.** `Plan` (`sandbox/plan.rs`) holds one generated `Output`
  per host whose spec names a `SandboxSpec`, each from the `SandboxBackend` of its
  format (`SandboxBackend::generate`, given the IR, the proxy port, the home's
  spellings, the `moat` binary's paths and the host's settings file). The formats and
  their modules are listed once, in `backend_of` in `sandbox.rs`; nothing else names a
  format's module, which `openmoat-hosts/tests/architecture` holds.

- **One host-wide lowering.** Host settings are per user, not per session, so the IR
  is lowered once with a placeholder project. Each backend maps project patterns to
  the host's own workspace: Claude Code's working directories (implicit), Codex
  `:workspace_roots`, the workspace Cursor opened (implicit).
- **Reads.** `sandbox.read_roots` lowers to an `Allowance`, kept apart from the IR's
  read rules so the IR's own verdicts stay the hook's or stricter.
  `Checker::check_os` is the reference for OS layers: deny rules, then allowances,
  then the IR's rules. Claude Code gets `allowRead` plus
  `permissions.blockReadsOutsideWorkingDirectories`; Codex gets an explicit profile
  (`:minimal`, the roots, the workspace) that does not extend `:workspace`, which reads
  the whole disk; Cursor gets `readBoundary: "workspace"` and `additionalReadPaths`.
  Cursor's `sandbox.json` has no deny key, so a root with a denied path below it is
  left out (loss) and patterns denied inside the workspace stay open (allowance).
- **Writes** stay in the project, the temp directory and paths an allow rule names as
  a literal tree. Deny rules become `denyWrite` (Claude Code) or `deny`/`read` entries
  (Codex, which has no write-only glob).
- **Network** has two modes. Neither leaves a direct route out.
  - *Default (no `sandbox.proxy_port`): each host's own proxy.* The `net` rules'
    domain names become `allowedDomains` with `strictAllowlist` (Claude Code) and
    `network.domains` behind `features.network_proxy` (Codex). Hosts that are not
    domain names (`169.254.*`) stay unlisted, so they stay denied. Codex's profile also
    states `allow_local_binding = false` (its default), and `doctor` names it when on.
    Claude Code `httpProxyPort`/`socksProxyPort` set by hand are reported, because
    they replace the allowlist.
  - *Opt-in (`sandbox.proxy_port` set): through `openmoat proxy` (§12).* This adds
    OpenMoat's audit rows, brokered secrets and private-address checks. The cost is
    that the proxy must be running: a stopped proxy leaves commands without network,
    never with direct network. It stays opt-in until `openmoat init` can install the proxy
    as a user service (#272). `openmoat doctor` and `openmoat status` warn when nothing listens
    on the port. They check by trying to bind it, so the proxy records nothing.
  - *Claude Code, opt-in:* `httpProxyPort` and `socksProxyPort` both name the port, so
    Claude Code runs no proxy of its own and sandboxed commands have no other route out
    (verified on 2.1.292; the sandboxing docs, "Custom proxy configuration").
    - Its `allowedDomains`, `deniedDomains` and local-address check then no longer
      apply to that traffic. `openmoat proxy` decides by the same policy.
    - The lists are still written. They apply again if the ports are removed, which
      `doctor` reports. `strictAllowlist` in user settings keeps a repository's
      settings from changing the ports or adding domains.
    - Loss: SOCKS5-only programs (`ALL_PROXY`, ssh through it) have no network, since
      `openmoat proxy` speaks HTTP.
  - *Codex has no setting for an external proxy.*
    - `codex sandbox` always starts its own proxy on an ephemeral loopback port and
      enforces `network.domains` there. The profile allows commands no other connection
      (`curl --noproxy '*'` fails; codex-cli 0.160.1).
    - That proxy hands what it allows to an upstream only when the Codex process has
      `HTTP_PROXY`/`HTTPS_PROXY` and `allow_upstream_proxy` is on
      (`network-proxy/src/upstream.rs`). No `config.toml` key names the upstream.
    - Opt-in adds `allow_upstream_proxy = true`, which `doctor` names when it is
      turned off.
    - Starting Codex with both variables set to `http://127.0.0.1:<port>` is the
      user's step (allowance `codex.upstream`). It routes Codex's own API requests
      through `openmoat proxy` too.
- **Losses and allowances.** A backend narrows what it cannot express and reports it
  as a loss. It may widen only where the host cannot run otherwise (the read roots,
  Codex `:minimal` and `:tmpdir`, Claude Code's working directories and unblocked
  system paths, directory nodes left out of `denyWrite`, `.git` outside its
  code-execution paths so `git commit` works), and each of those is
  listed. `openmoat sandbox show` and `sandbox sync` print both; `doctor` counts them
  and prints them with `--verbose`.
- **Traps the generators handle** (found in the spike, re-verified on Claude Code
  2.1.290 and codex-cli 0.160.1): a relative pattern in Claude Code user settings
  resolves against `~/.claude`, so every pattern is absolute (`/**/.env`); a directory
  in `denyWrite` covers its subtree, so `**/.claude` (a directory-node rule) is left
  out and `.claude/worktrees/*` stays writable; Claude Code's `allowRead` of a `**/`
  exception re-opens it everywhere, so exceptions are dropped; Codex accepts globs
  only for `deny` and not under `:tmpdir`, and keeps `.git` read-only.
- **Writing and pinning.** `openmoat init` and `openmoat sandbox sync` merge the generated
  keys into the files, keeping every other key (JSON values; TOML through `toml_edit`,
  comments included), and back each file up first. `policy.lock` pins Claude Code's
  `settings.json` whole except the cosmetic `theme` key (§6) and Codex's `config.toml` by the canonical text of the part
  OpenMoat owns (`default_permissions`, `[permissions.moat]`, `features.network_proxy`),
  because Codex writes trusted projects into that file itself, and Cursor's
  `sandbox.json` whole. Drift is
  `kernel-integrity`. `doctor` also fails on a weakened or out-of-date setting,
  including a Claude Code proxy port that does not match `sandbox.proxy_port` (missing
  when it is set, present when it is not).
- **Asking and undoing.** Before writing anything, `openmoat init` lists the agents whose
  configuration directory exists and asks per agent at a terminal; `--hosts` and
  `--yes` skip the questions, and without a terminal no agent's files change.
  `openmoat uninstall` (`commands/uninstall.rs`, a person at a terminal; `kernel-self`
  denies it to agents) is the inverse: it removes exactly the hook entries
  (`hook_file::remove`) and sandbox keys (`claude::remove`, `codex::remove`,
  `cursor::remove`) init
  writes. When what is left equals a backup that holds none of OpenMoat's entries, it
  writes that backup's bytes back; when nothing is left and no such backup exists, init
  created the file and it is deleted; otherwise the user's later changes stay with the
  backups. The lock then drops those files (`integrity::unpin`) without re-pinning
  anything else.

## 14. Lightweight tier: `openmoat run`

ADR-018's tier for machines without a container or VM runtime puts the whole agent in
one sandbox generated from the policy. The code is in `crates/openmoat-cli/src/commands/run.rs`
(with `run/{macos,linux,windows,unsupported}.rs`, chosen by `cfg` in one place) and
`crates/openmoat-cli/src/sandbox/{seatbelt,landlock,seccomp,write_token}.rs`. On Windows
the tier is a write-restricted token in a job object, which holds writes and the process
tree and neither reads nor the network (ADR-115); after `openmoat agent-account setup` the
agent starts as a local account of its own instead, whose access-list entries hold writes
and the policy's literal read denies, and whose Windows Filtering Platform filters hold
its network to the run's proxy (ADR-129). On Linux the Isolated
tier (bubblewrap around the same rules) is the default where bubblewrap works;
`run/isolation.rs` chooses the tier before anything starts (ADR-080).
`run/boundary.rs` turns the tier, the network, the kernel's Landlock ABI and the
relay token's handling into the run's boundary record (`openmoat_core::boundary`,
pure data), which the platform completes once the agent started: on Linux the
thread that starts it reads its `/proc/<pid>/status` and stops it when `NoNewPrivs`,
the seccomp filter or the Landlock ruleset is not in force; under bubblewrap
`openmoat isolated` does that inside and reports it out. The record is one
`run-boundary` audit row per run, and `openmoat run --print-boundary` prints the
plan without starting anything (ADR-089).

```
policy.yaml ─► ir::lower (this project) ─► Enforcement + Grants ─┬─► seatbelt::generate ─► sandbox-exec -p <profile> <agent>
                                                                 └─► landlock::generate + seccomp ─► restricted thread ─► <agent>
openmoat run ─► openmoat proxy (thread, 127.0.0.1:<ephemeral>, session mode) ◄── HTTP(S)_PROXY (with credential) ── agent and its commands
         └► hook decisions (same port, MOAT-GUARD/1) ─► openmoat guard (outside) ◄── MOAT_GUARD_SOCKET + MOAT_GUARD_TOKEN ── openmoat guard (agent's hook, inside)
```

- **Start-up.** `openmoat run` refuses a missing installation and a drifted policy lock
  (§6), and a session without a project: the home directory, an ancestor of it or a
  filesystem root. It resolves the agent's executable through `PATH` and its symlinks,
  binds a loopback port, and generates the sandbox. It then prints what the user must
  know: the proxy address and audit session; that the agent's own sandbox must be
  off, because sandboxes do not nest (Seatbelt refuses a second profile); and every
  loss and allowance. Then it starts the agent. SIGINT is caught (`signal-hook`) so
  that Ctrl-C reaches the agent without taking down the proxy under it. The agent
  exiting non-zero makes `openmoat run` exit 1.
- **One lowering per session.** Unlike §13, the IR is lowered for the real project and
  home in both their spellings. `Grants` adds what the session needs: the proxy port, the
  temp directory, the agent's executable (a process cannot start from a file it cannot
  read) and `--write` paths (the agent's state). Each grant is an allowance, and deny
  rules still win over it.
- **Network.** Neither sandbox can name a host. The sandbox allows only the proxy's
  loopback port, and the proxy decides each host by the policy (§12) and refuses
  loopback destinations, so the open port reaches no other local service.
  `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` (both cases) point at it, and `NO_PROXY`
  is removed. A program that ignores them has no network; that is the one loss for the
  default policy.
- **Session credential** (ADR-027). `openmoat run` makes one credential per run: session
  `run-<ms>-<8 hex>` and a 256-bit token from `/dev/urandom`. The proxy variables hold
  `http://<session>:<token>@127.0.0.1:<port>`, and the proxy serves that session alone
  (§12), so a program that drops the URL's userinfo gets `407`. The session is the audit
  session of every proxy row and is printed in the banner. `MOAT_RUN_SESSION` names it
  for the agent, so `openmoat guard`, started by the agent, records one link row per agent
  session in the run's session (host `moat-run`, `taint/run.rs`). The proxy folds the
  linked sessions' taint from those rows. The port is ephemeral and the proxy private
  to the session, unlike the Standard tier's opt-in long-running `openmoat proxy` on
  `sandbox.proxy_port` (§13).
- **Proxy CA** (ADR-043, `proxy_ca.rs`). When a secret says `tls: terminate`, `openmoat run`
  loads the CA from `~/.moat/proxy-ca/` before anything starts: both files must be
  pinned in the lock and present, or the run refuses and names `openmoat proxy ca init`.
  It writes the certificate, and a bundle of the system's roots with it, to a private
  directory under the temp directory (`proxy_ca/trust.rs`), grants the agent that
  directory and names the files in the agent's environment: `NODE_EXTRA_CA_CERTS` gets
  the certificate alone; `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `PIP_CERT`,
  `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` and `CARGO_HTTP_CAINFO` the bundle. The files go
  when the run ends, and no trust store on the machine changes, so only the commands
  the run starts trust the CA. Without a system root bundle only Node.js clients get
  it, and the banner says so.
- **Hook decisions** (ADR-028, `crates/openmoat-cli/src/guard_relay/`). The agent's
  hooks run `openmoat guard` inside the sandbox, which can neither read nor write the
  OpenMoat state directory. `openmoat run` sets `MOAT_GUARD_SOCKET` (the proxy's address)
  and `MOAT_GUARD_TOKEN` (256 bits from `/dev/urandom`, made per run); where a host's
  spec gives a way (`HostSpec::tool_token`, ADR-075), its tool commands start through
  `commands/run/tool_shell.rs`, which drops both. A guard with
  both sends its raw payload, `--host`, working directory, a random nonce and the token
  over the proxy's port, behind the prefix `MOAT-GUARD/1\n`, which the proxy hands to
  the service (`openmoat_proxy::LocalService`) instead of reading HTTP. The service
  compares the token in constant time. A wrong one is recorded in the run's session
  (rule `run-guard-token`) and gets no answer. The right one starts `openmoat guard` outside
  the sandbox with the payload and `MOAT_RUN_SESSION`; that guard checks the lock,
  decides, and writes the audit and link rows as anywhere else. The inside guard prints
  the reply (standard output, standard error, exit 0 or 2) only when it repeats the
  nonce; a missing variable, a non-loopback address, a failed connection, the guard's
  10 s budget, a payload over 1 MiB or a malformed reply each deny (`kernel-error`).
  The sandbox profiles are unchanged: no Unix socket and no second port. The guard
  relays only when its own lock is refused the way the run's sandbox refuses it
  (`guard_relay/inside.rs`, ADR-070); with the variables set anywhere else it decides
  itself and records a `run-guard-outside` row. The service decides only the run's
  own agent's calls, in the run's own sessions (a new one, or one its agent's session
  start resumes; at most 64), and refuses any other with a deny and a `run-guard-host`
  or `run-guard-session` row. A relayed call leaves no MCP ticket (ADR-070).
- **Seatbelt (macOS).** `(deny default)`, then:
  - process basics (exec, fork, signals and process info in the same sandbox,
    pseudo-terminals, POSIX shm, the two directory-service lookups
    `opendirectoryd.libinfo` and `.membership`). Not the keychain, not DNS, not `trustd`.
  - `file-read-metadata` everywhere.
  - `/`, the devices and `/private/var/select`; of the terminals only `/dev/tty` and
    the ones `openmoat run`'s standard streams are on (`seatbelt.terminal`, found by
    device number in `/dev` by `run/macos.rs`), never the person's other `/dev/ttys*`.
  - the IR's allow rules and the grants. The write allow rules keep their
    exclusions of an agent's own configuration in the project (`AGENT_CONFIG` in
    `sandbox/patterns.rs`, the globs each host's spec marks in `Protect::runs_later`,
    ADR-091: `.claude/hooks/`, `.mcp.json`, `.cline/hooks/`, …), and a deny of the same
    comes after every grant (`seatbelt.agent-config`, a loss), together with the
    folders directly in the project that hold them (`.github`, `.pi`, `.openclaw`, `.opencode`),
    which cannot be created, renamed or removed; the other `runs-later`
    exclusions (CI, commit-hook managers) are dropped, since installs write them
    (`seatbelt.runs-later`).
  - last, the IR's deny rules, because Seatbelt applies the last match. Their `!`
    exceptions become `require-all`/`require-not`, so a deny with exceptions is exact.
    A read deny covers `file-read-data` and `file-read-xattr` and leaves `stat`
    working. Every deny also names `file-link`, so a denied file cannot be
    hard-linked to a path no deny names (THREAT_MODEL.md §5, "TOCTOU and hard links").
  - a fixed deny of `com.apple.SecurityServer` and `securityd`.

  Globs become `subpath`/`literal` where they name one place, else anchored regexes
  with the engine's semantics. Seatbelt compares the resolved, on-disk spelling, so
  `/tmp` patterns name `/private/tmp`. A path that does not exist yet has the spelling
  it is created with, so on a case-insensitive disk a deny rule's patterns are written
  as regexes in which each letter matches either case (`sandbox/seatbelt/filter.rs`):
  creating `.MCP.json` or `.Claude` is denied like `.mcp.json` and `.claude`. Allow
  rules and every `!` exception stay as written, which can only narrow them. The golden
  for the default policy, on a case-insensitive disk, is
  `tests/fixtures/sandbox/seatbelt-default.sb`. Found on macOS 26: the dynamic
  loader needs to read `/`, a process cannot start from a file it cannot read, and
  `getconf DARWIN_USER_TEMP_DIR` needs the two directory-service lookups.
- **Landlock (Linux 6.7+).** Read+execute below the IR's literal allow trees, the read
  roots, the devices and the agent's executable; of the terminals only `/dev/tty` and
  the ones the standard streams are on (`/proc/self/fd`, `landlock.terminal`), not
  `/dev/pts`. Full access below the project's write
  trees, the temp directory and `--write` paths. `ConnectTcp` to the proxy's port
  only. File access and TCP are hard requirements at ABI 4; abstract-socket and signal
  scoping (ABI 6) and `RESOLVE_UNIX` with no rule granting it (ABI 9: no pathname Unix
  socket made outside) are added where the kernel has them. The ladder of every ABI
  from the floor up, what `openmoat run` does with each and what holds without it is
  one table, `sandbox/landlock/abi.rs` (ADR-082); `run/linux/abi.rs` reads the kernel's
  ABI without restricting anything, for `doctor`, `sandbox show` and `run --verbose`;
  the run's audit row has the ABI `restrict_self` reported when the agent's rules
  applied (`run/linux/launch.rs`, the `run-boundary` row of ADR-089). TSYNC (ABI 8) is not used: it would put the
  rules on the proxy thread too. The rules are applied to a
  thread that then starts the agent: Landlock restricts the calling thread and its
  children, so the proxy thread keeps its audit log and network. Landlock only grants.
  A deny rule or `!` exception inside a granted tree and the proxy's port on other
  hosts stay open. Each is listed as an allowance (`landlock.inside-grants`,
  `landlock.tcp-port`). A grant inside a denied path is not made, and a glob cannot be
  granted (losses). Without a network namespace, whose mounts could cover them, a
  `--write` path holding an absolute `kernel-self` path or lying inside a tree one
  denies (`~/.codex/sessions`), and every `--write` path outside the project, which can
  hold a `**/` one (another repository's `.claude/settings.json`), refuses the run
  (`sandbox::kernel_self_in_writes`, `exposure::kernel_self_refusal`).
- **seccomp (Linux).** Landlock does not restrict UDP, raw or Unix sockets, so the same
  thread applies a seccomp filter after the Landlock rules (`seccompiler`, built in
  `run/linux.rs` from `sandbox/seccomp.rs`). `socket()` is allowed only for an IPv4 or
  IPv6 stream with protocol 0 or TCP (with or without `SOCK_NONBLOCK`/`SOCK_CLOEXEC`);
  every other `socket()` fails with `EPERM`: Unix (the user's D-Bus session bus, nscd,
  systemd-resolved), netlink, packet, raw, UDP, SCTP and MPTCP. `socketpair()` stays
  allowed for stream and sequenced-packet types (`SOCKETPAIR_TYPES`): their sockets are
  connected only to each other, and Node uses them for its children's pipes. A datagram
  pair fails: it can be connected again or sent to with an address, which reaches a
  pathname datagram socket outside on a kernel below Landlock ABI 9. `io_uring_setup`, `io_uring_enter` and `io_uring_register` fail too,
  because a ring creates sockets (`IORING_OP_SOCKET`) without a `socket()` call the
  filter sees; so do `ptrace` and `process_vm_readv`/`writev`, so that a command cannot
  read or change the agent's memory (its tokens), and debuggers do not work. So do
  `keyctl`, `add_key` and `request_key` (the person's kernel keyrings), `unshare` with
  any namespace flag and `clone` with one of them (a new user namespace would give a
  command every capability inside it), `setns` (joining a namespace that exists
  already) and `pidfd_getfd` (copying an open file, such as a socket or a token file,
  out of another process past every path rule; `pidfd_open` stays allowed). `clone3` passes its flags in memory, which a
  filter cannot read: a second filter answers it `ENOSYS`, so glibc falls back to
  `clone`. `sendto`, `sendmsg` and `sendmmsg` with `MSG_FASTOPEN` fail too: TCP Fast Open
  connects an unconnected socket inside the send, without the `connect()` whose LSM
  hook Landlock's port rule checks. x32 calls of the same are refused, and a call under another architecture (32-bit `int 0x80`,
  which has `socketcall`) kills the process. Name resolution needs a Unix socket or UDP,
  so only the proxy resolves names, as on macOS: a tool that ignores `HTTP(S)_PROXY`
  cannot resolve them. Programs that list network interfaces (`getifaddrs`, netlink)
  get an error.
- **Network namespace (Linux, without `--isolate`).** Landlock restricts TCP by port
  only and seccomp cannot read `connect()`'s address, so `run/linux/netns.rs` probes the
  system's `bwrap` and, where it can create the namespaces, starts the agent under
  `/bin/sh -c "trap '' INT; exec …" bwrap --unshare-user --unshare-net
  --die-with-parent --dev-bind / /` (the shell keeps Ctrl-C from ending bubblewrap's
  monitor), running `openmoat isolated` as under `--isolate`: the proxy's port is relayed
  into a namespace with only loopback, and the same Landlock rules and seccomp filter
  apply inside; the Landlock rules are also built outside first, so a kernel without
  ABI 4 is refused before anything starts. `landlock.tcp-port` is dropped from the
  report there. Where `bwrap` is missing or the probe fails, the agent starts as before
  and `openmoat run` prints that the network is restricted by port only; `openmoat doctor`
  warns. In the namespace, `bwrap::project_masks` binds read-only the agent
  configuration (`patterns::AGENT_CONFIG`) and the files `**/` write denies name below a
  folder (`.claude/settings.json`, `.copilot/hooks`) that exist directly in the project,
  and binds onto itself each folder holding them (`.github`, `.pi`, `.claude`), so it
  cannot be renamed away and back.
- **`--isolate` (Isolated tier, Linux).** `run/linux/isolate.rs` starts the agent under
  `bwrap --unshare-all --unshare-user --die-with-parent` with the mounts
  `sandbox/bwrap.rs` generates from the same Landlock rules: each read path read-only,
  each write path read-write, the temp directory as `tmpfs`, then the masks. The project
  is walked (symlinks not followed) and each entry checked with `Checker::check_os`: a
  denied read is covered by a mode-`000` placeholder, a denied write bound read-only, a
  directory whose node alone is denied bound onto itself so it cannot be renamed, as is
  each folder directly in the project that holds agent configuration (`.github`, `.pi`,
  `.openclaw`, `.opencode`). The

  literal paths deny rules name elsewhere are masked the same way, under every spelling
  of the project. Inside, `openmoat isolated` (hidden) binds the proxy's port on the
  namespace's loopback, relays each connection to a Unix socket bound in from a private
  `0700` directory (`openmoat run` relays it on to the proxy), then applies the Landlock
  rules and seccomp filter to the thread that starts the agent. Missing or unusable
  `bwrap` (a probe runs first) refuses with exit 64; macOS refuses (#175).
- **Windows** refuses with exit 64; the Standard tier is the answer there.
- `openmoat sandbox show` prints both lightweight outputs for the current directory, before
  the session's grants are added. The executing tests in `tests/e2e/run.rs` run
  `/bin/sh` payloads under the real sandbox on macOS and Linux; on Linux they show Unix
  and UDP sockets and `io_uring` failing with `EPERM` while TCP to the proxy works, and
  `run/linux.rs` applies the filter to a test thread. `tests/e2e/run_guard.rs` runs a
  hook inside `openmoat run` and checks its decision, audit row, link row and the egress
  taint that follows, and that a wrong token or a forged reply denies.
