# ADR-141: Credentials for agent sessions outside `openmoat run`

Status: accepted; decisions 1 to 4 built (decision 4 opt-in, `sandbox.proxy_tls_sessions`)
· Date: 2026-11-29 · Builds on ADR-043 (TLS termination), ADR-044 (standalone proxy
sessions), ADR-054 (agent logins in the sandboxes), ADR-062 (session trust files) and
ADR-118 (minted credentials, preview) · Follows up #247

## Context

A brokered secret (ADR-020) keeps a value from the agent: the agent holds a placeholder
and the proxy puts the value in. Two ways reach HTTPS:

- **TLS termination** (`tls: terminate`, ADR-043): the proxy decrypts the tunnel with a
  certificate from OpenMoat's own certificate authority (CA), a CA whose name
  constraints let it sign only the hosts the policy lists. Only `openmoat run` points
  the agent's TLS clients at that CA, so only there is a value put into HTTPS. The
  standalone `openmoat proxy` says so at start-up and relays those tunnels, placeholder
  and all.
- **Credential helpers** (`helper:`, ADR-118): git's credential helper and the AWS tools'
  `credential_process` ask the proxy for a minted value over its port (`MOAT-HELPER/1`),
  with the session's proxy credential. Only `openmoat run` writes the git and AWS
  configuration that makes the tools ask.

Most agents run under the hook alone, without `openmoat run`. What reaches their commands:

| Agent | Proxy session for its commands | Source |
|---|---|---|
| Claude Code | yes: `SessionStart` writes the proxy credential into `CLAUDE_ENV_FILE` (ADR-044) | `ProxySessions::EnvFile`, `host/claude_code.rs` |
| Codex | no: its proxy sends no credential upstream (ADR-044) | `ProxySessions::NoCredential` |
| Cursor | no: `sandbox.json` has no proxy setting | `ProxySessions::NotProxied` |
| the other 11 | no host sandbox, so no proxy at all unless the person sets one | LIMITS.md "Outside an OS sandbox" |

So outside `openmoat run`, only a Claude Code session's commands can be told anything per
session, and only through its environment file. ADR-062 already uses that file to hand a
session the CA's certificate when the policy has `requests:` hosts the proxy holds.

Two facts found while reviewing main for this ADR:

1. **The standalone proxy already answers helpers.** `openmoat proxy` holds the same
   broker as `openmoat run`'s proxy, minted secrets included, and `server/helper.rs`
   answers any request whose session credential verifies. A Claude Code session's
   commands hold that credential in `HTTPS_PROXY`, so `openmoat credential git <id>` run
   by hand already got a value there. What was missing was only the configuration that
   makes git and the AWS tools ask.
2. **`helper:` handed out any value**, not only a minted one. ADR-118 said "use it for
   minted values", but the broker gave a `helper: git` secret read from an environment
   variable, a file or the keychain to whoever asked with the session credential. Any
   command of the session can ask, so a long-lived personal access token there was the
   agent's to read: the exposure brokering exists to prevent.

The second half of the gap is the agent's own login (ADR-054): which hosts' login files a
command the agent runs can still read.

## Options for HTTPS

What each puts in the agent's environment, what a command of the session could then do,
and how a person undoes it.

### (a) The standalone proxy terminates TLS for `tls: terminate` secrets

- **Environment:** the session's environment file gets ADR-062's trust lines:
  `NODE_EXTRA_CA_CERTS` (the CA alone) and `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
  `PIP_CERT`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO` (the system's roots
  plus the CA), naming files in `moat-session-<id>-ca/`. Only the certificate, never the
  key. Nothing system-wide, no git configuration file, no keychain change.
- **What a command can do with it:** trust certificates the CA signs, for the hosts its
  name constraints permit. It cannot sign one: the key stays in `~/.moat/proxy-ca/`,
  which `kernel-self` denies. It can change the variables or files, which changes only
  what that command trusts. The value is added by the proxy, outside the session, and
  never enters it.
- **New trust:** the session's TLS clients trust OpenMoat's CA for the secrets' hosts.
  Today that happens outside `openmoat run` only when the person adds proxy-held
  `requests:` entries and runs `openmoat proxy ca init`; this option would do it for
  every policy with a `tls: terminate` secret and a CA. That changes what the agent's
  tools trust, so it is the person's decision.
- **Undo:** remove `tls: terminate` (or the secret) with `openmoat edit`, or delete the
  CA (`~/.moat/proxy-ca/`); the next session start writes no trust lines. A session
  already open keeps its lines until `/clear` or a new session.

### (b) Credential helpers for minted values (ADR-118's, extended)

- **Environment:** for each minted `helper: git` secret, `GIT_CONFIG_*` entries that make
  git ask `openmoat credential git <id>` for `https://<host>`; for each `helper: aws`
  secret, `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` naming files of the
  session's own (a profile whose `credential_process` is `openmoat credential aws <id>`,
  and an empty file), `AWS_PROFILE` when there is one such secret, and the AWS key
  variables removed. No value.
- **What a command can do with it:** run the helper itself and print the minted value,
  as git would. The value is narrowed (repositories and permissions, a session policy,
  scopes), lasts minutes, and the proxy answers only that session, for git only for the
  secret's own host, recording each answer (`proxy-helper`). The person's long-lived
  credential (the App's key, the AWS profile, the Google credential) is read by the
  proxy alone and never enters the session.
- **New trust:** none. The proxy already served these requests to the session (fact 1);
  no CA, no TLS client setting, no file outside the session's own folder.
- **Undo:** remove the secret's `helper:` (or the secret) with `openmoat edit`; the next
  session start writes no helper lines. The files are in the session's folder in the
  temp directory, removed with it.

### (c) Per-tool wrappers

A `gh`, `curl` or `npm` stand-in earlier on `PATH` that adds the token itself.

- **Environment:** a changed `PATH` and wrapper programs.
- **What a command can do with it:** read the token the wrapper adds (it runs in the
  session), or call the real tool by its full path and skip it.
- **New trust:** the wrapper holds what it adds, so a long-lived token is in the
  session; a minted one is no better than (b), which needs no wrapper.
- Not built: it moves the secret into the session, which brokering exists to prevent.

## Decision

### 1. Built: helpers for sessions `openmoat proxy` serves (option b)

Claude Code's `SessionStart` (`commands/guard/session_start/helpers.rs`), when it issues
a session its proxy credential (ADR-044), also writes the helper lines for every secret
that has `helper:` and a `mint` source:

- **git:** a shell function appends the two `GIT_CONFIG_*` entries of
  `commands/run/helpers.rs` (an empty `credential.https://<host>.helper`, which drops the
  person's own helpers for that host, then the OpenMoat helper) after the entries the
  command already has. The file runs as shell code before each command, after Claude
  Code set the command's environment, so the count is read there: a count the hook read
  could replace the `safe.bareRepository` entry OpenMoat's sandbox settings give each
  command. A count that is not a number is left alone (git refuses every command then).
  Each resume, `/clear` and compaction appends the block again, as it does the proxy
  credential; the repeated pairs (reset, then helper) leave git with the one helper.
- **AWS:** the profile file of `openmoat run`, in `moat-session-<id>-helpers/`, a folder
  checked as ADR-062's trust folder is (refused when it is a link, a file, another user's
  or open to others), and `export`/`unset` lines for the variables.
- The row (`proxy-credential`) names the secrets set up, and each `helper:` secret left
  out because it is not minted.

Nothing changes inside `openmoat run`, which sets its own helpers, nor for a host other
than Claude Code, whose commands get no proxy credential to ask with.

### 2. Built: a helper is handed minted values only

`Broker::hand_out` refuses a secret whose source is not `mint`, in both proxies, with
`proxy-helper` and the reason. `openmoat policy lint` warns about such an entry. A policy
that loaded before still loads: the secret is simply never handed to a helper.

### 3. Built: Cursor's login file is denied to the agents' commands

See "The agent's own login" below.

### 4. Built: TLS termination for `tls: terminate` secrets in the standalone proxy (option a)

Accepted as proposed, opt-in, because it makes the session's TLS clients trust
OpenMoat's CA. The design, as built:

1. **Opt-in, per policy:** `sandbox.proxy_tls_sessions: true` (default `false`), the
   person's own policy only (a repository policy or pack cannot set it), pinned like the
   rest of the policy. Without it nothing changes. A repository policy or pack that sets
   it does not load, with a reason that names the setting (`RepoPolicy::parse`).
2. **Delivery:** `session_trust` (`commands/guard/session_start.rs`) writes the trust
   lines when the policy has proxy-held `requests:` hosts (as now) **or**, with the
   setting, a `tls: terminate` secret, and `crate::proxy_ca::pinned_cert` finds a pinned
   CA. The CA's name constraints already cover the secrets' hosts (ADR-043), so no new
   host is trusted beyond what `openmoat proxy ca init` showed the person
   (`proxy_ca::session_hosts`).
3. **The credential says so:** the session gets the `v2 … .t` credential of ADR-062.
4. **The proxy:** `openmoat proxy` terminates a CONNECT to a `tls: terminate` host for a
   trusted session only, through ADR-043's request loop (one request per tunnel, the
   leak check, the secret's `allow` rules, taint), and relays it for an untrusted one as
   now. Its start-up note changes from "only `openmoat run` decrypts HTTPS" to the
   hosts it terminates for trusted sessions. In the proxy crate a trusted issued
   credential gets `Trust::All` instead of `Trust::Requests` when the CLI builds the
   sessions with `Sessions::terminating_secrets`; an untrusted one stays `Trust::None`.
5. **Status:** `openmoat status` and `doctor` list the hosts whose HTTPS the proxy reads
   for Claude Code sessions, and the setting (`proxy_ca::tls_session_lines`). `openmoat
   policy lint` warns when the setting is on (naming the hosts, or that there are none),
   and when there is no pinned CA.
6. **Undo:** set it back to `false` (or remove the secret, or the CA); sessions started
   after that get no trust lines and an untrusted credential.

What stays outside it: Codex and Cursor sessions (no channel, as above), the 11 agents
with no host sandbox, clients that pin or ship their own roots (they fail closed, as in
ADR-043), and Go programs on macOS, which read the system keychain and so do not trust
the CA (`gh` fails closed against a terminated host there, ADR-062).

Test plan for decision 4:

- `openmoat-proxy`: a trusted session's CONNECT to a `tls: terminate` host is
  terminated and the value put in; an untrusted session's is relayed with the
  placeholder; a request the secret's `allow` rules do not name is refused before any
  upstream connection (`proxy-secret-route`); the leak check refuses the value sent to
  another host inside the terminated tunnel.
- e2e (`proxy_session`): with the setting and a CA, `SessionStart` writes the trust lines
  for a policy with only a `tls: terminate` secret and issues a `.t` credential; without
  the setting, or without a CA, it writes none and issues `.n`; never the key.
- e2e (`proxy_ca`): `openmoat proxy` prints which hosts it terminates for trusted
  sessions; a policy that sets the setting from a repository policy does not load.
- Policy: the schema and lint (the setting without a CA warns, a repository policy
  setting it is an error).

## The agent's own login

`agent-credentials` (generated from each host's `Protect::credentials`) is denied to the
agent's tools by the hook, and to the commands by every OS sandbox (ADR-054), so where
each agent stands:

| Agent | Its login | Its commands |
|---|---|---|
| Claude Code | Keychain on macOS, `~/.claude/.credentials.json` elsewhere | denied by the hook and by its sandbox's `denyRead`; printing a keychain item (`security find-generic-password -w`) is denied by `secrets-paths` |
| Codex | `~/.codex/auth.json`, or a keyring | denied by the hook and its sandbox profile (the Codex home, `kernel-self`) |
| Cursor | the keychain, or `~/.cursor/auth.json` (macOS) and `~/.config/cursor/auth.json` (Linux) with the file store | **was not listed**: now denied by the hook and, through the generator, the sandbox read boundary |
| the other 11 | the files their specs list | denied by the hook when a call names them; a program an allowed command runs can read them, since no OS sandbox holds those agents' commands |

**Found and closed:** Cursor's spec listed no login file, so `cat ~/.cursor/auth.json`
from any agent's command, and every OS sandbox, left it readable. The CLI keeps the login
in the OS keychain by default; with `AGENT_CLI_CREDENTIAL_STORE=file`, or without a
keychain, it writes `auth.json`. Cursor's documentation names no file
(<https://cursor.com/docs/cli/reference/authentication>: "your credentials are securely
stored locally"); the paths are those Cursor's staff give on its forum:
`~/.cursor/auth.json` on macOS (<https://forum.cursor.com/t/167325>) and
`${XDG_CONFIG_HOME:-$HOME/.config}/cursor/auth.json` on Linux
(<https://forum.cursor.com/t/173376>). Cursor's agent reads the file itself; its terminal
commands have no reason to, so nothing a person runs there needs it. Under
`openmoat run -- cursor-agent` the file stays readable to that agent and its commands
(ADR-054's carve-out, from the same spec). A moved `XDG_CONFIG_HOME` is not followed.

**No host's tools need their own login.** Every spec's source says the agent process
reads its login; none documents a tool command that does. Where a command does need one,
it is another agent's CLI started from a shell (ADR-054's `codex exec` from Claude Code),
which `hook_only: true` on `agent-credentials` allows at the person's choice.

**What stays open, and why:**

- **Hook-only agents' programs.** For the 11 agents with no host sandbox, a program an
  allowed command runs can read the login files, since nothing confines it but the hook,
  which sees the command, not what the program opens. `openmoat run` holds them, and
  there keeps the agent's own login readable (ADR-054). No change here trusts less.
- **Under `openmoat run`, the agent's own login** stays readable to its commands: the
  agent and its commands are one process tree in one sandbox. An API-key login can go
  through the broker (BROKER_LOGINS.md); an OAuth login refreshes and rewrites its file,
  which a placeholder cannot follow (ADR-054, option 3).

## Consequences

- A Claude Code session under `openmoat proxy` gets git and AWS credentials that are
  minted, narrowed and minutes long, as `openmoat run` sessions do; the person's own
  key never enters it.
- A `helper:` secret read from a long-lived source stops working with the helper, in
  `openmoat run` too: git asks, the proxy refuses, git reports the refusal. This was a
  preview (0.27.0), and the docs always said `helper:` is for minted values. Use a
  `mint` source, or drop `helper:` and broker the value by header.
- The minted value reaches every command of the session (ADR-118's consequence, now for
  hook-only Claude Code sessions too): bounded by its narrowing, its lifetime, and the
  hosts the session may reach.
- Cursor's `auth.json`, where it exists, is denied to every agent's commands; a command
  that must read it stops working until `hook_only: true` is set on the group.
- With `sandbox.proxy_tls_sessions: true`, a Claude Code session under `openmoat proxy`
  gets a `tls: terminate` secret into HTTPS, and its TLS clients trust OpenMoat's CA for
  the CA's hosts. Without it, HTTPS injection for such a secret stays inside `openmoat
  run`.

## Tests

- `openmoat-proxy` `broker/helper/tests.rs`: a long-lived value (environment variable,
  file, keychain) is never handed to a helper; a minted one is, for its host only; an
  expired one is not.
- `openmoat-core` `lint.rs`: a `helper:` on a value that is not minted is reported.
- `openmoat-cli` `commands/guard/session_start/helpers/tests.rs`: a minted git secret
  gets the reset and the helper for its host; a long-lived one gets none and the row
  says why; a minted AWS secret gets a config file of the session with no value; run in
  `sh`, `bash` and `zsh`, the git lines append after the command's own entries, keep
  them, and leave a count git would refuse alone.
- `openmoat-hosts` generated policy: Cursor's paths in `agent-credentials`.
- Decision 4. `openmoat-proxy` `tests/proxy/tls_sessions.rs`: a trusted issued session
  with the setting gets its tunnel to a `tls: terminate` host terminated and the value put
  in; an untrusted one, and a trusted one without the setting, are relayed with the
  placeholder; a request the `allow` rules do not name is refused before any upstream
  connection (`proxy-secret-route`); inside the terminated tunnel, the placeholder with
  another host named (`proxy-request`) and another secret's placeholder or value
  (`proxy-secret`) never go upstream. `src/session/tests.rs`: only a trusted issued
  credential gets `Trust::All`, and only with `Sessions::terminating_secrets`.
  `openmoat-core` `lint.rs` and `repo.rs`: the setting is reported with its hosts, and a
  repository policy that sets it does not load, naming it. `openmoat-cli` e2e
  `proxy_tls_sessions` (one module for the plan's `proxy_session` and `proxy_ca` items):
  `SessionStart` writes the trust lines and a `.t` credential only with the setting and a
  CA, never the key, and `.n` again after the setting is turned off; `policy lint` warns
  without a CA; a repository policy that sets it denies every call in its project;
  `openmoat proxy`, `doctor` and `status` name the hosts it decrypts for, and the setting.
