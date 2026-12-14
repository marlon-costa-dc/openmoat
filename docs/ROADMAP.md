# Roadmap

[README](../README.md) · [Docs index](README.md) · [openmoat.dev/docs](https://openmoat.dev/docs/)

> [!NOTE]
> **Read this when** you want to know what exists today, what is on `main` for the next
> release, what comes next and what is not planned.

**On this page:** [Where it is today](#where-it-is-today) · [On main, in the next release](#on-main-in-the-next-release) · [In progress](#in-progress) · [Next](#next) · [Later](#later) · [More agents](#more-agents) · [Not planned](#not-planned) · [How OpenMoat is built to grow](#how-openmoat-is-built-to-grow)

The live, ordered work list is the roadmap issue
[#562](https://github.com/crocodile-labs/openmoat/issues/562). Neither it nor this page
carries dates. Release stages and their exit criteria come from ADR-013. **Preview**
marks a feature that works but may still change.

## Where it is today

The latest release is `0.32.0-dc1`, from GitHub Releases, the Homebrew tap and crates.io
([INSTALL.md](INSTALL.md)).

**Release stage:** 0.x, usable daily, before 1.0. ADR-013's first two stages are
complete: installers for every target with the conformance suite green on every CI
platform and false positives from daily use turned into fixtures, then enforcement
(`openmoat run` with Seatbelt and Landlock + seccomp, the egress proxy, session taint,
the MCP proxy with description pinning) shown by the executing fixtures in
[EVIDENCE.md](EVIDENCE.md). Of what 1.0 needs, a stable policy schema with `openmoat
policy migrate` (ADR-103) and `openmoat serve` (ADR-066) are built; MoatBench meeting a
1.0 gate is not: [MOATBENCH.md](MOATBENCH.md) defines the gate CI applies today (every
bundled scenario decided as expected, with no false positive, on every platform), and
the threshold 1.0 asks beyond that is not yet set.

What 0.32.0 has, by group:

**Agents and setup**
- **Fourteen agents, one policy,** each through its own hooks: Claude Code, Codex,
  Cursor, OpenClaw (a plugin, ADR-033), GitHub Copilot CLI, pi (an extension), Gemini
  CLI, OpenCode 1 and 2 (ADR-040), Hermes Agent, the Cline CLI, goose, the Antigravity
  CLI, Qwen Code (preview) and Crush (preview). Claude Code in VS Code and JetBrains uses
  the same hook, and Cursor's Tab is refused secret files (ADR-060, [IDE.md](IDE.md)). The
  Continue CLI adapter waits for a `cn` release that runs hooks.
- **`openmoat init`** asks per agent and backs up every file; `openmoat uninstall` undoes
  it; `--managed` writes the hook where an administrator's hooks live (ADR-098). Two
  opt-in questions: decoy keys (rule `canary`) and sandboxed start (ADR-106). The
  sandboxed-start question defaults to yes for goose and GitHub Copilot CLI on Linux and
  macOS, and for Gemini CLI on Linux, where the real agents passed OpenMoat's weekly run
  under `openmoat run` (ADR-136, ADR-147).
- **One-line installers,** `scripts/install.sh` (macOS, Linux) and `scripts/install.ps1`
  (Windows): they check the release archive's SHA-256 and, with `gh` installed and signed
  in, its build attestation from the release workflow, and install nothing when either
  fails; `--require-attestation` (`OPENMOAT_REQUIRE_ATTESTATION=1`) refuses to install
  without the attestation.
- **Health:** the home screen (`openmoat`), `openmoat status` with a protection level and
  score per agent, `openmoat doctor` (`--accept`, `--bundle`), hook liveness for the
  agents whose session files are known (ADR-104). `doctor --accept` shows the diff of a
  policy edited by hand and re-pins a change that loosens it only with
  `--accept-widening`.
- **Plugin packages** for each agent's own plugin channel (preview, ADR-099).

**Decisions**
- **Policy:** kinds `shell`, `fs.read`, `fs.write`, `net`, `fetch`, `env.read`,
  `env.set`, `mcp`, `web.search` and `tool.unknown` (`openmoat policy check --kind`
  takes `shell`, `fs-read`, `fs-write`, `net`, `fetch` and `mcp`); verdicts `allow`,
  `defer` (ADR-025), `review` and `deny`; schema version 1 with a JSON Schema (ADR-103);
  argument conditions (`when:`, ADR-113).
- **Shell parsing:** OpenMoat's own POSIX lexer and classifier, executable pins (ADR-008),
  symlink resolution (ADR-009), the `obfuscated` rule for lines built to hide what they
  run, and a PowerShell reader (preview, ADR-116); a PowerShell line it reads in full is
  decided as its POSIX twin, and inline Python and Node code that runs a command through
  a literal call has that command decided (ADR-144).
- **Block messages** that say what was stopped, why and the next step (ADR-059);
  `openmoat why` and `openmoat watch`.
- **Approvals:** `openmoat allow` for a command, a site or a directory, for a time with
  `--for`, and `openmoat allowed` (ADR-007); reviews answered from a phone over Telegram,
  `openmoat approvals` (ADR-078, ADR-093, ADR-094); a second factor before anything is
  loosened, `openmoat gate` (ADR-117).
- **Session rules:** session taint (ADR-020, ADR-029), `encoded-egress` (ADR-047),
  `card-egress` (ADR-052), injected input (ADR-057), staging (ADR-061, ADR-113), the
  lethal trifecta (ADR-113), secrets hidden by an encoding and data in host names
  (ADR-123), data labels by source with default rules by sink (`data-egress`, preview,
  ADR-126, ADR-140), and `unattended:` for modes in which no one is asked (ADR-102),
  with `unattended: review` the default (ADR-134).
- **Packages:** look-alike names need review (ADR-030); a lockfile or requirements file
  is checked before an install reads it (`lockfile-install`, ADR-139); `openmoat run`
  keeps npm and uv off versions published in the last 7 days.

**Self-protection**
- **The policy lock** checked on every call (ADR-006), `kernel-self` rules, Claude Code's
  `ConfigChange` veto, stable hook binary paths (ADR-016), person-only commands, and a
  keyed audit chain (ADR-101).
- **Other hooks the agents run:** `openmoat hooks list` and `hooks accept`, with
  `hooks.foreign: hold` the default: a hook, plugin or git program no person accepted
  holds the agent's calls until `openmoat hooks accept` (ADR-109, ADR-138).
- **Hooks that fail open refused in strict mode:** with `sandbox.strict: true`, the calls
  of an agent that runs a call unchecked when its hook crashes or cannot start (the Cline
  CLI, the Continue CLI, and Claude Code unless every copy found is 2.1.295 or later with
  the `onFailure` flag `openmoat init` writes) are denied outside `openmoat run`
  (`hook-fails-open`, ADR-149).

**Policy files and teams**
- `openmoat policy edit`, `policy lint`, `policy compile`, `policy upgrade` (with `--undo`),
  `policy migrate`, and `policy diff --widen`, which lists every call a change decides
  less strictly (ADR-111) and proves shell and request rules over every command and
  request rather than sampling them (ADR-143).
- **Repository policy** that only tightens until `openmoat trust` (ADR-022); **signed
  policy packs** (`policy trust-key`, `install`, `remove`, ADR-031); **team mode**
  (`openmoat team join`, `update`, `leave`) and **`openmoat inventory`** with `--check`
  and OCSF output (ADR-119, [TEAM.md](TEAM.md)); a required protection level (ADR-064).

**OS sandboxes**
- **Standard tier:** Claude Code's, Codex's and Cursor's own sandboxes written and pinned
  from the policy (ADR-018); every sandbox denies the agents' logins to the commands
  they run (ADR-054). `openmoat sandbox show` and `sync`.
- **Lightweight tier,** `openmoat run`: Seatbelt on macOS 13 or later, Landlock and
  seccomp on Linux, around the whole agent, with a boundary record, a protection score
  out of 100 and strict mode (ADR-089, ADR-108), `--scrub-env` (ADR-105) and `--listen`
  for one loopback port on Linux. On Windows a preview: a write-restricted token in a job
  object (ADR-115) and, after `openmoat agent-account setup`, the agent's own account,
  whose denied reads in your profile and whose network but name lookups Windows refuses
  (ADR-129). Because those name lookups still leave the machine, a Windows run scores at
  most 95/100 and strict mode refuses it (ADR-135).
- **Isolated tier on Linux:** `openmoat run --isolate` under bubblewrap, rootless.
- **The VM boundary on macOS** (preview): `openmoat run --isolate` (or `--vm`) in a Linux
  guest of Apple's Virtualization framework, from a kernel and root image your policy
  pins, with a recipe for a reference image on Intel Macs (ADR-146; what is left is in
  [In progress](#in-progress)).
- **`openmoat confine`:** typing a hook-only agent's name starts it under `openmoat run`
  (ADR-108).
- **Snapshots:** `openmoat run` snapshots the project before and after; `openmoat
  snapshot` and `openmoat restore` put it back, and a restore can be undone (ADR-085).

**Network, secrets and MCP**
- **Egress proxy,** `openmoat proxy`: default deny, SNI check, its own DNS, an audit
  row per connection, a secrets broker, and a user service on macOS and Linux. It serves
  agent sessions only: `openmoat run`'s proxy issues its run's credentials (ADR-027), and
  the standalone proxy the host sandboxes use accepts the ones Claude Code's
  `SessionStart` hook issues, so each request carries its session's taint and share of
  the connections (#558, ADR-044), and stops accepting one when Claude Code's
  `SessionEnd` hook records the session's end (ADR-150). Inside `openmoat run`, a brokered secret with
  `tls: terminate` is injected into HTTPS requests, and only into the requests its
  `allow` rules name (ADR-043); with `sandbox.proxy_tls_sessions: true` (off unless
  set) the standalone proxy does the same for Claude Code sessions (ADR-141 §4).
- **Brokered secrets** (`openmoat secret add`), request rules for allowed hosts
  (`requests:`), and minted short-lived GitHub App, AWS and Google Cloud
  credentials under `openmoat run` (preview, ADR-118); git's and the AWS tools'
  credential helpers are handed only minted values, under `openmoat run` and in Claude
  Code sessions the standalone proxy serves (ADR-141).
- **MCP:** server definitions pinned in the lock (ADR-026); the gateway (`openmoat mcp
  wrap`, `init --mcp-proxy`) pins each tool's description and package release, holds a
  new server's tools until `openmoat mcp accept`, and holds one server's data sent into
  another's acting tool (ADR-032, ADR-045, ADR-058, ADR-069); MCP 2026-07-28, sampling and
  sign-in link checks (ADR-114); remote (HTTP) servers through `openmoat mcp wrap` and
  `openmoat mcp login` (preview, ADR-127), which `openmoat init` and `mcp wrap` now put
  behind the gateway by default, as they do local servers (ADR-137).

**Audit and evidence**
- **A local, redacted, hash-chained log** with `show`, `replay`, `report`, `openmoat
  serve` in a browser (ADR-066), `audit export`, `verify` and `report`, anchors
  (`audit anchor`, ADR-031) and signed checkpoints (`audit checkpoint`, ADR-110), which a
  witness on another machine can cosign (`audit checkpoint --witness <url>`, `audit
  witness add`, `remove`, `list`, ADR-142).
- **Live delivery** to OTLP/HTTP or a signed webhook (`audit deliver`, ADR-081,
  [DELIVERY.md](DELIVERY.md)); **compliance evidence** (`audit evidence`, ADR-051,
  [COMPLIANCE.md](COMPLIANCE.md)); **time cost** per guard phase (`audit stats`,
  ADR-130, [DISTURBANCE.md](DISTURBANCE.md)).
- **Provenance:** `openmoat provenance` attributes a commit's files and lines to agent
  sessions (ADR-056, [PROVENANCE.md](PROVENANCE.md)).

**CI, tests and the SDK**
- **Merge check:** `openmoat policy check-diff` and a GitHub Action: protected files,
  added tokens, supply chain and lockfiles, CI takeover, decoded or downloaded code,
  keys and new hosts (ADR-050, ADR-055, ADR-125, [MERGE_CHECK.md](MERGE_CHECK.md)).
- **Evidence:** a conformance suite tagged by threat ([COVERAGE.md](COVERAGE.md)), a
  differential suite across the hook and the host sandboxes ([EVIDENCE.md](EVIDENCE.md)),
  MoatBench with a proof report per layer (`openmoat bench --report`, ADR-065,
  [MOATBENCH.md](MOATBENCH.md)), your own tool calls through `openmoat guard` in a session
  (`openmoat bench --calls`, ADR-145), outside benchmarks ([BENCHMARKS.md](BENCHMARKS.md)) and
  fuzz targets.
- **SDK:** `openmoat-sdk` for Rust and `@openmoat/sdk` for JavaScript, the same decisions
  inside your own agent product, which enforces them (ADR-046, [SDK.md](SDK.md)).

What it does not do: confine every call. Only commands inside the host sandboxes or
`openmoat run` are confined by the operating system. Elsewhere an allowed call runs with
your permissions and the hook's decision is the only check
([THREAT_MODEL.md](THREAT_MODEL.md#5-known-limitations)).

## On main, in the next release

Nothing has been merged after 0.32.0 yet; [`changelog.d/`](../changelog.d/) holds each
entry until the release folds them into the CHANGELOG.

## In progress

- **The Isolated tier on macOS:** `openmoat run --isolate` (or `--vm`) in a Linux guest of
  Apple's Virtualization framework (#175, ADR-146, superseding ADR-023's choice). Built as
  a preview (#906), with a reference image recipe, `scripts/vm/build-image.sh`, that
  booted on an Intel Mac (#910). Left: a real agent in the guest, an arm64 image for Apple
  silicon, and release binaries signed with the virtualization entitlement, so a person
  no longer signs the binary themselves.

## Next

Making what exists solid in daily use, in the order of
[#562](https://github.com/crocodile-labs/openmoat/issues/562):

- Every false positive found in daily use becomes a fixture and a fix.
- The gaps in what each agent's hook shows OpenMoat, closed one at a time, each with a
  fixture.
- Hardening items found in review, each with a fixture.
- The Continue CLI checked end to end once a released `cn` runs hooks (#264).
- An independent security review: a bypass round with security people outside the
  project, against the hooks, the sandboxes OpenMoat writes and `openmoat run` (#131).
  Why: OpenMoat's own authors wrote MoatBench and the conformance suite, so passing them
  shows the policy and its tests agree, not that nothing gets past.
- The bypass challenge, open to anyone ([CHALLENGE.md](CHALLENGE.md), #323). Why: for
  hook-only calls the policy check is the only layer, so every way past it found becomes
  a fixture that closes it for every agent.
- After-call hooks of more agents, each once a real payload is captured (ADR-063).
  Claude Code, Codex, Gemini CLI, GitHub Copilot CLI and the Cline CLI have them.
- A verdict for a send after many outside reads with nothing packed, once `openmoat
  report` has measured its thresholds on real sessions (ADR-113).
- Hook liveness (ADR-104) for the agents whose session files are not known yet (Cline,
  goose, Hermes Agent, Antigravity CLI, Crush), each once its session place is checked
  against a real run.
- Confined runs of more real agents in the weekly job, so `init` can default to yes for
  them too (ADR-136).
- Teams edition (optional service): a control plane run by Crocodile Labs that a
  person can enrol a machine in, to see every machine and search delivered decisions in
  one place and route held calls to a teammate. It receives only what `audit deliver`
  and `inventory --deliver` already send, can narrow a machine and never widen it, and
  never decides a call (ADR-148). The client changes it needs ship here, open source,
  each in its own pull request: metadata-only delivery, `openmoat cloud enrol`, a Slack
  approvals channel and `openmoat team update --from <url>`. Team mode without a service
  ([TEAM.md](TEAM.md)) stays complete.

## Later

Planned for 1.0 or after, not yet scheduled:

- Sandboxed start for Claude Code, Codex and Cursor as well, once each one's write facts
  for `openmoat run` are in its spec (ADR-106 §4).
- Windows enforcement out of preview: the Windows tier of `openmoat run` (ADR-115,
  ADR-129) stays a preview until a test runs a real agent under it, and name lookups
  under the agent account still leave through Windows' DNS Client service, so strict
  mode refuses every Windows run; ADR-135 §3 names what holding them would take.
- A user service for `openmoat proxy` on Windows (#272).
- HTTPS injection of brokered secrets in the standalone `openmoat proxy` by default, and
  keep-alive inside a terminated tunnel (#247). `openmoat run` has injection with the
  method and path rules (ADR-043); the standalone proxy has it for Claude Code sessions
  only with `sandbox.proxy_tls_sessions: true` (ADR-141 §4).
- More of PowerShell read: splatting, script blocks and `-f` formats still go to the
  agent's own prompt (ADR-144).
- A scrubbed environment by default for `openmoat run`, once real agent runs show its lists
  complete, and in the agents' own sandboxes once Claude Code's and Codex's switches are
  tried against OpenMoat's hook (ADR-105; `sandbox.env: scrubbed` or `--scrub-env` turns
  it on today).

## More agents

Tracking issue #267 lists every agent checked, with the hook each one offers. Until an
agent has an adapter, `openmoat run` can still sandbox it.

| Issue | Agent | Hook it would use |
|---|---|---|
| #258 | GitHub Copilot in VS Code (the cloud agent runs in GitHub's cloud: [not planned](#not-planned)) | `preToolUse` in `.github/hooks` |
| #259 | Windsurf | `pre_run_command`, `pre_read_code`, `pre_write_code`, `pre_mcp_tool_use` |
| #261 | Kiro | `PreToolUse` command hook |
| #262 | Amp | plugin `tool.call` event |
| #266 | Junie (CLI) | `PreToolUse` |

Aider and the Zed agent have no pre-execution hook, and Roo Code has shut down; use
`openmoat run` for those.

Kiro and Junie were checked against their documentation on 2026-11-19 and wait for it
to say more; nothing ships for them until it does, so no adapter guesses a field.
Kiro CLI V3 documents neither its built-in tool names nor any tool's input, and two of
its pages disagree on whether a failed hook blocks the call
([agents/kiro-cli.md](agents/kiro-cli.md)). Junie's hooks are in Early Access, and its
`PreToolUse` input does not promise a session or a working directory
([agents/junie-cli.md](agents/junie-cli.md)). Each draft lists what is missing and the
safe choices an adapter would make.

## Not planned

- A chat assistant, channel integration, memory system or skills marketplace.
- A hosted UI in this repository. `openmoat serve` is the local one. An optional, paid
  control plane run by Crocodile Labs, outside this repository, is planned
  ([Next](#next), ADR-148); the client stays open source and needs no service.
- A model runtime. OpenMoat does not know which model is running.
- A new tool protocol. MCP is the protocol.
- A replacement for VM or container isolation of whole workloads. OpenMoat works alongside them.
- Model-based decisions or intent detection. Decisions are deterministic rules over actions.
- Agents that run in a vendor's cloud rather than on the machine OpenMoat runs on.

## How OpenMoat is built to grow

The shell classifier triages; the operating system is the boundary. A decision on a
command string can be wrong (quoting, encodings, interpreters, programs that run other
programs), so:

- The parser is frozen (AGENTS.md §5, CONTRIBUTING.md "Decisions"). A newly found bypass
  gets an attack fixture and the smallest change that turns it into `review`, not a new
  grammar; the time saved goes into enforcement.
- Every enforcement layer is generated from the one policy, and the layers are tested
  against each other (ADR-018 to ADR-020).
- Where no OS layer applies (Claude Code's and Cursor's file tools, `WebFetch`, MCP calls,
  commands Cursor runs outside its sandbox, and every hook-only agent), the classifier is
  the only layer, so bypass reports there are in scope ([SECURITY.md](../SECURITY.md)).
