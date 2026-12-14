# Security policy

OpenMoat is a security control. Reports about it are handled as such.

**The operating system enforces only part of the policy** (ADR-013, ADR-018).
OpenMoat decides whether each agent tool call its hook reports may run, and records it.
The operating system confines only the commands inside the host sandboxes `openmoat init`
configures (Claude Code `Bash`, `PowerShell` and `Monitor`; every Codex command; the
terminal commands Cursor runs in its sandbox) and agents started with `openmoat run`.
Everywhere else an allowed call runs with your permissions and the policy decision is
the only check, so a classifier mistake that lets a dangerous action through is a
vulnerability, not a usability bug.

## Supported versions

| Version | Security fixes |
|---|---|
| the latest minor release (the newest `0.x.y`) | yes, in its next release |
| older minor releases | no; upgrade to the latest minor |
| pre-releases (`-rc.N`) | no; upgrade to the release they led to |
| `main` | yes, fixes land here first |

Before 1.0 only the latest minor release line gets security fixes, and there are no
backports to older minors.

How a fix ships:

- It lands on `main` first, with an attack fixture in `tests/conformance/` that shows
  the bypass is closed, and a `### Security` line in [CHANGELOG.md](CHANGELOG.md).
- It goes out in the next release, from GitHub Releases, the Homebrew tap and crates.io,
  with a GitHub Security Advisory for a confirmed issue in a released version
  ([What happens next](#what-happens-next)).
- A fix in the default policy reaches an existing `policy.yaml` only through
  `openmoat policy upgrade`, because an upgrade keeps your policy as it is. The CHANGELOG
  line says "Existing policies get it with `openmoat policy upgrade`" when that applies.
- After upgrading, run `openmoat doctor` and `openmoat policy upgrade`
  ([docs/INSTALL.md](docs/INSTALL.md#upgrading) says what each one may ask for).

## Reporting

Use GitHub's private advisory form:
[report a vulnerability](https://github.com/crocodile-labs/openmoat/security/advisories/new).
Only the maintainers see it.

Do not open public issues or pull requests for bypasses. Looking for one on purpose? The
[Break OpenMoat](docs/CHALLENGE.md) challenge gives a ready target and says how valid
reports are credited. A useful report contains:

- the `openmoat --version` or commit, the host and the operating system
  (`openmoat doctor --bundle moat-bundle.json` writes these, and the agents' hook state, to
  one local file you can attach after reading it);
- the exact tool call: the hook payload, or the command line for `openmoat policy check`;
- the policy in use (default, or the file) and the verdict and rule ids you got;
- what actually executes and why that crosses a boundary the policy promises.

A report is accepted when it shows a concrete crossing of the boundaries in the table
below. Scanner or model output without a reproduction is read, but it is not triaged
ahead of reports that have one.

## What happens next

| Step | Target |
|---|---|
| Acknowledgement | 72 hours |
| Triage: confirmed or not, severity | 7 days |
| Fix for a confirmed critical or high issue | 30 days |
| Public disclosure | when the fix ships, and at most 90 days after the report unless we agree otherwise |

Every valid bypass becomes a conformance fixture before the fix is published. Confirmed
issues in a released version get a GitHub Security Advisory, with a CVE requested
through GitHub, and you are credited unless you prefer otherwise.

## Safe harbour

Research on your own machine and your own accounts, against your own copy of OpenMoat, is
welcome and will not be pursued. Do not test against systems or data that are not
yours.

## What counts as a vulnerability

| In scope | Example |
|---|---|
| Policy bypass | a command the default policy should deny is allowed, or evaluated as a different action than the one that executes |
| Parser confusion | quoting, operators, substitutions or encodings that make the classifier see something other than what the shell runs |
| Fail-open | any error path in `openmoat guard` that results in `allow` |
| Sandbox generation | a generated host sandbox setting, Seatbelt profile or Landlock rule that allows more than the policy and than `openmoat sandbox show` reports |
| Self-protection gap | an agent tool call that can modify `~/.moat`, host hook configuration or the `openmoat` binary without a `deny` |
| Audit integrity | decisions missing from the log, or secrets persisted un-redacted |
| Supply chain | malicious or vulnerable dependencies; release artefacts whose checksum or attestation does not verify |

## Out of scope (today)

These are known limits, documented in `docs/THREAT_MODEL.md` §4–5 and
`docs/ROADMAP.md`, rather than bugs:

| Not yet covered | Status |
|---|---|
| OS enforcement where no sandbox applies (Claude Code's and Cursor's file tools, `WebFetch` and MCP calls; commands Cursor runs outside its sandbox; every call of the hook-only agents OpenClaw, GitHub Copilot CLI, pi, Gemini CLI, OpenCode, Hermes Agent, the Cline CLI, goose, the Antigravity CLI, Qwen Code and Crush; Claude Code and Cursor on native Windows): a report that an allowed call could do harm because nothing below the decision stops it (a misjudged call is a policy bypass, in scope). Running a file the same session wrote there needs review (`session-written-code`, ADR-039), so a script the agent wrote and ran without that review is in scope; a test runner, build tool or package script running files the session wrote is this known limit | `openmoat run` (on Windows a preview, ADR-115 and ADR-129); Isolated tier on macOS (#175) |
| Sandbox gaps listed as gaps in `docs/EVIDENCE.md` or as losses by `openmoat sandbox show` (for example, on Linux `openmoat run` cannot deny `.env` inside the project) | tracked in the issue each one names |
| A process of the same user that reads another Claude Code session's environment file or shell command line, and sends through `openmoat proxy` with that session's credential; Codex traffic through `openmoat proxy`, which carries no session (refused unless `sandbox.proxy_serve_without_credential` serves it) | known limit (THREAT_MODEL §5, ADR-044); a credential that opens a session it was not issued to, outlives its 24 hours, or a sandboxed command that reads `~/.moat/proxy.key`, is in scope |
| HTTPS secret injection, and per-secret method and path rules, in the standalone `openmoat proxy` and the host sandboxes (`openmoat run` has them, ADR-043); a value a host sends back encoded; data inside a request the rules allow | #247; known limit (`docs/THREAT_MODEL.md`) |
| Data sent to a host the policy allows (`api.github.com`, registries) by an allowed or approved command, including project scripts such as `npm test` | known limit; session taint holds network for review after a secret read |
| PowerShell / cmd tokenisation | a PowerShell line is always `unparseable`, which the default policy defers to the agent's own prompt (ADR-025); a reader (preview, ADR-116) decides its simple statements as the POSIX commands that do the same, so what a default rule denies is denied, but it leaves here-strings, splatting, `-f` formats and script blocks unread; `cmd` lines are not read |
| Hosts that proceed when the hook fails: Claude Code before 2.1.295 (binary missing, crashing or timing out), the Cline CLI (script cannot start or prints no JSON; `--yolo` runs no hooks), the Continue CLI (it runs no hook), and, on a timeout, Codex, GitHub Copilot CLI, Gemini CLI, the Cline CLI, the Antigravity CLI, Qwen Code and Crush only when OpenMoat's guard cannot answer at all (stopped, or killed with the hook command), since it denies on its own at 30 s (ADR-120) | host limitation; `openmoat status` reports a missing hook |
| Hosts that skip or never register the hook: Hermes Agent's gateway, cron and ACP sessions when its `shell-hooks-allowlist.json` does not approve OpenMoat's command, `HERMES_SAFE_MODE=1`, another Hermes profile; and a call Hermes runs unchecked when its own hook dispatcher raises an error | host limitation; `openmoat init` writes the approval and `fail_closed: true`, `kernel-self` denies the agent changing them or setting `HERMES_SAFE_MODE`, and `openmoat status` reports an unapproved hook or one without `fail_closed: true` |
| Code that runs inside the agent's process after the check: Hermes Agent plugins, another shell hook's `modify` reply and tool middleware rewriting a call's arguments, and what an `execute_code` script does itself; another Cline CLI hook file or plugin rewriting a call's input (`overrideInput`) | host limitation; the lock pins the hooks and plugins Hermes loads; `openmoat run` for OS confinement |
| A review the agent approves without showing it (Hermes Agent's in-session `/yolo`, `hermes -z`) | host limitation; reviews are denies where OpenMoat sees YOLO mode or `approvals.mode: off` |
| Tools no hook reports (Codex web search and other hosted tools, the shell commands a person types in OpenCode with `!`) | host limitation: the hook never sees them |
| Agents that run calls unchecked when they do not load OpenMoat's plugin or extension (OpenCode 1 with `--pure` or `OPENCODE_PURE`; OpenCode 2 with `-openmoat` in a project's `plugins`; a plugin that fails to load; OpenClaw; pi; goose with OpenMoat's plugin in `disabledPlugins`, `enabled: false` in `config.yaml`, or replaced by a project plugin named `openmoat`), and other plugins or extensions in the agent's own process changing what OpenMoat's does (OpenCode, pi, OpenClaw: an OpenClaw plugin that changes a call and asks for approval in the same answer, or one registered after OpenMoat's at the lowest priority; goose: a project's `.agents/plugins/` hooks) | host limitation; an agent starting OpenCode without plugins, or writing OpenMoat's plugin and the files that load or remove plugins, is denied or needs review, `openmoat status` reports a removal, and on OpenCode a later plugin rewriting a checked call makes that call fail (ADR-040); the plugins report loading and `openmoat status` says when one has not (ADR-042); OpenClaw runs the parameters OpenMoat decided on otherwise (ADR-041; in scope if any of that does not hold) |
| OpenCode 2's `--auto` (and `--yolo`, `--dangerously-skip-permissions`), which approves OpenMoat's reviews as it approves OpenCode's own, out of the plugin's sight | host limitation; the person's choice when starting OpenCode |
| OpenCode before 1.3.4, which loads no object plugin | not supported; `openmoat init` does not set it up and `openmoat status` says to upgrade |
| A payment card number in a file, encoded, compressed or split across calls; personal data other than card numbers; a number printed in card groups or given as a card field's value that is not a card, which is denied | known limit (`docs/POLICY.md` §4.4, ADR-052): `card-egress` catches a number sent as it is; a false deny is lifted by narrowing the rule in your policy, not by `openmoat allow` |
| A pull request change `openmoat policy check-diff` does not flag because it is ordinary source code, a binary file, a token without a vendor prefix, a submodule's code, or what a symbolic link points to outside the repository | known limit (`docs/MERGE_CHECK.md`, ADR-050) |
| An attacker with root or the user's own shell, a compromised release pipeline, prompt-injection detection in text | not a target (THREAT_MODEL §4) |
| Agents running in a vendor's cloud rather than on the host | not a target |

## Threat model in one paragraph

The attacker controls any text the agent reads (files, issues, web pages, MCP tool
descriptions, dependencies) and may publish packages and MCP servers. The attacker
does not have root on the machine. The kernel's job is to keep such an attacker
from reading secrets, exfiltrating data, poisoning the environment, running remote
code, destroying work, or disabling the kernel, and to leave a trustworthy record of
every attempt. Full version: `docs/THREAT_MODEL.md`.

## Verifying a release

Every release carries SHA-256 checksums (`sha256.sum`) and GitHub build provenance
attestations. Verify a downloaded artefact with
`gh attestation verify <file> --repo crocodile-labs/openmoat --signer-workflow crocodile-labs/openmoat/.github/workflows/release.yml --deny-self-hosted-runners`
before installing it by hand. The one-line installers run the same check when `gh` is
installed and signed in. What each install path verifies, and whom it trusts:
`docs/INSTALL.md`, "What each install path verifies".

## Hardening already in place

Deterministic decisions (no model in the loop); a policy lock verified on every call
(edits to the policy or hook files deny everything until a person re-pins); fail-closed
on every error path in `openmoat guard`; exit code 2 reserved for `deny`; protected paths
for the kernel's own configuration; each supported agent's stored login, provider keys
and OAuth tokens denied to the agent's own tools (`agent-credentials`), and a review for reading or
copying a folder that holds such files or other denied paths (`protected-contents`); a review before an
agent's own CLI saves an MCP server or starts an MCP sign-in; per-session credentials
at both egress proxies, so a session's taint and connection share apply to its
commands' traffic and other local programs are refused (ADR-027, ADR-044); a warning when an
installed agent has a published security advisory; redaction before audit storage; owner-only permissions on state files (macOS and Linux); an
opt-in second factor (`openmoat gate setup`: a code from an authenticator app, single-use
and rate-limited) on every command that widens or re-pins the policy, with each such
change recorded in the signed audit log (ADR-117); a pure core
with no I/O and no `unsafe`; dependency and licence auditing with `cargo deny`.

The second factor stops a process that gets a loosening command run in your terminal
but cannot read OpenMoat's state directory (an agent's own calls cannot: `kernel-self`).
It does not stop malware with your account's full access outside every hook and
sandbox, which can read the factor's secret file as it can the audit key
(`docs/THREAT_MODEL.md` §5).
