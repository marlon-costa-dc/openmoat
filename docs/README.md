# OpenMoat documentation

[README](../README.md) · [openmoat.dev/docs](https://openmoat.dev/docs/) · [Changelog](../CHANGELOG.md)

These documents are the full reference, and they describe the code on `main`, which can
be ahead of the latest release; the [CHANGELOG](../CHANGELOG.md) says what each release
has. Step-by-step guides for common situations (a blocked call, a site to allow, a token
to protect) are on [openmoat.dev/docs](https://openmoat.dev/docs/).

New here? Read the [README](../README.md), then [INSTALL.md](INSTALL.md), then the
"A call is denied" and "A call needs review" parts of [USAGE.md](USAGE.md#a-call-is-denied).

## Start

| Document | What it covers |
|---|---|
| [README](../README.md) | What OpenMoat does, the one-line install, the first two minutes, every feature group with its command, supported agents and the main limits |
| [INSTALL.md](INSTALL.md) | Install on macOS, Linux and Windows (the install scripts and what they ask, Homebrew, crates.io, from source), `openmoat init` and its questions, [upgrading](INSTALL.md#upgrading) and [what 0.32.0-dc2 changes](INSTALL.md#from-0320-dc1-to-0320-dc2), `openmoat uninstall`, what each agent's hook covers, the proxy as a user service, managed settings for teams, other config directories |
| [FEATURES.md](FEATURES.md) | Every feature, which agents and operating systems it works with, how to turn it on and its page; per agent: own sandbox, `openmoat run`, reviews, MCP servers, managed hooks, plugin packages, what happens when the hook fails (agent tables generated) |
| [IDE.md](IDE.md) | Claude Code in VS Code and JetBrains, and Cursor's editor and Tab: what the hook covers there, the setup and checks, what is not covered |
| [DEMO.md](DEMO.md) | The demo video, run in a throwaway home |

## Everyday use

| Document | What it covers |
|---|---|
| [USAGE.md](USAGE.md) | The task guide and command reference: the home screen (`openmoat`), [a denied call](USAGE.md#a-call-is-denied) and [a call that needs review](USAGE.md#a-call-needs-review) (`openmoat allow`, `allowed`), session taint, the lethal trifecta, staging and data labels; [reviewing what the agent did](USAGE.md#review-what-the-agent-did) (`watch`, `why`, `show`, `replay`, `report`, `serve`, `snapshot`, `restore`); [signed audit checkpoints and witnesses](USAGE.md#check-that-the-audit-log-was-not-changed); [changing the policy](USAGE.md#change-the-policy) (`edit`, `allow --site`, `policy diff --widen`, `policy upgrade`, `secret add`, `gate`); [sharing rules](USAGE.md#share-rules-with-your-team); [MCP servers through the gateway](USAGE.md#mcp-servers-through-the-gateway) and [remote MCP servers](USAGE.md#remote-mcp-servers); [other hooks the agents run](USAGE.md#other-hooks-the-agents-run) (`hooks list`, `hooks accept`); [every command and exit code](USAGE.md#commands) |
| [APPROVALS.md](APPROVALS.md) | Approving a review from your phone over Telegram (`openmoat approvals`): setup, commands, what is sent, limits, threats, adding a channel |
| [PROVENANCE.md](PROVENANCE.md) | Which files and lines of commits agent sessions wrote, after reading what: `openmoat provenance`, notes on `refs/notes/openmoat`, `--verify`, limits |

## Confine with the operating system

| Document | What it covers |
|---|---|
| [SANDBOX.md](SANDBOX.md) | The agents' own sandboxes (Standard tier), `openmoat run` (Lightweight tier), `openmoat run --isolate` (Isolated tier on Linux), [the VM boundary](SANDBOX.md#the-vm-boundary) (macOS, preview), [`openmoat run` on Windows](SANDBOX.md#openmoat-run-on-windows-preview) and the agent account (preview), [the protection score and strict mode](SANDBOX.md#the-protection-score-and-strict-mode), `openmoat confine` and the weekly run of the real agents under `openmoat run` |
| [PROTECTION.md](PROTECTION.md) | What protects each agent on Linux, macOS and Windows, and the tests behind each claim (generated; do not edit) |

## Policy, network, secrets and MCP

| Document | What it covers |
|---|---|
| [POLICY.md](POLICY.md) | The policy file: schema and `policy migrate`, rule kinds, brokered and minted secrets, request rules, argument conditions (`when:`), pattern syntax, how a decision is made (session taint, injected input, the lockfile check, staging, the lethal trifecta, data labels), verdicts, `openmoat proxy`, `unattended:`, `hooks.foreign`, the default policy in one table, the lock and approvals, whether a change widens, sandbox settings, repository policy, signed packs, the team layer |
| [BROKER_LOGINS.md](BROKER_LOGINS.md) | Keeping an agent's API key out of `openmoat run` with `openmoat secret add`: steps, providers' hosts and headers, limits |

## Teams and CI

| Document | What it covers |
|---|---|
| [TEAM.md](TEAM.md) | Team mode without a server: a signed team bundle (`openmoat team join`, `update`, `leave`) that can only narrow each person's policy, and `openmoat inventory` (JSON or OCSF, `--check` for drift, `--deliver`) |
| [MERGE_CHECK.md](MERGE_CHECK.md) | Checking pull requests before merge: `openmoat policy check-diff` and the GitHub Action, the checks of added lines (supply chain, lockfiles, CI takeover, decoded or downloaded code, keys, new hosts), `check_diff.levels`, a policy change that widens |
| [DELIVERY.md](DELIVERY.md) | Live audit delivery to a SIEM or log collector: OTLP/HTTP and a signed webhook, `~/.moat/delivery.yaml`, what is sent and masked, `openmoat audit deliver status`, `test`, `flush` |
| [COMPLIANCE.md](COMPLIANCE.md) | `openmoat audit evidence`: the audit log as evidence per control of OWASP LLM 2025, SOC 2 and ISO/IEC 27001, and its limits |

## Limits and evidence

| Document | What it covers |
|---|---|
| [LIMITS.md](LIMITS.md) | What OpenMoat does not stop: approvals and prompts, sandboxes and allowed code, what the hook does not see, agents that skip or change the check, the limits of single checks |
| [THREAT_MODEL.md](THREAT_MODEL.md) | What is defended, how the hook and the OS layers answer each threat class, and the known limits per agent |
| [EVIDENCE.md](EVIDENCE.md) | What the OS layer stops in an allowed project script, per OS (generated; do not edit) |
| [COVERAGE.md](COVERAGE.md) | The conformance fixtures per threat class (generated; do not edit) |
| [MOATBENCH.md](MOATBENCH.md) | `openmoat bench`: the attack and everyday scenarios per agent, the scorecard, the proof report, `--calls` for your own calls |
| [BENCHMARKS.md](BENCHMARKS.md) | The default policy on outside benchmarks (RedCode-Exec, agent-egress-bench): method, results, what is not stopped, false positives |
| [DISTURBANCE.md](DISTURBANCE.md) | What OpenMoat costs your work: `openmoat audit stats` (decision times, holds and denies per 100 calls) and the same figures in CI |
| [CHALLENGE.md](CHALLENGE.md) | Break OpenMoat: the public bypass challenge, what counts, how you are credited |
| [ROADMAP.md](ROADMAP.md) | What exists, what comes next and what is not planned |

## Build on it and contribute

| Document | What it covers |
|---|---|
| [SDK.md](SDK.md) | The SDK for your own agent product: Rust and JavaScript, verdict handling, actions, facts, sessions, the stability contract |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Where code lives and how a tool call becomes a decision, a hook response and an audit record |
| [ADDING_AN_AGENT.md](ADDING_AN_AGENT.md) | Adding support for another AI coding agent: adapter, installer, fixtures, tests, docs |
| [agents/](agents/) | Drafts for agents with no adapter yet, kept until their documentation says enough: [Kiro CLI](agents/kiro-cli.md), [Junie CLI](agents/junie-cli.md) |
| [adr/](adr/README.md) | The decisions that constrain the code |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | Setup, the quality gate, CI, pull requests, releasing |
| [AGENTS.md](../AGENTS.md) | The working contract for people and coding agents |
| [GOVERNANCE.md](../GOVERNANCE.md) | How decisions are made |
| [SECURITY.md](../SECURITY.md) | How to report a bypass or vulnerability privately |
| [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) | Community standards |
| [CHANGELOG.md](../CHANGELOG.md) | Every user-visible change, per release |

Documents are updated in the same pull request as the behaviour they describe. ADRs
are superseded, not edited, except to rename a term a later ADR renames (ADR-053 §7).
