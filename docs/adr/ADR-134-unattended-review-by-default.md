# ADR-134: `unattended: review` by default, and every agent's modes that ask no one

Status: accepted · Date: 2026-11-28 · Builds on ADR-025 (`defer`), ADR-102 (the
`unattended` profile), ADR-111 (the never-widen check) · Reverses ADR-102's "Default:
`defer`, unchanged"

## Context

Most protections added in 0.26 to 0.28 answer `review`: `lethal-trifecta`,
`staging-egress`, `data-flow`, `encoded-secret-egress`, `hostname-data`, `obfuscated`.
A review is shown to a person through the agent's own prompt, and a `defer` is left to the
agent's own permission flow. Both assume a person answers. In an agent's auto-approve
modes nobody does: a `defer` runs, and an agent that approves its prompts itself approves
OpenMoat's review too.

ADR-102 added `unattended: review`, which holds a `defer` in a mode the hook is shown,
and kept `defer` the default: with `review`, a person who turned the agent's prompts off
while watching meets a stop on every unknown command. It also listed the modes the hook
was not shown. On 2026-11-28 the decision was taken to turn `unattended: review` on by
default, so that a held call becomes a deny where nobody can answer, with the deny saying
how to allow the call. This ADR records that and maps every agent again, from its spec
and its own documentation.

## Decision 1: the default policy says `unattended: review`

`policies/default-v1.yaml` gains `unattended: review`. The key's absence still means
`defer` (`Policy::unattended`): changing what absence means would change every existing
policy on the next binary update with no person asked, which is what `openmoat policy
upgrade` exists to avoid. So the change reaches people as every earlier default change
did:

- A new `openmoat init` writes the default, with the key.
- An existing policy gets it from `openmoat policy upgrade`, whose three-way merge offers
  the one added line, and whose summary names it under "New protections" (not "Other
  changes"). `openmoat`, `openmoat init` and `openmoat doctor` already say that the
  policy has changes from the new default.
- It is a tightening: the never-widen check (`widen/settings.rs`) counts only a change to
  `defer` as widening, so `policy upgrade` applies it without `--accept-widening`
  (ADR-111). A person who wants the old behaviour sets `unattended: defer`, which the
  check reports as a widening, as it did before.

What it does where the hook is shown the mode is unchanged from ADR-102 decision 1: a call
that would `defer` becomes a `review` with the rule `unattended`, and the agent receives
that review as it receives any other. Where no prompt reaches a person (the mode is
prompt-free, or the agent cannot prompt at all) the review reaches the agent as a deny
that says how to approve it (`openmoat allow --last`, `openmoat`, or the approvals
channel). Where the agent still puts a hook's question to the person (Claude Code's
`auto` and `acceptEdits`, Qwen Code's modes), the person is asked. A `review` was already
a deny in every prompt-free mode the hook is shown (`Reviews::prompt_free_modes`,
`Reviews::unseen`), with or without the key.

Cost: in Claude Code's `auto` and `acceptEdits` and in Qwen Code's `yolo`, `auto` and
`auto_edit`, a call that used to run unasked is now the agent's prompt. That is the hold
working while a person is there; it does not deny anything in an attended session.

## Decision 2: three more agents' modes are read

| Agent | What the hook is shown | A held call there | Source |
|---|---|---|---|
| Claude Code | payload `permission_mode` `bypassPermissions`, `auto`; `acceptEdits` for edits and file commands | `bypassPermissions`: a deny; `auto`, `acceptEdits`: asked | hooks and settings references (ADR-102) |
| Codex | payload `permission_mode` `bypassPermissions`, which Codex sends for the approval policy `never` and `default` for every other (`hook_permission_mode`) | a deny (Codex hooks cannot prompt) | [hooks](https://learn.chatgpt.com/docs/hooks); `codex-rs/core/src/hook_runtime.rs` at `rust-v0.166.0` |
| Qwen Code | payload `permission_mode` `yolo`, `auto`; `auto_edit` for the edit tools | asked: no approval mode, YOLO included, answers a hook's `ask`; a headless run turns it into a deny | [hooks](https://qwenlm.github.io/qwen-code-docs/en/users/features/hooks/), [approval modes](https://qwenlm.github.io/qwen-code-docs/en/users/features/approval-mode/) |
| GitHub Copilot CLI | `COPILOT_ALLOW_ALL` set to a true value in the hook's environment, which grants every permission as `--allow-all` does | a deny | [programmatic reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-programmatic-reference) |
| goose | `GOOSE_MODE=auto` in the hook's environment; a variable wins over goose's settings | a deny (goose hooks cannot prompt) | goose's environment variables and permission modes guides |
| pi | the extension's `hasUI: false` | a deny | ADR-102 |
| Hermes Agent | `HERMES_YOLO_MODE`, `approvals.mode: off` and the unattended `approve` settings | a deny | ADR-102 |
| Antigravity CLI | `toolPermission: always-proceed` in `settings.json` | a deny | ADR-102 |

Codex and Qwen Code send Claude Code's payload, so their modes are spec data
(`Reviews::unattended_modes`, `edit_modes`), read by the shared parser. Copilot and goose
are read by the guard (`guard/unseen.rs`) from its own environment, which the agent's hook
inherits; `Unseen` gains `env_values` for a variable that counts at one value
(`GOOSE_MODE=auto`) and its `config` becomes optional, so no file is read for them. That
the two agents pass their environment to the hook is taken from how hooks run (a child
process); it was not tried with a real copy of either.

A host that cannot prompt on its tool hook cannot in a mode that asks no one either:
`Reviews` answers `PreToolUseNoPrompt` with `on_no_prompt`, else `on_pre_tool_use`, so
goose's review in `GOOSE_MODE=auto` stays a deny.

## Decision 3: where the hook is not shown the mode, OpenMoat does not deny

| Agent | Not shown to the hook | Why it cannot be targeted |
|---|---|---|
| OpenCode 2 | `--auto` (and the hidden `--yolo`, `--dangerously-skip-permissions`), which approves OpenMoat's review as it approves OpenCode's own prompts | no documented field, variable or setting tells the plugin; OpenCode's permission config does not matter, since the plugin's `evaluate` hook forces `ask`. Reading the process's arguments was not built: it is undocumented, and the plugin may run in a server process the flag never reached |
| Cline CLI | `--auto-approve`, on by default; `--yolo` runs no hooks | the default itself approves, so an attended and an unattended run look alike; holding there would hold every deferred call of every Cline session. A review is a deny in every mode already |
| goose | autonomous mode saved in its settings or chosen with `/mode auto`, and goose's default | as for Cline: autonomous is goose's documented default |
| Gemini CLI | `--yolo`, `--approval-mode=yolo` (flags only: the setting cannot hold YOLO), and `general.defaultApprovalMode: auto_edit` | the hook input names no approval mode. A review is still put to the person in YOLO; `security.disableYoloMode: true` refuses the flag, which LIMITS.md recommends |
| GitHub Copilot CLI | `--allow-all-tools`, `--allow-all` (`--yolo`), the in-session `/allow-all` | flags and session state; whether Copilot asks about a hook's `ask` there is not documented |
| Antigravity CLI | `--dangerously-skip-permissions` | a flag of one run; the saved setting is read |
| Hermes Agent | the in-session `/yolo` toggle, `hermes -z` | session state and a one-shot flag |
| Crush | `--yolo`, the tools `permissions allow` names | neither the input nor its `CRUSH_*` variables name YOLO; a review is a deny everywhere |
| Cursor | Run Everything, headless CLI runs | the hook input names no run mode; what Cursor does with `ask` there is not documented |
| OpenClaw | its own tools' approval settings | `requireApproval` is put to the person and blocks when no one can answer, so a review never runs unseen |
| Continue CLI | `cn`'s own permission settings | not mapped; every review is a deny |

Denying every review where the mode is invisible would deny in attended sessions too,
which would break interactive use and is not what was decided. What OpenMoat does instead:

- Each host spec states these facts with sources (`Reviews::modes`: `not_shown`,
  `sources`, and `payload` for pi's `hasUI`), and a contract test requires the sources.
  PROTECTION.md and LIMITS.md carry a generated "When no one is asked" table from them,
  so a spec change and the docs cannot drift apart.
- LIMITS.md says that a call runs unasked in those modes and points to `openmoat run`,
  whose OS boundary does not depend on a prompt, and to the agents' own refusals of the
  mode (Gemini CLI's `security.disableYoloMode`).
- `openmoat doctor` warns while the policy says `unattended: defer` (or has no key), and
  notes, for an installed agent with a setting that refuses a mode its hook is not shown
  (`Modes::refusal`: Gemini CLI's `security.disableYoloMode: true`), that the setting is
  off. A warning for a saved auto-approve setting was considered: of the settings
  OpenMoat reads, the ones that approve unseen (Hermes Agent's, Antigravity CLI's) are
  already read by the guard on every held call, and Claude Code's and Qwen Code's reach
  the hook in the payload. The rest are flags, session state or a default, which no file
  shows. `init` writes the default with the key, so a new policy needs no recommendation.

## Consequences

- The default policy's `unattended: review` holds a deferred call in every mode the
  hook is shown, for eight agents; `policy upgrade` offers it as a new protection.
- New host facts: Codex `bypassPermissions`, Qwen Code `yolo`, `auto`, `auto_edit`,
  `COPILOT_ALLOW_ALL`, `GOOSE_MODE=auto`. GitHub Copilot CLI gains an `on_no_prompt`
  reason.
- `Reviews` gains `modes` (`Modes`); `Unseen` gains `env_values` and `env_holds`, and its
  `config` is an `Option`.
- Tests: the parser per mode (Codex, Qwen Code), the guard's variables (`unseen.rs`),
  end-to-end tests per agent (`e2e/unattended.rs`) and of Claude Code's modes under the
  default and under `unattended: defer` (`e2e/permission_mode.rs`), `policy upgrade`
  offering the line (`e2e/policy_upgrade.rs`, the summary's unit test), the contract and
  the generated tables.
- What stays outside OpenMoat's control is the list in decision 3: a mode the agent does
  not show its hook. There, a deferred call runs as the agent decides, and for OpenCode 2
  `--auto`, Antigravity CLI's `--dangerously-skip-permissions` and Hermes Agent's `/yolo`
  so does a review.
