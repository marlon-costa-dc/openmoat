# ADR-138: Foreign hooks, plugins and git programs held by default

Status: accepted · Date: 2026-11-28 · Builds on ADR-109 (the foreign-hook ledger),
ADR-134 (a tightening shipped through `policy upgrade`)

## Context

ADR-109 keeps a ledger, in the policy lock, of every hook command, plugin hook,
program-running setting and repository git program an agent loads besides OpenMoat's
hook. Three things were left open:

- **Detected, not held.** A new or changed entry whose command the policy does not deny
  changed no call: `openmoat status`, `doctor` and `watch` named it, and the agent went
  on. That covers what an agent-written `.git/config` can do. git runs `core.fsmonitor`
  on the next `git status`. It runs a `core.hooksPath` hook on the next commit, and a
  `filter.<driver>.clean` or `smudge` program on the next checkout or add. It runs
  `diff.external`, `core.sshCommand`, `credential.helper` and `gpg.program` as their
  commands come up. These are a classic way to keep running after the session ends and
  to send data out, and they ran unheld unless the person had set `hooks.foreign: hold`.
- **Only the repository's git configuration was read.** git also reads the person's own
  (`~/.gitconfig`, `$XDG_CONFIG_HOME/git/config`) and the system's, in every repository.
- **Eight agents' plugin folders were not read** (ADR-109, "Consequences"): Gemini CLI's
  and Qwen Code's extensions, GitHub Copilot CLI's and Codex's plugins, OpenClaw's and
  Hermes Agent's plugins, and pi's and OpenCode's user extension folders. A plugin
  dropped there loads with the agent's rights at its next start.

What the agent itself writes was already held by the default policy:
`git-internals` reviews writes to `.git` at any depth and `git config`, `git -c`,
`git --config-env`; `persistence` reviews writes to `~/.gitconfig` and
`~/.config/git/**`; `kernel-self` and `persistence` cover the agents' configuration
folders. What was not held was the next call once such a program was in place: the
person may have approved the write without reading it, or something other than the
agent wrote it (an install script, a cloned archive's `.git`, a plugin update).

## Decision

### 1. `hooks.foreign: hold` is the default policy's

`default-v1.yaml` says:

```yaml
hooks:
  foreign: hold
```

A policy without the key still means `warn`. `openmoat policy upgrade` offers the line
under "New protections"; never-widen ranks `warn → hold` as a narrowing, so no
`--accept-widening` is needed (as ADR-134 did for `unattended: review`).

While an entry is new or changed and no person ran `openmoat hooks accept`:

| Entry | Its command is denied | Any other |
|---|---|---|
| an agent's hook, plugin, extension, setting | every call of that agent: `deny` | every call of that agent: `review` |
| a git program (any git configuration) | every call of every agent: `deny` | every **command** of every agent: `review` |

Rule `foreign-hook` in both cases. A host that cannot prompt receives the review as a
deny that says how to go on, as for every review.

A git program holds commands only (`Action::Shell`, `CallKind::Command` in
`hook_ledger.rs`). git runs only when a command runs, directly or from a script, a
build or a test runner, so every shell call is held, not only those that name `git`.
An agent's file reads and writes, fetches and MCP calls start no git, so holding them
would stop the session for nothing. A git program whose command the policy denies
still denies every call, as before.

### 2. Accept once; what is there at set-up is not held

`openmoat hooks accept`, in the person's terminal, shows each entry with its verdict and
records it. A changed digest is a new entry again. Nothing new here: the command, the
gate (ADR-117) and the refusals (no terminal, an agent among the parents, a drifted
lock) are ADR-109's.

`openmoat init` already records what the set-up agents load on the ledger's first
record, with or without a person, and a person's `init` records and prints every new
one after that. So a fresh install holds none of the person's own hooks, plugins or
git configuration. What `init` cannot see is a repository it was not run in: a program
that repository's `.git/config` names waits for `openmoat hooks accept` the first time
an agent runs a command there. Husky's and similar hooks folders, Git LFS's filters and
a credential helper named without a path are not counted as programs (ADR-109).

### 3. Places read since this ADR, and their migration

`hook_ledger/sources.rs` now also reads:

- **The person's and the system's git configuration** (`project_settings/git_config/
  user.rs`): `~/.gitconfig`, `$XDG_CONFIG_HOME/git/config` (or `~/.config/git/config`),
  `/etc/gitconfig`, Homebrew's `/opt/homebrew/etc/gitconfig` and
  `/usr/local/etc/gitconfig`, and Git for Windows' `C:\Program Files\Git\etc\gitconfig`
  and `C:\ProgramData\Git\config`. Same keys as the repository's.
- **Each agent's plugin and extension folders**, a new spec fact,
  `Ledger::code_dirs` (`openmoat_hosts::CodeDir`), each with its source:

| Agent | Folder (in its configuration directory) | What loads from it | Source |
|---|---|---|---|
| Gemini CLI | `extensions/<name>` | `gemini-extension.json` (MCP servers it starts), `hooks/hooks.json` | [extension reference](https://geminicli.com/docs/extensions/reference/) |
| Qwen Code | `extensions/<name>` | `qwen-extension.json` (MCP servers, channel entry points), workflow scripts | [extensions](https://qwenlm.github.io/qwen-code-docs/en/users/extension/introduction/) |
| GitHub Copilot CLI | `installed-plugins/<marketplace>/<plugin>`, `installed-plugins/_direct/<source>` | `hooks.json`, `hooks/hooks.json`, `com.github.copilot/hooks/hooks.json`, `.mcp.json`, `mcp.json` | [CLI plugin reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-plugin-reference) |
| Codex | `plugins/cache/<marketplace>/<plugin>/<version>` | `hooks/hooks.json` or the manifest's `hooks`, MCP servers, skills' helper scripts | [build plugins](https://developers.openai.com/plugins/build/plugins) |
| OpenClaw | `npm/projects/<package>`, `git/<plugin>` | each installed plugin's entry point, loaded by the Gateway | [plugin dependency resolution](https://docs.openclaw.ai/plugins/dependency-resolution) |
| Hermes Agent | `plugins/<name>` | `__init__.py`'s `register`, in-process Python | [plugins](https://hermes-agent.nousresearch.com/docs/user-guide/features/plugins) |
| pi | `extensions/*.ts`, `*.js`, `<dir>/index.ts`, `package.json`'s `pi.extensions` | extension modules | [extensions.md](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/extensions.md) |
| OpenCode | `plugins/`, `plugin/` (each `.ts`, `.js` and package folder) | plugin modules | [plugins](https://opencode.ai/docs/plugins/) |

  OpenMoat's own package (`openmoat`, which `kernel-self` keeps agents from writing) and
  the lock's pinned hook file (pi's and OpenCode's `openmoat.js`) are left out.

  Each entry is pinned by a **stamp**, not its bytes: for the entry and two levels
  below it, breadth first and sorted, at most 64 files and folders, each one's relative
  path, kind, size, modification time and (Unix) change time. A plugin is often
  thousands of files and the guard scans on every call of the agent; reading them would
  cost too much. An installer that adds, replaces or updates a plugin changes those
  times, and on Unix the change time is one no program can set back. An in-place edit
  deeper than two levels, past the 64th entry, or on Windows that keeps a file's size
  and modification time, is not seen. The default policy holds or denies an agent's
  own write anywhere in these folders. A plugin is code with no command to classify,
  so it counts as `review`.

A lock written before this ADR covers none of these places. Pinning them at once would
hold every call over the person's own plugins and `~/.gitconfig` the moment they
upgrade. So the lock gains `hook_ledger_scopes`, the places a record covered
(`git-user`, `code:<host id>`). An entry found in a place not listed is **first seen**
(`Change::first_sight`): it holds nothing but a denied command. `openmoat status` and
`doctor` name the place ("OpenMoat now also reads …"). The next `openmoat init` (with or
without a person, as on the ledger's first record), `openmoat hooks accept` or `doctor
--accept` records what is there and marks the place covered. After that, a new or
changed entry there is held. Re-pins carry the scopes over as they carry the ledger.

### 4. Cost

The guard already read the calling agent's ledger places and the repository's git
configuration on every call (ADR-109); it still does, for every call, so that a denied
git program denies every call. What this adds per call is the person's and the
system's git configuration: up to 7 file checks and a read of the ones that exist. It
also adds the calling agent's plugin folders, when its spec names any: one listing per
folder, then per plugin at most 64 metadata reads and a listing per folder within two
levels. None of it reads a plugin's bytes, and none of it runs git. Measured in the
development sandbox, where every file-system call costs 70–120 µs instead of the usual
few µs, the git configuration added 0.3–1.6 ms and ten plugins of 41 files each
28–34 ms. Natively that is roughly 20 µs and under 1 ms. Hosts with no plugin folder
(Claude Code reads its plugins entry by entry; Cursor, Cline, Crush, goose, Antigravity
CLI and the Continue CLI name none) pay for the git configuration alone.

## Consequences

- An agent-written `core.fsmonitor`, `core.hooksPath`, `filter.*`, `diff.external`,
  `core.sshCommand`, `credential.helper` or `gpg.program` holds the next command of every
  agent until a person accepts it: the agent's `git status` is held before git runs the
  program. The git an agent runs by itself outside any tool call (when a session
  starts, `project_settings/git_config.rs`) is not a call OpenMoat sees, and neither is
  git in the person's own terminal: only `openmoat run` keeps the agent's git in a
  sandbox.
- After the person installs or updates a plugin themselves, the agent's calls wait for
  one `openmoat hooks accept`. That is the cost of the default; `hooks.foreign: warn`
  restores ADR-109's behaviour, and `openmoat policy diff --widen` reports it as a
  widening.
- A repository with its own git programs (`core.sshCommand` for a deploy key, a custom
  hooks folder) holds commands the first time an agent works there, once per
  repository.
- The plugin and extension folders are read only where a spec names them. Not read:
  OpenCode's npm plugins listed in `opencode.json` (cached outside its configuration
  directory), Hermes Agent's pip entry points, OpenClaw plugins loaded from `plugins.load.paths`, and
  project-level plugin folders a spec does not list. A deep in-place edit, as above,
  is not seen.
- The lock gains `hook_ledger_scopes`, which older builds ignore.
