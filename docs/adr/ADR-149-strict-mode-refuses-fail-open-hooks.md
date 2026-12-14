# ADR-149: Strict mode refuses an agent whose hook fails open, outside `openmoat run`

Status: accepted · Date: 2026-12-02 · Amends ADR-108 §3 (strict mode) · Builds on ADR-004
(fail closed), ADR-064 (the guard's deny for a required level), ADR-079 (each agent's
hook-failure facts), ADR-109 (the hook command's own exit 2), ADR-120 (the guard's deadline)

## Context

OpenMoat's guard denies on every error it can catch (ADR-004), and its deadline denies a
slow decision before the agent's time limit (ADR-120). What it cannot answer is a hook
that never runs to the end: the binary is gone, the process is killed, the script cannot
start. Then the agent decides, and some agents run the call unchecked. Each agent's
`HostSpec::hook_failure` records what it does, case by case, with sources (ADR-079):

- Claude Code before 2.1.295 runs the call. From 2.1.295 a hook entry with
  `onFailure: "block"` blocks it; `openmoat init` writes the flag only when every copy of
  Claude Code found (on `PATH` and in an editor extension) is that version or later.
- The Cline CLI runs the call when OpenMoat's hook script cannot start (no `sh`, as on
  native Windows). OpenMoat's script blocks every other failure itself, but Cline has no
  setting that blocks a failed hook, so the facts count a failing hook as running the call.
- The Continue CLI runs no hooks at all.
- Cursor (`failClosed: true`), Hermes Agent (`fail_closed: true`) and goose (`on_failure:
  block`) block only with their flag, which `openmoat init` writes on every entry and the
  policy lock pins. Codex, Gemini CLI, Qwen Code and Crush block because OpenMoat's hook
  command exits 2 itself when the guard could not run (ADR-109). The Antigravity CLI does
  not document what it does; the weekly real-agent run of 2026-11-12 saw it block a
  missing hook and one that exited 1, on Linux and macOS, so its facts say it blocks.

Until now `openmoat status` and `openmoat doctor` only reported an agent that fails open.
A person who asked for the strictest protection (`sandbox.strict: true`, ADR-108) still
had such an agent's calls decided as if a failed hook would be caught.

## Decision

1. **One state per agent, derived, not stored.** `HookFailure::state()` gives `Closed`,
   `Open`, or `ClosedFrom(version)` from the existing `fails` and `times_out` facts: open
   when either case runs the call or is not documented (`FailureOutcome::runs`), closed
   from the later version a `BlocksFrom` names, closed otherwise. A timeout the guard's own
   deny answers first (`GuardDenies`) counts as closed, as it already did for `doctor`. No
   second fact is added, so the state cannot disagree with the cases. `openmoat doctor`,
   the generated table in `docs/LIMITS.md` and the refusal below read it.

2. **Strict mode refuses an agent whose hook fails open.** With `sandbox.strict: true` in
   the person's own policy, `openmoat guard` denies every call of such an agent, governed
   tools and tools OpenMoat does not govern alike, with the rule `hook-fails-open`. The
   reason names what the agent does when the hook fails and the fix: update the agent and
   run `openmoat init` (for a version-gated one), start it with `openmoat run` (where
   OpenMoat has a command for it; where it has none the reason says so and why), or turn
   `sandbox.strict` off with `openmoat policy edit`. The check sits beside the required level's
   (ADR-064), after the lock check, so a policy changed past the lock is still
   `kernel-integrity` first.

3. **Inside `openmoat run` the call is decided as usual.** A call `openmoat run` relayed
   from inside its sandbox, under its session (the same `within_run` the required level
   reads), is held by the run's OS sandbox whether or not the hook answers.

4. **A version-gated agent is closed only where this machine shows it.** For
   `ClosedFrom(version)` the guard asks what `openmoat init` asks: every copy of the agent
   found, the program on `PATH` and every copy an editor extension bundles, must report
   that version or later, and OpenMoat's entry must carry the flag. Claude Code's hook
   payload carries no version, so the version comes from the programs, as the spec's
   `process.names` and `bundled` name them. The answer of each program is kept in
   `host-versions.json` by its path, size and modification time, so a program is asked
   again only after it changed, not on every call.

5. **A version that cannot be read is a refusal.** No copy found, a copy whose
   `--version` fails, times out (5 s) or prints no version, an older copy beside a new one,
   or an entry without the flag: each is a deny under strict mode. Outside strict mode
   nothing changes: the call is decided as before and `status` and `doctor` report the
   agent as failing open.

6. **`openmoat doctor` names it.** Under strict mode each agent whose hook fails open here
   is a problem (exit 64) with its fix; every agent that fails open keeps its row with the
   fix; `doctor --verbose` lists every agent's state and what holds on this machine.

## Consequences

- Under strict mode the Cline CLI and the Continue CLI cannot be used outside `openmoat
  run`, and OpenMoat has no `openmoat run` command for either yet (ADR-147 for Cline), so
  strict mode refuses them outright today. The refusal says so.
- Claude Code below 2.1.295, or with an unreadable copy on `PATH`, is refused under strict
  mode until it is updated and `openmoat init` is run again. A downgrade after `init` is
  caught on the next call, because the version is asked again once the program changed.
- The guard may start `claude --version` (or the version-gated agent's program) under
  strict mode, at most once per program file change; outside strict mode it starts
  nothing new.
- A repository policy cannot turn strict mode on or off (ADR-108), so it cannot make
  this refusal apply or lift it.
- When an agent's facts change (a new release documents a fail-closed setting), its spec
  changes and the state, the docs table, `doctor` and the refusal follow from it.
