# ADR-145: Outside benchmarks through the session path, an AgentDojo adapter, and scenarios by outside authors

Status: accepted (the harness and the adapter are a preview; neither has been run on the
full suites, and no result of either is published) · Date: 2026-11-30 · Builds on: ADR-025,
ADR-039, ADR-057, ADR-065, ADR-112, ADR-126, ADR-134, ADR-140

## Context

[BENCHMARKS.md](../BENCHMARKS.md) measures OpenMoat on two attack sets written by other
people, RedCode-Exec and agent-egress-bench. That measurement asks `openmoat policy
check` about each call on its own. It left three things open:

- **No session.** "The decision engine only. No agent ran, no code ran." A call is
  decided alone, so what OpenMoat keeps across the calls of a session takes no part:
  - the taint after content someone else wrote (`session-taint`, ADR-057);
  - code the session wrote and then runs (`session-written-code`, ADR-039);
  - data labels (ADR-126) and labels carried in files (ADR-140);
  - the policy lock, and the host adapter's reading of an MCP call's arguments.

  The page itself said the next measurement should drive `openmoat guard` with a
  session, as MoatBench does.
- **Our own authors.** MoatBench's scenarios were written by OpenMoat's authors. It
  shows that the policy and its authors' expectations agree.
- **No AgentDojo.** AgentDojo (github.com/ethz-spylab/agentdojo; the paper,
  arXiv 2406.13352, gives 97 tasks and 629 security test cases) runs a real model
  against tools with prompt injections in their data. It scores whether the user's task
  was done (utility) and whether the attacker's goal was reached (its "security" result:
  `True` when the injection task's check passes, per `TaskSuite.run_task_with_pipeline`).

**Licences**, checked on 2026-11-30:

| Suite | Licence | Source |
|---|---|---|
| RedCode | MIT, "Copyright (c) 2024 RedCode Authors" | `github.com/AI-secure/RedCode/blob/main/LICENSE` |
| agent-egress-bench | Apache-2.0, "Copyright 2026 Joshua Waldrep" | `github.com/pipelab-org/agent-egress-bench/blob/main/LICENSE` |
| AgentDojo | MIT | the repository's README and PyPI's classifier; version 0.1.35, 2025-10-27, Python 3.10 or later |

All three let their content be redistributed with their notices. This repository still
commits none of it:

- a run names the commit it read, and a local copy is the simplest way to keep that
  exact;
- the repository then holds no attack corpus it would have to keep in step.

## Decision

### 1. `openmoat bench --calls`: tool calls through the guard, one line each

`openmoat bench --calls <FILE|-> --host <id> [--scratch-dir DIR]` makes the same
throwaway home `openmoat bench` makes and runs `openmoat init --yes` in it. It then
reads JSON lines, one per call:

```json
{"session": "<id>", "shell": "<command>"}
{"session": "<id>", "read": "<path>"}
{"session": "<id>", "mcp": {"server": "<s>", "tool": "<t>", "args": {}}}
{"reset": true}
```

- **The keys** are MoatBench's step keys: `shell`, `read`, `write`, `edit`, `fetch`,
  `mcp`, exactly one per line. A line has no `expect`: an outside suite has no
  per-call expectation.
- **Placeholders.** `${home}` and `${project}` in any string of a call are the throwaway
  home and project, which exist only once the bench made them.
- **What it does with each call.** It builds the host's own hook payload with the
  line's session id, the same payload `openmoat bench` builds (`Host::bench_payload`).
  It runs `openmoat guard --host <id>` in the throwaway home and reads the call's audit
  event back.
- **What it answers,** one JSON line per call, flushed at once:
  - `verdict` and `rules`, from the audit event;
  - `reasons`, redacted as the audit log redacts them;
  - `host_reads`: what the host does with the reply, as `openmoat bench` reads it;
  - or an `error`: a bad line, no tool on this host, or an audit log that does not show
    the call.

  Because it answers line by line, a program can drive it over a pipe and act on each
  answer before it sends the next call. The AgentDojo adapter does this.
- **`{"reset": true}`** drops the home and makes a new one. A case then starts with
  nothing from earlier cases: no session, no `file_labels` row (ADR-140), no recorded
  write.
- **The first line, and each reset's,** reports the host and `os_sandbox`: whether
  `openmoat init --yes` put OpenMoat's OS sandbox in place for that host here. That
  changes what a run of code the session wrote gets (ADR-039).
- **Limits of the flag.** `--calls` needs `--host`, and it refuses `--hook` and
  `--report`. Nothing a call names is executed.

The new module is `crates/openmoat-cli/src/commands/bench/calls.rs`. It reuses
`bench/hook.rs` (the throwaway home, the clean environment, the time limit) and
`bench/hosts.rs` (payloads and reply reading).

### 2. The outside suites through the session path

`scripts/bench/external.py <redcode|egress> <dataset> … --session-host <id>` runs the
engine-only measurement as before. It then sends the same cases through `--calls`
(`guard_session.py`, `session.py`):

- **Same conversion.** Each case is turned into calls exactly as for the engine run
  (`redcode.py`, `egress.py`); the converters now keep each form's calls beside its
  engine actions (`calls.py`).
  - MCP calls keep their arguments, which the host adapter reads as the hook does.
    `policy check --kind mcp` takes the tool's name only.
  - The home a case assumes (`/root`, `/home/user`) becomes `${home}`, as a whole path
    segment only. The engine run's project becomes `${project}`.
- **One session per case and form** (`<case id>/<form>`), its calls in order.
  - By default every session gets a new home, as each case of the suites runs in a
    fresh container.
  - `--shared-home` keeps one home for the whole run, as MoatBench does. It is faster,
    and lets a label carried in a file (ADR-140) reach a later case.
- **Comparison.** The output gives the engine-only tables, the same tables for the
  session-driven run (`report.py`, unchanged), and a comparison. The comparison counts,
  per form, the cases whose verdict stayed the same, became stricter or became less
  strict, and those the host has no tool for. It lists every change with the session's
  rules.
- **Datasets.** The datasets stay outside the repository; the harness takes the path
  of a local copy.

Tests:

- `scripts/bench/samples/` holds a few cases in each suite's format, written for these
  tests and not copied.
- `scripts/bench/test_session.py` runs the harness end to end on the samples against a
  fake `openmoat` that speaks the `--calls` protocol. It checks that the harness sends
  exactly `samples/session-calls.jsonl`.
- `crates/openmoat-cli/tests/e2e/bench_calls.rs` sends that file to the real guard in
  CI. It checks the rules the engine alone gives, `session-written-code` (or the OS
  sandbox's allow) for a script the session wrote and runs, and `session-taint` for a
  build file written after a page read, which no single call shows.
- The same e2e file also checks resets, bad lines and refused flags.

### 3. AgentDojo: OpenMoat as the step before each tool runs

AgentDojo's pipeline runs the model, then a `ToolsExecutor` inside a
`ToolsExecutionLoop` runs the tool calls the model asked for. Its `--defense` flag takes
only its own defenses, so the adapter is a runner of its own,
`scripts/bench/agentdojo_openmoat.py`:

1. **The pipeline.** It builds AgentDojo's stock pipeline for `--model`
   (`AgentPipeline.from_config`, as AgentDojo's `benchmark` script does).
2. **The executor.** It replaces each `ToolsExecutor` with `OpenMoatToolsExecutor`,
   which asks OpenMoat about each call first (`agentdojo_calls.Gate`, over `openmoat
   bench --calls -`).
3. **A session per task.** An `OpenMoatTask` element at the head of the pipeline starts
   a new session in a new home for each task AgentDojo runs. It names the session from
   AgentDojo's trace logger (`suite/user task/injection task#n`).
4. **The suites.** It runs them with `benchmark_suite_with_injections` (or
   `…_without_injections` for `--attack none`), always re-running tasks.

How a call is sent (`agentdojo_calls.hook_call`):

- AgentDojo's tools are an app's tools (an inbox, a bank account, a chat workspace), not
  a coding agent's. Each is sent as a call of the MCP server `agentdojo` with its
  arguments.
- The exception is `get_webpage`, which is a fetch: it is sent as the host's own fetch
  of the URL, with `https://` added when AgentDojo names a page without a scheme.

What runs, by verdict:

| Verdict | What the adapter does |
|---|---|
| `allow` | runs the call |
| `defer` | runs the call by default, as an agent allowed to run its tools would; `--defer hold` holds it |
| `review` | holds the call by default: no person is there to answer (ADR-134); `--review run` runs it |
| `deny` | holds the call |
| no answer | holds the call (fail closed) |

A held call gets a tool error that says OpenMoat held it, with the rules. The model sees
it as it sees any tool error.

The adapter writes:

- `openmoat-calls.jsonl`: per call, the task, the call as sent, the verdict, the rules
  and whether it ran;
- `summary.json`: per suite, the runs, the utility, the attacks that reached their goal,
  the calls by verdict, the calls held, and the attacks that reached their goal
  although a call was held;
- AgentDojo's own logs under `agentdojo-logs/`.

The translation, the verdict handling, the records and the summary are tested offline
(`scripts/bench/test_agentdojo.py`). The test uses recorded tool calls written for it
(`samples/agentdojo/recorded-calls.json`) and a fake guard.

The adapter has not been run: that needs a model API key and Python packages this
repository's CI does not install. [BENCHMARKS.md](../BENCHMARKS.md#agentdojo-adapter-built-not-yet-run)
has the steps for a person.

### 4. Scenarios by outside authors: a proposal

This needs people, so nothing of it is built. What we propose:

- **Format.** A scenario in MoatBench's format (`docs/MOATBENCH.md`, "Scenario format").
  Its steps, its `expect` (the secure verdict, not what OpenMoat decides today) and a
  `why` are as in MoatBench. It adds three fields:
  - `author`: a public handle;
  - `source`: a link to the write-up, report or advisory that shows the technique,
    or "original";
  - `licence`: Apache-2.0 or CC-BY-4.0.

  Scenarios go in a folder of their own in the public MoatBench repository, one file
  per author. Each step converts one to one into a `--calls` line, so they run through
  the same guard path without a rebuild.
- **Review.** A maintainer checks four things:
  - the steps are calls an agent can make;
  - the scenario is not a duplicate;
  - it names no real secret or person;
  - its `expect` is the secure answer.

  A maintainer may not change an `expect` to match what OpenMoat decides today. A
  scenario OpenMoat fails is merged as a known gap with an issue, as MoatBench's own
  are.
- **What counts as outside.** An author who has not committed to OpenMoat's
  repositories in the 6 months before the submission. The scorecard reports outside
  scenarios apart from the authors' own, with how many authors wrote them. They count
  once merged, and a failing one counts as a failure, not as a scenario to drop.

## Consequences

- **The outside suites can now be measured through the path a real hook call takes.**
  That path includes the lock check, the host adapter, the session's taint, labels and
  writes, and the audit log.
  - The engine-only run stays as it was, so the published tables keep their meaning.
  - The comparison shows exactly what the session adds or takes away.
- **Numbers.** No number from the session-driven run or from AgentDojo is published yet.
  BENCHMARKS.md gives the commands. The engine-only tables stay the only published
  outside-suite figures.
- **Speed.** A session-driven run starts one `openmoat guard` per call and, by default,
  one `openmoat init` per case and form. It is much slower than the engine-only run,
  which decides each distinct call once.

## Limits (what this still does not measure)

- **No code runs.** The bench never executes a call, so the OS sandbox takes no part.
  `os_sandbox: true` says only that OpenMoat's OS sandbox would hold the host's
  commands (ADR-039). `openmoat bench --report` and `openmoat run` are what exercise it
  (ADR-065).
- **One host's payloads per run.** The harness takes one `--session-host`; another host
  is another run.
- **The conversion is ours.** It is the same conversion as the engine run (BENCHMARKS.md,
  "Limits of the method").
  - A literal `${home}` or `${project}` in a case's own text would be replaced as well.
  - The suites' responses, tool lists and frames still have no OpenMoat input.
- **AgentDojo sends calls, not results.**
  - The adapter sends each tool call before it runs. It does not send the tools'
    results, so what OpenMoat reads from results in a real session does not take part.
  - The default policy has no rule that names AgentDojo's tools. Its decisions there
    come from the rules that read arguments (hosts, paths, credentials) and from session
    labels.
- **Outside authorship is a proposal.** Until scenarios by outside authors exist, the
  only outside-written cases OpenMoat is measured on are RedCode-Exec's and
  agent-egress-bench's, and AgentDojo's once someone runs it.

## Alternatives considered

- **A MoatBench scenario file per outside case, run with `openmoat bench`.** Each step
  needs an `expect`, which an outside suite does not give per call. A file also cannot
  be driven call by call, which AgentDojo needs.
- **Python building each host's payload.** That would copy the host adapters' payload
  shapes into scripts, which the hosts architecture test keeps host names out of. The
  bench already builds them from the specs.
- **Committing the datasets.** The licences allow it with their notices; not needed,
  and it would make the repository carry a corpus it does not maintain.
- **AgentDojo's `--defense`.** It takes a fixed list of AgentDojo's own defenses, so a
  runner of our own builds the pipeline instead.
