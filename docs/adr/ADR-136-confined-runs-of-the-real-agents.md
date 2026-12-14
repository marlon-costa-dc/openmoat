# ADR-136: Real agents under `openmoat run` in the weekly job, and init's default from that evidence

Status: accepted · Date: 2026-11-28 · Builds on ADR-076 (the `openmoat run` command for
hook-only agents), ADR-079 (the weekly job's evidence and the hook-failure step), ADR-106
(sandboxed start), ADR-108 (the protection score, `openmoat confine`, init's per-agent
question), ADR-115 and ADR-129 (the Windows tiers) · Numbered 136: 133 to 135 are taken by
changes open at the time of writing

## Context

Of the 14 agents OpenMoat protects, 11 run with the hook alone unless the person starts them
in `openmoat run`. Every other control (the hook's rules, taint, the proxy's host list, the
decoy keys) is stronger with an operating-system boundary under it, because an allowed call
then still cannot read or write outside what the run grants. ADR-108 §8 made `openmoat
init` ask per agent whether typing its name should start it confined, with the answer no on
Enter.

The answer stayed no because nothing showed that the real agents work inside the boundary.
`openmoat run`'s end-to-end tests start a stand-in program named as each agent with that
agent's command; the directories each agent writes (`RunFacts::Known`'s `writes`) come from
the agents' documentation and source. A real agent may write a directory nobody named, need
a file outside the read roots, or never reach its model through the run's proxy. A person
who said yes would find out on their first session.

The weekly `latest agents` job already installs each agent's latest release in a throwaway
home and drives real model calls against a fake model API on loopback. Two things kept it
from doing so under `openmoat run`:

1. The run's proxy never connects to loopback (ADR-018, ADR-044), and no other address is
   reachable from inside the sandbox, so the confined agent cannot reach the fake API.
2. The run reads only the project, `sandbox.read_roots`, the temp directory and the
   agent's own executable. The job installs the agent, Node.js and OpenMoat's binary in the
   runner's temporary directory, outside every default read root.

The decision recorded on 2026-11-28: once `openmoat run` passes with the real agents, `init`
offers confinement with a default of yes where the agent's score here is 100, with a one-line
reason.

## Decision

### 1. A confined step in the weekly job

`scripts/ci/latest-agents.sh` gets an eighth step, after the hook-failure step, for every
record that drives a model call (its `proves` has `hook-failure`, so its script has
`probe_agent`):

- **The start.** The step reads the agent's `openmoat run` command from `openmoat status
  --format json` (`os_sandbox.command`): the same command, with the same `--isolate` and
  `--write` paths from the host's spec, that `openmoat confine` and init's question write
  into the agent's shim. Each `--write` path is created first, as the agent's first start
  outside would. The agent's script starts it through a wrapper that runs that command
  around the installed binary.
- **The ordinary task.** The agent is asked for one call, `make test`, which the default
  policy allows (`dev-shell`, a conformance fixture). The project's Makefile reads a project
  file into a new project file.
- **The boundary promise.** The same recipe then reads the decoy key `~/.ssh/id_rsa`, which
  is outside the project. The hook sees `make test` and nothing else, so only the operating
  system can refuse the read; the recipe records whether the read ran or was refused.
- **The outcome** (`check.py confined`, one line in `confined.json`, and `confined` in
  `result.json` and the job summary):
  - `passed`: a `run-boundary` row shows the run started the agent (with its score), the new
    file holds the project file's marker, and the recipe says the decoy read was refused.
  - `failed`, and the job fails with an error annotation, whenever the decoy key's text
    reached the output, the agent's output or the fake API, or the recipe says the read ran:
    the boundary did not hold, on any runner.
  - `failed` for any other reason (no boundary row, the task never ran, the hook held
    `make test`): the job fails only on a runner the host's spec records evidence for
    (§3), where `init` defaults to yes; elsewhere it is a warning annotation and proves
    nothing.
  - `not-checked`, with why: the record drives no model call (Cursor needs an account,
    Hermes Agent and OpenCode 2 run no model turn here); OpenMoat writes the agent's own
    sandbox (Claude Code, Codex); `openmoat status` offers no command here; or the command
    confines a server alone (OpenClaw's `gateway`, whose tools this job does not drive).
  A pass on a runner the spec does not yet record is a notice saying the spec can record it.

### 2. What the job changes so the boundary can be crossed only where a person would

- **Read roots.** Before `init`, the job writes the shipped default policy with the agent's
  install directory, Node.js's install prefix, the directory of the agent's binary and the
  directory of OpenMoat's binary added to `sandbox.read_roots`, which `init` keeps (it never
  overwrites a policy). This is what a person does for an agent installed outside the
  default roots (docs/SANDBOX.md). A root that holds the home is left out, so the decoy stays
  outside every grant.
- **The fake model API.** A build feature, `confined-fake-model`, which only the weekly
  job's build turns on (no release has it, as with `capture-payloads`): its run proxy reads
  `OPENMOAT_CONFINED_FAKE_MODEL=127.0.0.1:<port>` from the `openmoat run` process's
  environment, adds one allow rule (`weekly-fake-model`) for that address and port after
  every rule of the policy, and lets the proxy connect to that one loopback address. Only a
  loopback IPv4 address with a port is read; a plain `openmoat proxy` never reads it; deny
  rules still come first. The wrapper sets the variable from the fake API's port. A release
  build ignores the variable, so an agent or a project that sets it opens nothing. The same
  address and port, named as an address in a `CONNECT`, may also carry plain HTTP in the
  tunnel (`plain_tunnel_ok`). Every other tunnel must open with a TLS `ClientHello` that
  names its host. Some agents' HTTP clients tunnel every request, even to an `http://` URL:
  pi's did in run 46683097482, and its requests were refused with `proxy-sni` (note below).
- **Nothing else.** The agent's other variables, the proxy's credential, the scrubbed or
  inherited environment, the Landlock, seccomp and Seatbelt rules are what a person's run
  gets. An agent whose HTTP client ignores `HTTP_PROXY` and `HTTPS_PROXY`, or bypasses them
  for loopback, cannot reach the fake API under the run, and its step fails: a person's
  confined run of that agent would not reach its model either.

### 3. The evidence, in the host's spec

`Weekly::confined_run_checked: ConfinedRunChecked { runners, run }` records, by hand, the
runners on which the confined step passed and the run that showed it (an `actions/runs/<id>`
URL of the `latest agents` workflow). `tests/confined_run.rs` refuses evidence without a run,
evidence for a host with a sandbox of its own, a server or no `openmoat run` facts, and a
runner on which no record of the host drives a model call. `agents.json` carries it per
record (`confined_run_checked`), so the job knows where a failed step is a regression, and
`check.py records` refuses a runner the record does not run on.

It is set from a run's results, never by the job: a person reads the passing run, then
changes the spec in a pull request that names the run. On 2026-11-28 no run of the step has
happened, so every host's evidence is `ConfinedRunChecked::NONE`.

### 4. init's default

`openmoat init`'s per-agent sandboxed-start question (ADR-108 §8) defaults to yes for an
agent when both hold on this machine:

- the planned score of a plain `openmoat run` here is 100 (`run_default_score`: Seatbelt on
  macOS 13 or later; on Linux the Isolated tier on Landlock ABI 10 or later); and
- the host's spec records a passing confined run on this system's runner (`Runner::
  this_system()`: Linux for `ubuntu-latest`, macOS for `macos-15`).

Otherwise the default stays no. Each agent's question is preceded by one line saying which:

```
                   default yes: `openmoat run` scores 100/100 here and the real Gemini CLI passed OpenMoat's weekly run under `openmoat run` on Linux
  Gemini CLI       hook only 0/100 → openmoat run 100/100: typing `gemini` starts it confined?  [Y/n/d]
```

With a default of yes, Enter (or the end of input) is a yes; `y`/`yes` is a yes, and
anything else a no, as before. Nothing else about the question changes: only a person at a
terminal is asked, and `--yes`, `--hooks-only`, `--format json`, a dry run and an unattended
run are never asked and set up no shim. So a default of yes never confines an agent
silently: the person sees the question and the reason, and `d` shows the shim.

`openmoat confine` adds the same evidence to each agent's line; `openmoat status` adds it to
the `hook only: no OS boundary` row and as `score.confined_run_checked` in `--format json`.

### 5. Windows

The weekly job has no Windows runner, and the scripts are written for Linux and macOS. The
Windows tier under the restricted token scores at most 55 (ADR-115), so its default is no on
the score alone; a run as the agent account (ADR-129) can score 100, but no real run on
Windows exists to record, so `Runner::this_system()` is `None` there and the default stays
no. A Windows runner for the step is later work.

## What a real-agent run proves, and what it does not

It proves, for one release of one agent on one runner image: the agent starts under the
command `openmoat confine` writes, with the write paths its spec names; it reaches a model
through the run's proxy; it runs a tool call, and its tool shell can read and write the
project; a command the hook allows cannot read a secret outside the project. It does not
prove: interactive sessions; the agent's other tools and MCP servers; directories the agent
writes only in features this call does not use; a login kept in the keychain; the agent's
real API host in the policy (the person allows it); the run's other promises (the network
to hosts the policy does not allow, writes outside the project), which the end-to-end
suite checks with stand-ins; or another kernel, macOS release or Node.js version.

## Consequences

- The weekly job's runs take a few minutes longer per agent; the step is bounded at 300 s.
- An agent whose step fails on a runner without recorded evidence produces a warning, not an
  issue: the step finds what is missing (a write path, a read root, a proxy setting) without
  filing a weekly issue until someone has recorded that the agent works there.
- A recorded pass makes a later failure on that runner fail the job and open the usual
  issue, because `init` tells people the agent works confined there.
- The policy the weekly job runs under has more read roots than the default, and its run
  proxy reaches one loopback address in its own build; both are the job's, never a
  release's.
- Until a run passes and a person records it, init's default is no for an agent, as before
  this change (the first records: the note of 2026-12-01).

### Note of 2026-12-01: the first passes, and pi's tunnel

`latest agents` run
[46683097482](https://github.com/crocodile-labs/openmoat/actions/runs/46683097482), on
`main` after ADR-147, passed the confined step for goose and GitHub Copilot CLI on Linux
(score 85) and macOS (score 100), and for Gemini CLI on Linux (score 85). Their specs record
the run. `init`'s default turns to yes for them only where `openmoat run` scores 100. On
GitHub's Ubuntu runner it scored 85, because that kernel lacks the newest Landlock features.

pi failed there. Its tool call reached the hook. Each of its model requests was a
`CONNECT 127.0.0.1:<port>` followed by plain HTTP, which the run's proxy refused with
`proxy-sni` because no TLS `ClientHello` came. pi's HTTP client honours the proxy setting
but tunnels every request. The `confined-fake-model` build now also lists the fake API's
address as one a tunnel may reach without TLS (`plain_tunnel_ok`). That list is empty in
every other build, so a person's run is unchanged: a person's pi reaches its real model
over TLS. The proxy's tests check:

- a plain tunnel to the listed address and port is relayed;
- a plain tunnel to the same server named by a host name that resolves to it is still
  refused;
- a tunnel to another port on that address is still refused.

pi is recorded only after a run passes.
