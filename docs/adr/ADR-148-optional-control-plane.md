# ADR-148: An optional control plane over the local guard

Status: accepted · Date: 2026-12-01 · Decided by the maintainer · Amends ADR-119's
"without a hosted service" (the serverless team mode stays complete; an optional
service may receive the same output) · Builds on ADR-031 (signed packs), ADR-078
(remote approvals), ADR-081 (live audit delivery), ADR-110 (signed checkpoints),
ADR-111 (never-widen check), ADR-119 (team mode), ADR-142 (witnessed checkpoints)

## Context

OpenMoat is a local guard: the `openmoat` binary on each machine decides every agent
tool call, and nothing leaves the machine unless a person configured it. ADR-119 gave
teams a kit that needs no server: signed team bundles that only narrow, `openmoat
inventory` with `--check` for drift, and `--deliver` to the sinks of live audit
delivery (ADR-081). Its context says "there is no OpenMoat service to report to", and
[ROADMAP.md](../ROADMAP.md) listed a UI under "Not planned".

What that kit leaves to each team is one place to see every machine, to search the
decisions every machine delivered, to route a held call to a teammate who can approve
it, and to keep the team's bundle. A team builds that today from its own SIEM (a
security information and event management system, which stores and searches logs) and
scripts. Other security products sell that place as a hosted service; none of them
charges for the local enforcement point unless the whole product is closed.

Crocodile Labs, which maintains OpenMoat, will run such a service. This ADR records
what that service may and may not do, so that the local guard, its licence and its
promises stay as they are. It is written before any of the service exists.

Terms used below:

- **Control plane** or **the service:** a server run by Crocodile Labs (later also
  self-hosted by a customer) that receives what enrolled machines send and shows it to
  the team. Its code is not in this repository.
- **Client:** this repository's `openmoat` binary and everything else here.
- **Enrolment:** connecting one machine to the service.
- **Held call:** a call whose verdict is `review`, waiting for a person.
- **Narrow / widen:** a change narrows when every call is decided at least as strictly
  as before (deny > review > defer > allow, ADR-111), and widens otherwise.

## Decision

1. **An optional service, opt-in per machine.** The control plane is a separate,
   optional product. A machine takes part only after a person on that machine enrols
   it. The service receives only what the client already knows how to send:
   - decisions from `openmoat audit deliver` (ADR-081);
   - the machine's inventory from `openmoat inventory --deliver` (ADR-119);
   - audit checkpoints sent for witnessing by `openmoat audit checkpoint --witness`
     (ADR-142): origin, size, root hash, signature and consistency-proof hashes.

   It also hosts team bundles (ADR-119) **signed by the team's own key**, on the team's
   side, by the CLI or the team's CI. The service never holds a key that can sign a
   bundle.

2. **Invariants.** Every later change to the client or the service keeps these:

   1. **The machine decides; the service never does.** Every verdict is made by the
      local engine from the local policy. With the service down, unreachable or gone,
      every machine keeps enforcing its last accepted policy, and delivery waits in
      the local log as it does for any sink (ADR-081).
   2. **The service can narrow, never widen.** A team bundle carries no allow rules and
      only the stricter value of a setting (ADR-119); the client refuses a bundle that
      is unsigned, signed by another key, or not newer than the installed one. The only
      widening the service can carry is **one approval for one held call**, with
      today's binding (ADR-078): the agent, the session, the folder, the exact command
      or content and the rules that held it; used once; expiring. A `deny` is never
      sent and can never be approved remotely.
   3. **No developer secrets leave the machine.** Brokered secrets, minted credentials,
      the proxy's certificate authority, MCP sign-in tokens, the audit, approval and
      gate keys, and file contents stay local. Delivery already masks brokered secret
      values and the audit log's secret patterns ([DELIVERY.md](../DELIVERY.md#what-is-sent)).
   4. **Enrolment is a delivery sink accepted with `doctor --accept`.** Enrolling writes
      a sink into `~/.moat/delivery.yaml`. That file is pinned by the policy lock, so
      every agent call is denied until a person at a terminal runs `openmoat doctor
      --accept`, as for any sink today. The service cannot enrol a machine, add a sink
      or change where data goes.
   5. **Metadata-only by default.** What is delivered to the service leaves out command
      lines, file paths, working directories and host names (decision 4). Full text is
      sent only when the machine's accepted `delivery.yaml` says so; the service cannot
      switch it on.
   6. **Open protocols.** Everything the client sends to or reads from the service uses
      a format documented in this repository: delivery v1 (OTLP/HTTP and the signed
      webhook), inventory v1 (OCSF), team bundle v1, C2SP `tlog-witness`, and the
      approval-relay format the new channels add. Anyone can build a compatible server,
      and every client feature works against one.
   7. **The serverless team mode stays complete and first-class.** Team bundles from a
      folder, `inventory --check`, delivery to a team's own collector, packs, the merge
      check and Telegram approvals keep working with no service, are documented as a
      full way to run a team, and gain no dependency on the service.

3. **The open-core line.** Open core means an open-source product with paid services
   around it; the line is where the two meet.
   - **Open, MIT OR Apache-2.0, in this repository:** the whole client, now and later.
     The guard, policy engine, sandboxes, proxy, secret broker, MCP gateway, audit log,
     checkpoints, witness client, delivery, evidence, team bundles, packs, `inventory`,
     `serve`, the merge check and its Action, the SDK and MoatBench. Every client change
     the service needs (decision 4) ships here, under the same licence, documented and
     usable without the service.
   - **No existing feature ever moves behind a payment,** and no client feature is
     limited by a licence key or an account.
   - **Paid, run by Crocodile Labs:** the control plane (hosted; self-hosted later), the
     curated content it serves (maintained packs and report templates), support and
     service-level agreements. The service's code is proprietary.
   - **Editions.** Individuals (free: the client alone) and Teams (the service) come
     first. Business and Enterprise editions follow when design partners ask for them.
     There is no paid edition for one person at launch. Prices are not part of this
     repository.

4. **Client changes, each in its own later pull request**, with an ADR where it moves
   an invariant, an exit code or a file format:
   1. **Metadata-only delivery.** A sink setting under which each delivered event
      carries the event id, time, agent, session, tool, verdict, rule ids, decision
      time and chain hashes, and a keyed hash of the command instead of its text, with
      no command line, path, working directory or host name. The local log keeps
      everything for `why`, `replay` and `serve`. The sink the service enrols uses it.
   2. **`openmoat cloud enrol`.** A person-only command that writes the service's sink
      (with its per-machine, revocable token in `~/.moat/delivery/`, where agents can
      neither read nor write) into `delivery.yaml` and tells the person to run `openmoat
      doctor --accept`. It accepts nothing itself; `kernel-self` denies it to agents.
   3. **A Slack approvals channel**, and later a channel for the service itself, each
      one folder plus one registry row (ADR-078's channel architecture). Approval
      stays **per rule**: the machine's own configuration names which rule ids may be
      approved through a channel at all, and how many different approvers one call
      needs. "Four eyes" (two different people must approve) is the Business
      edition's default. The machine checks both before it lets the call run, so a
      service that says otherwise is not believed.
   4. **`openmoat team update --from <url>`.** Fetch a bundle over HTTPS into a folder,
      then follow `team update`'s verify, never-widen and accept path unchanged
      (ADR-119 §3). This changes ADR-119 §1's "refuses a URL" and needs its own ADR.

   **Future, not decided:** an opt-in automatic install of bundle updates that only
   narrow, with a widening still waiting for a person. It changes ADR-119's "updates
   wait for a person" and needs its own ADR before it is built.

## Threats the service adds, and how each is limited

| Threat | What limits it |
|---|---|
| The service is compromised | It cannot widen any machine: bundles only narrow and are signed by the team's key, which the service never holds. It can read what was delivered, metadata only by default. It could approve held calls for the team: limited to the rule ids each machine allows to be approved remotely, the number of approvers each machine requires, the one-call binding and expiry; a `deny`, such as a `kernel-self` rule's for OpenMoat's own files, can never be approved. |
| A bad or malicious bundle published through the service | The client verifies it against the team key pinned at `team join`; a bundle with an allow rule or a weaker setting does not parse; a widening the never-widen check finds waits for the person's `y` (ADR-111, ADR-119). The worst case is a stricter machine, which the person sees in `team update`'s output. |
| An old or replayed bundle | Refused: the serial must rise (ADR-119 §3). |
| A forged or unwanted enrolment | It can only add a sink, which stops every call until a person accepts it with `doctor --accept`; agents are denied `openmoat cloud enrol` and `doctor --accept`. |
| A stolen enrolment token | It can send false events in that machine's name to the service, not change the machine. Tokens are per machine and revocable, and a gap or a forged chain shows against the machine's own `audit export` and checkpoints. |
| A taken-over approver account (Slack or the service) | Per-rule scope, the approver allowlist (ADR-078 §3), four eyes where set, the one-call binding and expiry. |
| Data held by the service (tenant isolation, retention, deletion) | Metadata-only by default; standard service controls, to be covered by the service's own audit. The local log stays the record of what happened. |
| The service stops, or the team stops paying | Machines keep enforcing the last accepted policy; delivery backs up in the local log and skips the oldest with a recorded gap (ADR-081); nothing in the client needs the service. |

## Consequences

- ROADMAP's "Not planned" no longer lists a UI without qualification: there is no
  hosted UI in this repository, and an optional paid control plane is planned. ADR-119
  stays accepted; its "without a hosted service" now reads as "needs no service".
- The client's documentation describes every format the service uses, so the service
  is one possible server, not the only one.
- A competitor may host a compatible server, since the client and its formats are
  permissive. That is accepted.
- Paid work must not starve the open roadmap: false positives, hook gaps and the bypass
  round continue in this repository.
- Before any Business sale or service-level agreement, a second person joins the work
  ([GOVERNANCE.md](../../GOVERNANCE.md) records one maintainer today).

## Alternatives considered

- **No service.** Keep only the serverless kit. Rejected: teams asked for one place to
  see machines and route approvals, and building it from a SIEM and scripts is the gap
  this service fills. The serverless kit stays (invariant 7) for teams that prefer it.
- **Relicensing the client** to a source-available or size-limited licence, so that
  companies pay for the guard itself. Rejected. It would take back what current users
  have, and it is the precedent to avoid: Teleport moved its Community Edition binaries
  to a commercial licence limited to companies under 100 employees and $10M revenue in
  v16 ([Teleport](https://goteleport.com/blog/teleport-community-license)), which drew
  a public backlash ([discussion
  #39158](https://github.com/gravitational/teleport/discussions/39158)). The client
  stays MIT OR Apache-2.0.
- **An AGPL or FSL service.** AGPL is open source that requires anyone running a
  changed copy as a network service to publish its source; FSL (the Functional Source
  License) is source-available, turning into Apache-2.0 or MIT after two years.
  Rejected in favour of proprietary code. The trust the product asks for rests on the
  client, which is open, and on the invariants above, which the client enforces
  whatever the server runs; reading the service's code would add little to that. A
  second licence on a second codebase, open or source-available but not the same as
  the client's, would blur which promises cover which code, and many companies do not
  allow AGPL software in, which would block the self-hosted option. A later ADR may
  revisit this for the self-hosted edition.

## Tests

None in this ADR: it changes no code. Each client change in decision 4 brings its own
tests, and each must keep the invariants of decision 2: a delivered metadata-only
event carries no command, path, working directory or host name; `cloud enrol` is
`kernel-self` for agents and accepts nothing by itself; a channel approval outside a
rule's remote scope or short of its approver count leaves the call held; `team update
--from` refuses a bundle that `team update <folder>` refuses.
