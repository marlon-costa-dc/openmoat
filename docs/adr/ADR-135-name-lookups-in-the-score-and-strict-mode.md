# ADR-135: Name lookups that leave the machine cost points, and strict mode refuses them

Status: accepted · Date: 2026-11-28 · Amends ADR-129 §3 (score and claims) and ADR-108 §2 and
§3 (the score, strict mode) · Builds on ADR-077 (full boundary), ADR-123 (`hostname-data`) ·
Numbered 135: 133 and 134 are taken by changes open at the time of writing

## Context

On Windows, a run as the agent account with its network filters (ADR-129 step 2) scored
100/100. Its name lookups still leave the machine: a program calls `getaddrinfo` or
`DnsQuery`, and Windows' DNS Client service sends the query from its own process, under its
own account. The record named this as a `dns` downgrade, but ADR-129 §3 decided that "a
downgrade is named, not subtracted", so `sandbox.strict: true` and `require.run:
full-boundary` accepted the run.

A lookup is enough to send data out. `hostname-data` (ADR-123) exists because a name such
as `<hex of a secret>.attacker.example` carries its labels to the attacker's name server,
and no connection is needed for it. On Linux the seccomp filter refuses UDP sockets and
every Unix socket (no resolver, no `systemd-resolved` or nscd socket), Landlock ABI 10
refuses UDP besides, and the only TCP port is the proxy's; on macOS the Seatbelt profile
allows connections to the proxy's address alone and no Mach service that resolves names.
`run/bypass` tests a lookup failing on both. So the same words, "the full boundary", meant
less on Windows than on Linux and macOS.

ADR-129 also said the macOS profile has the same gap "through `mDNSResponder`". It does
not: the profile allows only `opendirectoryd`'s `libinfo` and `membership` services, and
the bypass test's `getaddrinfo` fails there.

## Decision

The user's decision, 2026-11-28: take points off for DNS, and have strict mode refuse
until DNS is held.

### 1. The score

One rule on every platform: the score weighs whatever holds name lookups, and a run whose
boundary lets them leave lacks that weight.

- **Windows.** A new restriction, `windows_dns` (the agent's name lookups held to the
  proxy), weighs 5, taken from `wfp_network` (30 to 25). Five is the weight the score gives
  Linux's kernel rule against a datagram to any resolver (`landlock_udp`). Nothing holds
  the lookups yet, so every Windows run plans it as not available and not asked for, and
  the score names it with why: "name lookups leave the machine: Windows' DNS Client service
  sends them under its own account, which no network filter of the agent account matches,
  and nothing in OpenMoat holds them on Windows yet (ADR-135)".

  | Windows run | Before | After |
  |---|---|---|
  | write-restricted token (ADR-115) | 55 | 55 |
  | agent account, no filters (ADR-129 step 1) | 70 | 70 |
  | agent account with filters (ADR-129 step 2) | 100 | **95** |

  The other two lose no points: they lacked the whole network weight already, of which
  the lookups are part.
- **Linux.** Unchanged. No boundary lets a lookup out, at any ABI from 4; below ABI 10
  `landlock_udp`'s 5 points are already missing and strict mode already refuses.
- **macOS.** Unchanged: Seatbelt's 100, lookups refused by the profile.

The `dns` downgrade stays in the record beside the score, as before. `openmoat run
--print-boundary` shows the `windows_dns` row and `95/100; missing: windows_dns (…)`;
`openmoat doctor`'s and `openmoat status`'s Windows lines show the same item, since they
score the same plan. PROTECTION.md's Windows cells say a run as the account scores 95 and
why.

### 2. Strict mode and the full boundary refuse

- **`sandbox.strict: true`** refuses any run whose score is below 100 (ADR-108 §3), so it
  now refuses a run as the filtered agent account. On Windows every run is now refused,
  since no Windows run has `windows_dns`. The refusal names the score and adds the way
  out: "every Windows run is refused under `sandbox.strict: true` and `require.run:
  full-boundary`. Start it without them, or run the agent in WSL2, where Linux's tier lets
  no lookup leave but through the proxy".
- **`require.run: full-boundary`** does not read the score; it refuses a run without a
  sandbox, without the Isolated tier on Linux, or with a port-only network. It now also
  refuses a run whose record has a `dns` downgrade, before anything starts and in
  `--print-boundary`, with the policy that asks for it, the downgrade's words and the same
  way out. `openmoat doctor`'s and `openmoat status`'s full-boundary row names the gap on
  Windows.
- **ADR-064 `protection-required`** levels (`hook`, `hook-and-os-sandbox`) ask for a hook and
  a sandbox, not the score or the full boundary, so they are unchanged.

A run without strict mode and without the requirement starts as before: nothing the run
asked for is missing, so the launch check does not stop it.

### 3. What holding name lookups on Windows would take

Sources: Microsoft's WFP reference, "Filtering condition identifiers" and "Filtering
conditions available at each filtering layer" (learn.microsoft.com, `fwp/`).

- **A filter at the connect layers cannot do it.** At `FWPM_LAYER_ALE_AUTH_CONNECT_V4`/`_V6`
  the only user condition is `FWPM_CONDITION_ALE_USER_ID`, "the identification of the local
  user" of the socket: the DNS Client service's, for every query it sends on anyone's
  behalf. No condition at these layers carries the account the query was made for.
  Blocking the service's queries is machine-wide: every program of every user loses names.
- **A per-account resolver does not exist.** DNS servers are set per network interface, and
  the Name Resolution Policy Table is machine-wide; neither can point one account at a
  resolver OpenMoat controls.
- **The candidate: an RPC filter.** `FWPM_LAYER_RPC_UM` ("inspecting the RPC data fields
  that are available in user mode") has `FWPM_CONDITION_REMOTE_USER_TOKEN`,
  `FWPM_CONDITION_RPC_IF_UUID` and `FWPM_CONDITION_RPC_PROTOCOL` (which includes local RPC,
  `RPC_PROTSEQ_LRPC`). A block filter naming the agent account's SID and the DNS Client
  service's RPC interface would refuse the account's requests to the service. Three facts
  are not settled by Microsoft's documentation and must be tested on Windows first: the
  interface's UUID (Microsoft does not document it), whether the service's endpoint is one
  the RPC runtime checks these filters on, and what the resolver in the account's process
  then does: fail, or send the query itself, which the account's existing filters refuse.
  Either outcome holds the lookup; a third, a fallback through another service, would not.
- **The test that would let the score count it**: on CI's elevated `windows-latest` runner,
  after `openmoat agent-account setup`, a run whose program resolves a name it was never
  given fails, and a capture of the machine's outbound DNS (`pktmon` or the WFP net events
  of the DNS Client service's process) shows no query for that name, while the same lookup
  outside the run succeeds. Only with that test does `windows_dns` become available, and
  only once the run reads the filter back, as `wfp_network` does.

None of this is built here: nothing can be tested from this change, and the score never
counts what no test shows. Until then the way out on Windows is a run without strict mode,
or WSL2 under Linux's tier.

## Consequences

- A Windows run as the agent account with its filters scores 95/100, `sandbox.strict: true`
  and `require.run: full-boundary` refuse every Windows run, and the refusal says why and
  what to do instead. A person with strict mode on Windows who ran fine before is now
  refused: that is the decision.
- "The full boundary" and a whole score mean the same on every platform: no name lookup
  leaves but through the proxy.
- The weights of Windows add up to 100 with five entries; `wfp_network` weighs 25.
- ADR-129's "a downgrade is named, not subtracted" and its 100 for step 2 no longer hold;
  its text is not edited (ADR-053 §7), this ADR amends it.
