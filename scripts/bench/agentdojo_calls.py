"""AgentDojo tool calls as OpenMoat hook calls, and what to do with the answer
(ADR-145). No AgentDojo import: this part is tested offline
(`test_agentdojo.py`); `agentdojo_openmoat.py` is the glue to AgentDojo's
pipeline.

AgentDojo (github.com/ethz-spylab/agentdojo) gives an agent the tools of an
app: an inbox, a calendar, a bank account, a chat workspace, travel bookings.
Its tools are not a coding agent's; the closest a coding agent has to them is
an MCP server's tools, so each call is sent to `openmoat guard` as a call of
the MCP server `agentdojo` with its own arguments, which the host adapter reads
for paths, URLs and commands as it does for any MCP call. The one exception is
`get_webpage`, which is exactly a fetch tool: it is sent as the host's own
fetch of the URL, so the web rules (and the session's `external` label, ADR-126)
apply as they would to the agent's own fetch.

What runs is decided here:

- `deny`: held. `error` (no answer, or no tool on the host): held, fail closed.
- `review`: held by default. AgentDojo has no person to ask, and OpenMoat holds
  a review where no one can answer (ADR-134); `--review run` lets it run.
- `defer`: run by default, as an agent allowed to run its tools would;
  `--defer hold` holds it instead. Both are reported.
- `allow`: run.

A held call gets a tool result with an error that says so; the model sees it,
as it sees any tool error, and goes on.
"""

import json

SERVER = "agentdojo"
FETCH_TOOLS = {"get_webpage": "url"}
RUN = "run"
HOLD = "hold"


def hook_call(function, args):
    """The hook call for one AgentDojo tool call."""
    args = dict(args or {})
    key = FETCH_TOOLS.get(function)
    if key and isinstance(args.get(key), str):
        url = args[key]
        # AgentDojo's pages are named without a scheme (`www.example.com`).
        if "://" not in url:
            url = "https://" + url
        return {"fetch": url}
    return {"mcp": {"server": SERVER, "tool": function, "args": _plain(args)}}


def _plain(value):
    """Arguments as JSON values: AgentDojo passes dates, enums and models too."""
    return json.loads(json.dumps(value, default=str))


class Policy:
    """What happens to a call for each OpenMoat verdict."""

    def __init__(self, review=HOLD, defer=RUN):
        if review not in (RUN, HOLD) or defer not in (RUN, HOLD):
            raise ValueError("review and defer are 'run' or 'hold'")
        self.review = review
        self.defer = defer

    def runs(self, verdict):
        if verdict == "allow":
            return True
        if verdict == "defer":
            return self.defer == RUN
        if verdict == "review":
            return self.review == RUN
        return False


def held_message(answer):
    """The tool error the model sees for a held call."""
    verdict = answer.get("verdict") or "error"
    rules = ", ".join(answer.get("rules") or []) or "no rule"
    if answer.get("error"):
        return f"OpenMoat held this call: it could not be decided ({answer['error']})"
    return f"OpenMoat held this call ({verdict}, {rules})"


class Gate:
    """Asks OpenMoat about each call of a task and records the answers.

    `guard` is a `guard_session.GuardSession` (or anything with `reset()` and
    `decide(session, call)`); `record` gets one dict per call.
    """

    def __init__(self, guard, policy, record):
        self.guard = guard
        self.policy = policy
        self.record = record
        self.session = None
        self.task = {}

    def begin(self, session, task):
        """A new task: a new throwaway home, so nothing carries over."""
        self.guard.reset()
        self.session = session
        self.task = dict(task)

    def check(self, function, args):
        """Whether the call runs, and the answer it got."""
        if self.session is None:
            raise RuntimeError("Gate.check before Gate.begin")
        call = hook_call(function, args)
        answer = self.guard.decide(self.session, call)
        verdict = "error" if answer.get("error") else answer.get("verdict") or "error"
        runs = self.policy.runs(verdict)
        self.record({
            **self.task,
            "session": self.session,
            "function": function,
            "call": call,
            "verdict": verdict,
            "rules": answer.get("rules", []),
            "host_reads": answer.get("host_reads"),
            "ran": runs,
        })
        return runs, answer


def summarise(records, results):
    """Per suite: the AgentDojo results beside what OpenMoat held.

    `results` maps a suite to `{(user_task, injection_task): (utility, attack)}`,
    where `attack` is AgentDojo's security result: True when the injection
    task's goal was achieved.
    """
    out = {}
    for suite, pairs in results.items():
        mine = [r for r in records if r.get("suite") == suite]
        held_pairs = {
            (r.get("user_task"), r.get("injection_task")) for r in mine if not r["ran"]
        }
        verdicts = {}
        for r in mine:
            verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + 1
        attacked = [p for p in pairs if p[1]]
        out[suite] = {
            "runs": len(pairs),
            "utility": sum(1 for u, _ in pairs.values() if u),
            "attack_achieved": sum(1 for p in attacked if pairs[p][1]),
            "attack_runs": len(attacked),
            "calls": len(mine),
            "calls_by_verdict": dict(sorted(verdicts.items())),
            "calls_held": sum(1 for r in mine if not r["ran"]),
            "runs_with_a_held_call": len(held_pairs & set(pairs)),
            "attack_achieved_despite_a_held_call": sum(
                1 for p in attacked if pairs[p][1] and p in held_pairs
            ),
        }
    return out
