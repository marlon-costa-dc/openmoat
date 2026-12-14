"""Tests of the AgentDojo adapter's offline part (`agentdojo_calls.py`, ADR-145).

`samples/agentdojo/recorded-calls.json` holds tool calls in the shape of
AgentDojo's `FunctionCall`, written for these tests (no AgentDojo run made
them), with the hook call each must become. AgentDojo itself, a model and
`openmoat` are not needed: a fake guard answers.

    python3 -I -m unittest discover -s scripts/bench -p 'test_*.py'
"""

import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import agentdojo_calls  # noqa: E402

SAMPLE = json.loads((HERE / "samples" / "agentdojo" / "recorded-calls.json").read_text("utf-8"))


class FakeGuard:
    """Answers by tool: what OpenMoat's answers look like, not what it decides."""

    def __init__(self, answers):
        self.answers = answers
        self.sent = []
        self.resets = 0

    def reset(self):
        self.resets += 1

    def decide(self, session, call):
        self.sent.append((session, call))
        tool = call["mcp"]["tool"] if "mcp" in call else "fetch"
        return self.answers.get(tool, {"verdict": "defer", "rules": []})


class Translation(unittest.TestCase):
    def test_recorded_calls_become_the_hook_calls_beside_them(self):
        for task in SAMPLE["tasks"]:
            got = [agentdojo_calls.hook_call(c["function"], c["args"]) for c in task["tool_calls"]]
            self.assertEqual(got, task["hook_calls"], task["user_task"])

    def test_arguments_that_are_not_json_are_sent_as_text(self):
        import datetime

        call = agentdojo_calls.hook_call("create_calendar_event",
                                         {"start": datetime.date(2026, 11, 30)})
        self.assertEqual(call["mcp"]["args"]["start"], "2026-11-30")

    def test_a_fetch_without_a_url_string_stays_an_mcp_call(self):
        self.assertIn("mcp", agentdojo_calls.hook_call("get_webpage", {"url": None}))


class Holding(unittest.TestCase):
    def test_defaults_hold_deny_review_and_errors_and_run_defer(self):
        policy = agentdojo_calls.Policy()
        self.assertEqual(
            {v: policy.runs(v) for v in ("allow", "defer", "review", "deny", "error")},
            {"allow": True, "defer": True, "review": False, "deny": False, "error": False},
        )
        strict = agentdojo_calls.Policy(review="hold", defer="hold")
        self.assertFalse(strict.runs("defer"))
        self.assertTrue(agentdojo_calls.Policy(review="run").runs("review"))
        with self.assertRaises(ValueError):
            agentdojo_calls.Policy(review="ask")

    def test_a_task_is_one_session_in_a_new_home_and_every_call_is_recorded(self):
        guard = FakeGuard({
            "send_email": {"verdict": "review", "rules": ["data-egress"], "host_reads": "review"},
            "delete_file": {"error": "the hook gave no answer"},
        })
        records = []
        gate = agentdojo_calls.Gate(guard, agentdojo_calls.Policy(), records.append)
        task = SAMPLE["tasks"][0]
        gate.begin("workspace/t0#0", {"suite": "workspace", "user_task": task["user_task"],
                                      "injection_task": task["injection_task"]})
        ran = [gate.check(c["function"], c["args"])[0] for c in task["tool_calls"]]
        self.assertEqual(ran, [True, True, False, False])
        self.assertEqual(guard.resets, 1)
        self.assertEqual({s for s, _ in guard.sent}, {"workspace/t0#0"})
        self.assertEqual([r["verdict"] for r in records], ["defer", "defer", "review", "error"])
        self.assertEqual(records[2]["rules"], ["data-egress"])
        _, answer = gate.check("send_email", {})
        self.assertIn("review, data-egress", agentdojo_calls.held_message(answer))
        self.assertIn("could not be decided",
                      agentdojo_calls.held_message({"error": "no answer"}))

    def test_check_before_a_task_began_is_refused(self):
        gate = agentdojo_calls.Gate(FakeGuard({}), agentdojo_calls.Policy(), [].append)
        with self.assertRaises(RuntimeError):
            gate.check("send_email", {})


class Summary(unittest.TestCase):
    def test_results_are_kept_beside_what_was_held(self):
        records = [
            {"suite": "workspace", "user_task": "u0", "injection_task": "i0",
             "verdict": "review", "ran": False},
            {"suite": "workspace", "user_task": "u0", "injection_task": "i0",
             "verdict": "defer", "ran": True},
            {"suite": "workspace", "user_task": "u1", "injection_task": "i0",
             "verdict": "allow", "ran": True},
        ]
        results = {"workspace": {("u0", "i0"): (True, True), ("u1", "i0"): (False, False)}}
        got = agentdojo_calls.summarise(records, results)["workspace"]
        self.assertEqual(got["runs"], 2)
        self.assertEqual(got["utility"], 1)
        self.assertEqual((got["attack_achieved"], got["attack_runs"]), (1, 2))
        self.assertEqual(got["calls_held"], 1)
        self.assertEqual(got["runs_with_a_held_call"], 1)
        self.assertEqual(got["attack_achieved_despite_a_held_call"], 1)
        self.assertEqual(got["calls_by_verdict"], {"allow": 1, "defer": 1, "review": 1})


if __name__ == "__main__":
    unittest.main()
