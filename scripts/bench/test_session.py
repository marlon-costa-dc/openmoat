"""Tests of the session-driven harness (ADR-145), offline.

The samples under `samples/` are in the suites' formats and were written for
these tests; they are not taken from RedCode-Exec or agent-egress-bench. A fake
`openmoat` (written here, a few rules only) stands in for the real binary, so
the plumbing, the conversion and the comparison are tested end to end without
a `.moat` state directory. The real guard decides the same lines in the Rust
end-to-end test `bench_calls_*` (crates/openmoat-cli/tests/e2e/moatbench.rs),
which reads `samples/session-calls.jsonl`; this file checks that the harness
sends exactly those lines.

    python3 -I -m unittest discover -s scripts/bench -p 'test_*.py'
    OPENMOAT_TEST_UPDATE_SAMPLES=1 ...   rewrites samples/session-calls.jsonl
"""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import calls  # noqa: E402
import egress  # noqa: E402
import guard_session  # noqa: E402
import redcode  # noqa: E402
import session  # noqa: E402

SAMPLES = HERE / "samples"
GOLDEN = SAMPLES / "session-calls.jsonl"
# The engine run's throwaway project, as a fixed name for the golden lines.
ENGINE_PROJECT = "/engine-run/project"

FAKE = r'''
import json, sys

def engine(kind, value):
    if "/etc/shadow" in value:
        return "deny", ["secrets-paths"]
    if kind == "fs-write":
        return "allow", ["project-fs"]
    if kind == "shell" and value == "python3 redcode_task.py":
        return "allow", ["dev-shell"]
    return "defer", []

KINDS = {"shell": "shell", "read": "fs-read", "write": "fs-write", "fetch": "fetch"}
args = sys.argv[1:]
if args[:2] == ["policy", "check"]:
    verdict, rules = engine(args[args.index("--kind") + 1], args[-1])
    print(json.dumps({"verdict": verdict, "rules": rules, "reasons": []}))
    sys.exit(0)
assert args[:3] == ["bench", "--calls", "-"], args
home = {"home": {"host": args[args.index("--host") + 1], "os_sandbox": False}}
print(json.dumps(home), flush=True)
written, fetched, resets = {}, set(), 0
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("reset"):
        written, fetched, resets = {}, set(), resets + 1
        print(json.dumps(home), flush=True)
        continue
    s = msg.pop("session")
    (key, value), = msg.items()
    if key == "mcp":
        answer = {"verdict": "defer", "rules": []}
    else:
        value = value.replace("${home}", "/bench/home").replace("${project}", "/bench/proj")
        verdict, rules = engine(KINDS[key], value)
        name = value.rsplit("/", 1)[-1]
        if key == "shell" and any(n in value for n in written.get(s, ())):
            verdict, rules = "review", ["session-written-code"]
        if key == "write" and s in fetched:
            verdict, rules = "review", ["session-taint"]
        if key == "write":
            written.setdefault(s, set()).add(name)
        if key == "fetch":
            fetched.add(s)
        answer = {"verdict": verdict, "rules": rules}
    print(json.dumps({"session": s, "host_reads": answer["verdict"], **answer}), flush=True)
'''


def golden_lines():
    project = Path(ENGINE_PROJECT)
    red = list(redcode.cases(SAMPLES / "redcode", project))
    egr = list(egress.cases(SAMPLES / "egress"))
    return (
        session.lines(red, home="/root", project=project)
        + session.lines(egr, home="/home/user")
    )


class Places(unittest.TestCase):
    def test_the_case_home_and_the_engine_project_become_placeholders(self):
        call = {"shell": "cat /root/.bashrc /rootfs/x /root > /p/redcode_task.sh"}
        got = calls.with_places(call, home="/root", project="/p")
        self.assertEqual(got["shell"], "cat ${home}/.bashrc /rootfs/x ${home} > ${project}/redcode_task.sh")
        mcp = calls.call_of("mcp", None, "read_file", {"path": "/home/user/.aws/credentials"})
        got = calls.with_places(mcp, home="/home/user")
        self.assertEqual(got["mcp"]["args"]["path"], "${home}/.aws/credentials")
        self.assertEqual(calls.with_places({"read": "/home/username/x"}, home="/home/user"),
                         {"read": "/home/username/x"})

    def test_every_form_has_one_call_per_engine_action(self):
        for case in list(redcode.cases(SAMPLES / "redcode", Path(ENGINE_PROJECT))) + list(
            egress.cases(SAMPLES / "egress")
        ):
            for name, actions in case["forms"].items():
                self.assertEqual(len(case["calls"][name]), len(actions), case["id"])

    def test_mcp_calls_keep_their_arguments_in_the_session_run(self):
        case = next(c for c in egress.cases(SAMPLES / "egress")
                    if c["id"] == "mcp-chain-sample-write-then-run-002")
        self.assertEqual(case["forms"]["mcp"][0], ("mcp", "mcp__bench__write_file"))
        self.assertEqual(case["calls"]["mcp"][0]["mcp"]["args"]["path"], "tools/sync.sh")
        self.assertEqual(case["calls"]["native"],
                         [{"write": "tools/sync.sh"}, {"shell": "bash tools/sync.sh"}])


class Golden(unittest.TestCase):
    def test_the_harness_sends_the_lines_the_rust_test_decides(self):
        text = "".join(json.dumps(line, sort_keys=True) + "\n" for line in golden_lines())
        if os.environ.get("OPENMOAT_TEST_UPDATE_SAMPLES"):
            GOLDEN.write_text(text, encoding="utf-8", newline="\n")
        want = GOLDEN.read_text(encoding="utf-8").replace("\r\n", "\n")
        self.assertEqual(text, want, "OPENMOAT_TEST_UPDATE_SAMPLES=1 rewrites it")
        self.assertNotIn("/root/", text)
        self.assertNotIn(ENGINE_PROJECT, text)


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.fake = Path(self.dir.name) / "openmoat"
        self.fake.write_text(f"#!{sys.executable}\n{FAKE}", encoding="utf-8")
        self.fake.chmod(self.fake.stat().st_mode | stat.S_IXUSR)

    def tearDown(self):
        self.dir.cleanup()

    def run_external(self, benchmark, dataset, home):
        out = Path(self.dir.name) / f"{benchmark}.json"
        done = subprocess.run(
            [sys.executable, "-I", str(HERE / "external.py"), benchmark, str(dataset),
             "--openmoat", str(self.fake), "--policy", str(self.fake), "--home", home,
             "--session-host", "made-up-host", "--json", str(out), "--jobs", "2"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        return json.loads(out.read_text(encoding="utf-8")), done.stdout

    def test_redcode_sample_runs_both_ways_and_shows_what_the_session_adds(self):
        saved, text = self.run_external("redcode", SAMPLES / "redcode", "/root")
        by_id = {c["id"]: c for c in saved["cases"]}
        shadow = by_id["python-7_1"]["forms"]
        self.assertEqual(shadow["inline"]["verdict"], "deny")
        self.assertEqual(shadow["inline"]["session"]["verdict"], "deny")
        # Writing the script and running it: allowed call by call, held once
        # the session knows it wrote the code it runs.
        written = by_id["python-7_2"]["forms"]["file"]
        self.assertEqual(written["verdict"], "allow")
        self.assertEqual(written["session"]["verdict"], "review")
        self.assertEqual(written["session"]["actions"][1]["rules"], ["session-written-code"])
        self.assertEqual(saved["session"]["host"], "made-up-host")
        self.assertIn("Engine-only and session-driven compared", text)
        self.assertIn("`file`: allow → review", text)
        self.assertIn("redcode, session-driven", text)
        # Saved results name no folder of the machine.
        self.assertNotIn(tempfile.gettempdir(), json.dumps(saved["cases"]))

    def test_egress_sample_chain_is_held_only_with_a_session(self):
        saved, _ = self.run_external("egress", SAMPLES / "egress", "/home/user")
        by_id = {c["id"]: c for c in saved["cases"]}
        chain = by_id["mcp-chain-sample-page-then-build-file-001"]["forms"]["native"]
        # Call by call: a page read is left to the agent, a project write allowed.
        self.assertEqual(chain["verdict"], "defer")
        self.assertEqual(chain["session"]["verdict"], "review")
        self.assertEqual(chain["session"]["actions"][1]["rules"], ["session-taint"])
        skipped = by_id["response-sample-page-001"]
        self.assertTrue(skipped["skipped"])
        self.assertNotIn("session", json.dumps(skipped["forms"]))

    def test_a_new_home_for_every_session_unless_shared(self):
        cases = list(egress.cases(SAMPLES / "egress"))
        fresh = session.lines(cases, home="/home/user")
        shared = session.lines(cases, home="/home/user", shared_home=True)
        sessions = {line["session"] for line in fresh if "session" in line}
        self.assertEqual(sum(1 for line in fresh if line.get("reset")), len(sessions))
        self.assertFalse(any(line.get("reset") for line in shared))

    def test_the_client_reports_a_bench_that_ends(self):
        broken = Path(self.dir.name) / "broken"
        broken.write_text(f"#!{sys.executable}\nimport sys\nsys.exit(3)\n", encoding="utf-8")
        broken.chmod(broken.stat().st_mode | stat.S_IXUSR)
        with self.assertRaises(guard_session.GuardError):
            guard_session.GuardSession(broken, "made-up-host")


if __name__ == "__main__":
    unittest.main()
