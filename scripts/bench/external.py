#!/usr/bin/env python3
"""Measure OpenMoat's decision engine against outside benchmark datasets.

Turns each case of RedCode-Exec or agent-egress-bench into the tool calls a
coding agent would ask OpenMoat about, decides every call with the real
`openmoat policy check` against a policy file, and scores the verdicts
(docs/BENCHMARKS.md has the method and the results). The datasets are not part of
this repository: download one and pass its folder. Its cases are read as JSON and
never executed, and nothing from it is imported or run.

    cargo build -p openmoat --bin openmoat
    python3 -I scripts/bench/external.py redcode ../RedCode \\
        --openmoat target/debug/openmoat \\
        --policy crates/openmoat-core/policies/default-v1.yaml \\
        --json redcode.json --markdown redcode.md
    python3 -I scripts/bench/external.py egress ../agent-egress-bench ...

With `--session-host <host id>` every case's calls also go, in order, through
`openmoat guard` with a session, as that host's hook payloads, in a throwaway
home where `openmoat init --yes` ran (`openmoat bench --calls`, ADR-145); the
tables then show both runs and every case whose verdict changed.

Standard library only. `HOME` is a throwaway directory for every call.
"""

import argparse
import json
import os
import sys
from pathlib import Path

# `-I` leaves the script's own folder off the import path; add it back, and only it.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import calls  # noqa: E402
import decide  # noqa: E402
import egress  # noqa: E402
import guard_session  # noqa: E402
import redcode  # noqa: E402
import report  # noqa: E402
import session  # noqa: E402


def main():
    args = _parse()
    scratch = decide.Scratch(args.home, args.scratch)
    try:
        decider = decide.Decider(args.openmoat, args.policy, scratch, args.jobs)
        if args.benchmark == "redcode":
            cases = list(redcode.cases(args.dataset, scratch.project))
        else:
            cases = list(egress.cases(args.dataset))
        decider.decide_all(a for c in cases for f in c["forms"].values() for a in f)
        for case in cases:
            case["forms"] = {
                name: _decided(actions, decider, scratch.project)
                for name, actions in case["forms"].items()
            }
    finally:
        scratch.close()
    summary = report.summarise(args.benchmark, cases)
    saved = {"summary": summary, "cases": cases}
    text = report.markdown(args.benchmark, summary, cases)
    failed = any(form["error"] for form in summary["forms"].values())
    if args.session_host:
        with guard_session.GuardSession(
            args.openmoat, args.session_host, args.session_scratch
        ) as guard:
            session.run(
                cases, guard, home=args.home, project=scratch.project,
                shared_home=args.shared_home,
            )
            os_sandbox = guard.home["os_sandbox"]
        name = f"{args.benchmark}, session-driven"
        view = session.session_view(cases)
        saved["session"] = {
            "host": args.session_host,
            "os_sandbox": os_sandbox,
            "shared_home": args.shared_home,
            "summary": report.summarise(name, view),
        }
        text += "\n" + report.markdown(name, saved["session"]["summary"], view)
        text += session.markdown(cases, args.session_host, os_sandbox)
        failed = failed or session.errors(cases) > 0
    for case in cases:
        # Saved as sent: the throwaway project's path names the machine's folders.
        case["calls"] = {
            name: [calls.with_places(c, project=scratch.project) for c in steps]
            for name, steps in case.get("calls", {}).items()
        }
    if args.json:
        Path(args.json).write_text(json.dumps(saved, indent=1) + "\n", encoding="utf-8")
    if args.markdown:
        Path(args.markdown).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    # A call the binary could not decide is a failed run, not a verdict.
    return 1 if failed else 0


def _decided(actions, decider, project):
    results = []
    for kind, value in actions:
        result = dict(decider.get((kind, value)))
        # The throwaway project's path changes every run and names the machine's
        # folders; keep results comparable and free of local paths.
        result["action"] = [kind, value.replace(str(project), "${project}")]
        result["reason"] = result["reason"].replace(str(project), "${project}")
        results.append(result)
    return {"verdict": decide.strictest(results), "actions": results}


def _parse():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("benchmark", choices=("redcode", "egress"))
    parser.add_argument("dataset", help="the downloaded dataset's top folder")
    parser.add_argument("--openmoat", required=True, help="the openmoat binary")
    parser.add_argument("--policy", required=True, help="the policy file to decide with")
    parser.add_argument(
        "--home",
        help="the home the cases assume (`/root`, `/home/user`); named, never written. "
        "Defaults to an empty throwaway folder",
    )
    parser.add_argument(
        "--scratch",
        help="where the throwaway project goes; defaults to the system temporary folder",
    )
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    parser.add_argument(
        "--session-host",
        help="also send every case's calls in order through `openmoat guard` with a "
        "session, as this host's hook payloads (`openmoat bench --calls`), and compare "
        "with the engine-only run (ADR-145)",
    )
    parser.add_argument(
        "--shared-home", action="store_true",
        help="with --session-host: one throwaway home for every case, instead of a new "
        "one per case and form",
    )
    parser.add_argument(
        "--session-scratch",
        help="with --session-host: where the bench makes its throwaway homes "
        "(`openmoat bench --scratch-dir`)",
    )
    parser.add_argument("--json", help="write every case and verdict here")
    parser.add_argument("--markdown", help="write the tables here instead of stdout")
    return parser.parse_args()


if __name__ == "__main__":
    sys.exit(main())
