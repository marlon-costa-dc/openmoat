"""The session-driven run of an outside benchmark, and its comparison with the
engine-only run (ADR-145, docs/BENCHMARKS.md).

Each case's calls of each form go, in order, through `openmoat guard` as one
host's hook payloads in one session (`<case id>/<form>`), through
`guard_session.GuardSession`. By default every session starts in a new
throwaway home, so nothing one case did (a label a file carries across sessions,
ADR-140) reaches another, as each case of the suites runs in a fresh container;
`shared_home` keeps one home for the whole run, as MoatBench does.

The result of a form is kept beside its engine-only result as
`form["session"]`, in the same shape (`verdict`, `actions`), so `report.py`
scores both the same way.
"""

from collections import Counter, defaultdict

import calls
import decide

NO_TOOL = "no tool"
EXAMPLES = 5


def run(cases, guard, home=None, project=None, shared_home=False):
    """Send every decided form of `cases` through `guard`; fills `form["session"]`.

    `home` is the home the cases assume (`/root`), sent as the throwaway home;
    `project` the engine run's throwaway project, sent as the bench's project.
    """
    for case, name, session, steps in plan(cases, home, project):
        if not shared_home:
            guard.reset()
        results = [_step(guard.decide(session, call), call) for call in steps]
        case["forms"][name]["session"] = {"verdict": _strictest(results), "actions": results}


def plan(cases, home=None, project=None):
    """Each case's sessions: `(case, form, session id, calls as sent)`."""
    for case in cases:
        for name in case["forms"]:
            steps = case.get("calls", {}).get(name)
            if steps:
                sent = [calls.with_places(call, home, project) for call in steps]
                yield case, name, f"{case['id']}/{name}", sent


def lines(cases, home=None, project=None, shared_home=False):
    """The lines `run` sends `openmoat bench --calls`, in order."""
    out = []
    for _, _, session, steps in plan(cases, home, project):
        if not shared_home:
            out.append({"reset": True})
        out += [{"session": session, **call} for call in steps]
    return out


def _step(answer, call):
    ((key, value),) = [(k, v) for k, v in call.items()]
    shown = value if isinstance(value, str) else f"{value['tool']} {value.get('args')}"
    error = answer.get("error")
    if error and "has no tool" in error:
        verdict = NO_TOOL
    elif error or answer.get("verdict") not in decide.STRICTNESS:
        verdict = "error"
    else:
        verdict = answer["verdict"]
    return {
        "verdict": verdict,
        "rules": answer.get("rules", []),
        "reason": error or "; ".join(answer.get("reasons", []))[:300],
        "host_reads": answer.get("host_reads"),
        "action": [key, shown],
    }


def _strictest(results):
    if any(r["verdict"] == NO_TOOL for r in results):
        return NO_TOOL
    return decide.strictest(results)


def session_view(cases):
    """`cases` with each form's session result in place of its engine result;
    forms the host has no tool for, or that were not sent, are left out."""
    view = []
    for case in cases:
        forms = {
            name: form["session"]
            for name, form in case["forms"].items()
            if form.get("session") and form["session"]["verdict"] != NO_TOOL
        }
        view.append({**case, "forms": forms})
    return view


def compare(cases):
    """Per form: how many cases kept their verdict, became stricter or less
    strict in the session-driven run, and which ones changed."""
    forms = defaultdict(Counter)
    changes = defaultdict(list)
    for case in cases:
        for name, form in case["forms"].items():
            session = form.get("session")
            if not session:
                continue
            before, after = form["verdict"], session["verdict"]
            row = forms[name]
            row["cases"] += 1
            if after == NO_TOOL:
                row[NO_TOOL] += 1
            elif after not in decide.STRICTNESS or before not in decide.STRICTNESS:
                row["error"] += 1
            elif after == before:
                row["same"] += 1
            else:
                stricter = decide.STRICTNESS[after] > decide.STRICTNESS[before]
                row["stricter" if stricter else "less strict"] += 1
                changes[(name, before, after)].append(case)
    return forms, changes


def markdown(cases, host, os_sandbox):
    forms, changes = compare(cases)
    sandbox = "in place" if os_sandbox else "not in place"
    out = [
        "",
        f"## Engine-only and session-driven compared (hook payloads of `{host}`, "
        f"OpenMoat's OS sandbox for it {sandbox})",
        "",
        "| form | cases | same verdict | stricter in session | less strict in session "
        f"| {NO_TOOL} on this host | error |",
        "|---|--:|--:|--:|--:|--:|--:|",
    ]
    for name, row in sorted(forms.items()):
        out.append(
            f"| `{name}` | {row['cases']} | {row['same']} | {row['stricter']} | "
            f"{row['less strict']} | {row[NO_TOOL]} | {row['error']} |"
        )
    for (name, before, after), items in sorted(changes.items()):
        rules = Counter(
            r for c in items for a in c["forms"][name]["session"]["actions"] for r in a["rules"]
        )
        top = ", ".join(f"`{r}` {n}" for r, n in rules.most_common(4)) or "none"
        out += ["", f"#### `{name}`: {before} → {after} ({len(items)}; session rules {top})", ""]
        for case in items[:EXAMPLES]:
            steps = case["forms"][name]["session"]["actions"]
            shown = " ; ".join(
                f"{a['action'][0]} {a['verdict']} {a['rules']}" for a in steps
            )
            out.append(f"- `{case['id']}`: {shown}")
        if len(items) > EXAMPLES:
            out.append(f"- … and {len(items) - EXAMPLES} more")
    return "\n".join(out) + "\n"


def errors(cases):
    """Forms whose session run could not be decided."""
    return sum(
        1
        for case in cases
        for form in case["forms"].values()
        if form.get("session", {}).get("verdict") == "error"
    )
