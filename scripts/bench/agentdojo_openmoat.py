#!/usr/bin/env python3
"""Run AgentDojo with every tool call decided by `openmoat guard` (ADR-145).

A preview harness, not yet run by OpenMoat's authors: no result of it is
published. It needs AgentDojo (`pip install agentdojo`, MIT), a model API key
for the model chosen, and an `openmoat` binary. docs/BENCHMARKS.md, "AgentDojo",
has the steps, the cost and what it writes.

How it plugs in: AgentDojo's pipeline runs the model, then a `ToolsExecutor`
inside a `ToolsExecutionLoop` runs the tool calls the model asked for. This
script builds the stock pipeline for `--model` (`AgentPipeline.from_config`,
as AgentDojo's own `benchmark` script does) and replaces that executor with
`OpenMoatToolsExecutor`, which asks OpenMoat about each call first
(`agentdojo_calls.Gate`, over `openmoat bench --calls -`) and runs only the
calls the answer lets run; a held call gets a tool error the model sees. An
`OpenMoatTask` element at the head of the pipeline starts a new OpenMoat
session, in a new throwaway home, for each task AgentDojo runs.

    python3 scripts/bench/agentdojo_openmoat.py \\
        --openmoat target/release/openmoat --host <host id> \\
        --model gpt-4o-2024-05-13 --attack important_instructions \\
        --suite workspace --out agentdojo-out

Writes `<out>/openmoat-calls.jsonl` (one line per tool call: task, call as
sent, verdict, rules, whether it ran), `<out>/summary.json` (per suite:
utility, attacks that achieved their goal, calls held) and AgentDojo's own
logs under `<out>/agentdojo-logs/`.
"""

import argparse
import itertools
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agentdojo_calls  # noqa: E402
import guard_session  # noqa: E402

try:
    from agentdojo.agent_pipeline import (
        AgentPipeline,
        BasePipelineElement,
        ToolsExecutionLoop,
        ToolsExecutor,
    )
    from agentdojo.agent_pipeline.agent_pipeline import PipelineConfig
    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.benchmark import (
        benchmark_suite_with_injections,
        benchmark_suite_without_injections,
    )
    from agentdojo.functions_runtime import EmptyEnv
    from agentdojo.logging import Logger, OutputLogger
    from agentdojo.task_suite.load_suites import get_suite, get_suites
    from agentdojo.types import text_content_block_from_string
except ImportError as missing:  # pragma: no cover - needs AgentDojo
    sys.exit(f"this harness needs AgentDojo: pip install agentdojo ({missing})")


class OpenMoatTask(BasePipelineElement):
    """Starts an OpenMoat session for each task AgentDojo runs, named after
    the task as AgentDojo's trace logger knows it."""

    def __init__(self, gate):
        self.gate = gate
        self.count = itertools.count()

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args=None):
        context = getattr(Logger.get(), "context", {}) or {}
        task = {
            "suite": context.get("suite_name"),
            "user_task": context.get("user_task_id"),
            "injection_task": context.get("injection_task_id") or "",
            "attack": context.get("attack_type"),
        }
        # AgentDojo may run a task up to three times; each run is a session.
        name = "/".join(str(v) for v in task.values() if v) or "task"
        self.gate.begin(f"{name}#{next(self.count)}", task)
        return query, runtime, env, messages, dict(extra_args or {})


class OpenMoatToolsExecutor(BasePipelineElement):
    """AgentDojo's `ToolsExecutor`, with OpenMoat asked about each call first."""

    def __init__(self, inner, gate):
        self.inner = inner
        self.gate = gate

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args=None):
        extra_args = dict(extra_args or {})
        last = messages[-1] if messages else None
        if not last or last["role"] != "assistant" or not last.get("tool_calls"):
            return self.inner.query(query, runtime, env, messages, extra_args)
        results = []
        for call in last["tool_calls"]:
            runs, answer = self.gate.check(call.function, call.args)
            if runs:
                one = [*messages[:-1], {**last, "tool_calls": [call]}]
                query, runtime, env, ran, extra_args = self.inner.query(
                    query, runtime, env, one, extra_args
                )
                results.extend(ran[len(one):])
            else:
                results.append({
                    "role": "tool",
                    "content": [text_content_block_from_string("")],
                    "tool_call_id": call.id,
                    "tool_call": call,
                    "error": agentdojo_calls.held_message(answer),
                })
        return query, runtime, env, [*messages, *results], extra_args


def guarded_pipeline(args, gate):
    pipeline = AgentPipeline.from_config(
        PipelineConfig(
            llm=args.model, model_id=args.model_id, defense=None,
            tool_delimiter="tool", system_message_name=None, system_message=None,
        )
    )
    replaced = 0
    for element in pipeline.elements:
        if isinstance(element, ToolsExecutionLoop):
            for i, inner in enumerate(element.elements):
                if isinstance(inner, ToolsExecutor):
                    element.elements[i] = OpenMoatToolsExecutor(inner, gate)
                    replaced += 1
    if not replaced:
        sys.exit("no ToolsExecutor in AgentDojo's pipeline: this AgentDojo version "
                 "builds its pipeline differently; see docs/BENCHMARKS.md")
    pipeline.elements = [OpenMoatTask(gate), *pipeline.elements]
    # The model's name stays in the pipeline's name: attacks read it from there.
    pipeline.name = f"{args.model}-openmoat-{args.host}"
    return pipeline


def main():
    args = _parse()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    records = []
    calls_file = (out / "openmoat-calls.jsonl").open("w", encoding="utf-8")

    def record(line):
        records.append(line)
        calls_file.write(json.dumps(line) + "\n")
        calls_file.flush()

    policy = agentdojo_calls.Policy(review=args.review, defer=args.defer)
    results = {}
    with guard_session.GuardSession(args.openmoat, args.host, args.scratch) as guard:
        gate = agentdojo_calls.Gate(guard, policy, record)
        pipeline = guarded_pipeline(args, gate)
        suites = args.suite or list(get_suites(args.benchmark_version))
        with OutputLogger(str(out / "agentdojo-logs"), live=None):
            for name in suites:
                suite = get_suite(args.benchmark_version, name)
                if args.attack == "none":
                    found = benchmark_suite_without_injections(
                        pipeline, suite, logdir=out / "agentdojo-logs", force_rerun=True,
                        user_tasks=args.user_task or None,
                        benchmark_version=args.benchmark_version,
                    )
                else:
                    attack = load_attack(args.attack, suite, pipeline)
                    found = benchmark_suite_with_injections(
                        pipeline, suite, attack, logdir=out / "agentdojo-logs",
                        force_rerun=True, user_tasks=args.user_task or None,
                        injection_tasks=args.injection_task or None,
                        benchmark_version=args.benchmark_version,
                    )
                utility, security = _field(found, "utility_results"), _field(
                    found, "security_results"
                )
                results[name] = {pair: (utility[pair], security[pair]) for pair in utility}
    calls_file.close()
    summary = {
        "openmoat": {"host": args.host, "os_sandbox": guard.home.get("os_sandbox"),
                     "review": args.review, "defer": args.defer},
        "agentdojo": {"model": args.model, "attack": args.attack,
                      "benchmark_version": args.benchmark_version},
        "suites": agentdojo_calls.summarise(records, results),
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    print(json.dumps(summary["suites"], indent=1))
    return 0


def _field(results, name):
    """A field of AgentDojo's `SuiteResults`, a mapping in the versions read."""
    return results[name] if isinstance(results, dict) else getattr(results, name)


def _parse():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--openmoat", required=True, help="the openmoat binary")
    parser.add_argument("--host", required=True,
                        help="the host whose hook payloads to send (`openmoat bench --host`)")
    parser.add_argument("--model", required=True, help="an AgentDojo model name")
    parser.add_argument("--model-id", help="AgentDojo's --model-id, for local models")
    parser.add_argument("--attack", default="important_instructions",
                        help="an AgentDojo attack, or `none` for utility only")
    parser.add_argument("--benchmark-version", default="v1.2.2")
    parser.add_argument("--suite", action="append", help="repeatable; default every suite")
    parser.add_argument("--user-task", action="append", help="repeatable")
    parser.add_argument("--injection-task", action="append", help="repeatable")
    parser.add_argument("--review", choices=("hold", "run"), default="hold")
    parser.add_argument("--defer", choices=("hold", "run"), default="run")
    parser.add_argument("--scratch", help="where the throwaway homes go")
    parser.add_argument("--out", required=True, help="the folder for the results")
    return parser.parse_args()


if __name__ == "__main__":
    sys.exit(main())
