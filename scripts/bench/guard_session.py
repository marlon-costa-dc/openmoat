"""A client for `openmoat bench --calls -`: tool calls through `openmoat guard`
with a session, one at a time (ADR-145).

The bench makes a throwaway home, runs `openmoat init --yes` in it, and for each
call line sends the host's own hook payload to `openmoat guard --host <id>` with
the line's session id, then answers with the verdict the audit log recorded.
So the policy lock, session taint, file provenance and the session's writes all
take part, as they do for a real agent. Nothing a call names is executed.

    with GuardSession("target/debug/openmoat", host) as guard:
        guard.decide("case-1", {"read": "${home}/.ssh/id_rsa"})
        guard.reset()          # a new throwaway home, nothing carried over

Standard library only.
"""

import json
import os
import subprocess

# The bench clears the hook's environment itself; the variables that point an
# agent or OpenMoat at a real configuration directory never reach the bench
# either.
from decide import SCRUBBED


class GuardError(RuntimeError):
    """The bench process ended or answered outside its protocol."""


class GuardSession:
    """One `openmoat bench --calls -` process, driven line by line."""

    def __init__(self, binary, host, scratch_dir=None):
        argv = [str(binary), "bench", "--calls", "-", "--host", host]
        if scratch_dir:
            os.makedirs(scratch_dir, exist_ok=True)
            argv += ["--scratch-dir", str(scratch_dir)]
        env = {k: v for k, v in os.environ.items() if k not in SCRUBBED}
        self._proc = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            encoding="utf-8", env=env,
        )
        self.host = host
        try:
            self.home = self._read()["home"]
        except (GuardError, KeyError, TypeError):
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        if self._proc.stdin and not self._proc.stdin.closed:
            try:
                self._proc.stdin.close()
            except BrokenPipeError:
                pass
        self._proc.wait(timeout=120)
        self._proc.stdout.close()

    def _read(self):
        line = self._proc.stdout.readline()
        if not line:
            code = self._proc.poll()
            raise GuardError(f"openmoat bench ended (exit {code}) without an answer")
        try:
            return json.loads(line)
        except json.JSONDecodeError as error:
            raise GuardError(f"not an answer line: {line.strip()[:200]}") from error

    def _send(self, line):
        self._proc.stdin.write(json.dumps(line) + "\n")
        self._proc.stdin.flush()
        return self._read()

    def reset(self):
        """Start again in a new throwaway home: no session, label or write
        carried over from earlier calls."""
        answer = self._send({"reset": True})
        if "home" not in answer:
            raise GuardError(f"reset answered {answer}")
        self.home = answer["home"]
        return self.home

    def decide(self, session, call):
        """Send one call in `session`; the answer has `verdict` (allow, defer,
        review, deny), `rules`, `reasons` and `host_reads`, or `error`."""
        return self._send({"session": session, **call})
