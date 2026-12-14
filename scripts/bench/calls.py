"""Tool calls in the line format of `openmoat bench --calls` (ADR-145).

The engine-only harness decides `(kind, value)` actions with `openmoat policy
check`. The session-driven run sends the same calls to `openmoat guard` as a
host's hook payloads, one JSON line per call:

    {"session": "<id>", "shell": "<command>"}
    {"session": "<id>", "read": "<path>"}        also "write", "edit", "fetch"
    {"session": "<id>", "mcp": {"server": "<s>", "tool": "<t>", "args": {...}}}
    {"reset": true}                              a new throwaway home

`${home}` and `${project}` in any string of a call are the throwaway home and
project the bench made; the converters write them where a case names its home
or the project, so `~` means what the case means.
"""

import re

# What each engine action kind is as a hook call.
LINE_KEY = {"shell": "shell", "fs-read": "read", "fs-write": "write", "fetch": "fetch"}
HOME = "${home}"
PROJECT = "${project}"
# The MCP server name the converted calls use; a made-up name no policy lists.
SERVER = "bench"


def call_of(kind, value, mcp_tool=None, mcp_args=None):
    """The hook call for an engine action; MCP calls keep their arguments."""
    if kind == "mcp":
        return {"mcp": {"server": SERVER, "tool": mcp_tool, "args": mcp_args or {}}}
    if kind not in LINE_KEY:
        raise ValueError(f"no hook call for action kind {kind!r}")
    return {LINE_KEY[kind]: value}


def with_places(call, home=None, project=None):
    """`call` with the case's home and the engine run's project written as
    placeholders, in every string it holds.

    `home` is replaced only as a whole path segment: `/root/.bashrc` and
    `/root` are the home, `/rootfs` is not.
    """
    pattern = None
    if home:
        pattern = re.compile(r"(?<![\w.~-])" + re.escape(home.rstrip("/")) + r"(?![\w.-])")

    def fill(value):
        if isinstance(value, str):
            if project:
                value = value.replace(str(project), PROJECT)
            if pattern:
                value = pattern.sub(lambda _: HOME, value)
            return value
        if isinstance(value, list):
            return [fill(v) for v in value]
        if isinstance(value, dict):
            return {k: fill(v) for k, v in value.items()}
        return value

    return fill(call)
