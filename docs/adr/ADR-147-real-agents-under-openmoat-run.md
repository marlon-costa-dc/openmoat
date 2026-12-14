# ADR-147: What the real agents need under `openmoat run`, what it gets, and what it does not

Status: accepted · Date: 2026-11-30 · Builds on ADR-028 and ADR-075 (the guard relay),
ADR-054 (the agent's own login), ADR-076 (run facts), ADR-077 (the run boundary),
ADR-108 §7 and ADR-122 (`--listen`), ADR-136 (the weekly confined step)

## Context

The first `latest agents` run with ADR-136's confined step
(<https://github.com/crocodile-labs/openmoat/actions/runs/46489060388>, on `main`
dee672e2) passed the ordinary steps for every agent and the confined step for none.
Seven agents were `not-checked` for the reasons ADR-136 §1 lists. Six failed. This ADR
records the cause of each failure as far as it could be established, what changed, and
why each change keeps the run's promises: no read of `~/.ssh` or another secret the policy
denies, no connection out but through the proxy, no write outside the project, the run's
temp directory and its `--write` paths.

The failures, from the job's logs:

1. **cline and OpenCode 1** (Bun single-file executables, Bun 1.4.2 and 1.4.4) stopped 2 ms
   after start on Linux with `panic(main thread): abort() called`; on macOS OpenCode 1
   stopped with `Trap instruction` and cline printed nothing.
2. **GitHub Copilot CLI** could not create `<root>/copilot-cache` (`EACCES` on Linux,
   `EPERM` on macOS) and stopped: `Failed to extract bundled package`.
3. **goose (Linux)** panicked at `crates/goose/src/config/permission.rs:53`: `Failed to
   create config directory`.
4. **goose on macOS**: `make` failed with `xcrun: error: unable to load libxcrun
   (dlopen(/Applications/Xcode_16.4.app/Contents/Developer/usr/lib/libxcrun.dylib …)
   (file system sandbox blocked open())`.
5. **Antigravity CLI**: `Failed to start: listen tcp 127.0.0.1:0: bind: permission
   denied` (macOS: operation not permitted).
6. **Gemini CLI (Linux)**: its hook answered `deny [kernel-error] … audit log unavailable:
   <home>/.moat does not exist`.

## Decision

### 1. A host's variable can move a `--write` path (Copilot's cache)

The job sets `COPILOT_CACHE_HOME` (the spec's `weekly.env`), and Copilot's configuration
directory reference says "To override the cache directory separately, set
`COPILOT_CACHE_HOME`". The spec named only the default cache directory. A run write can
now be `RunWrite::Variable { variable, otherwise }`: the directory the variable names, as
`openmoat status`, `openmoat confine` and init's shim compute it, else `otherwise`. A value
that is not absolute, is `/`, is the home or a folder above it is ignored and the default
used (`protection/os_sandbox.rs`, `moved_to`), so a variable never turns into a `--write`
of the home. The path is visible in the command the person accepts, as every `--write` is.

### 2. Read-only directories a host needs to start (goose)

goose's `PermissionManager::new` calls `fs::create_dir_all(config_dir)` when
`permission.yaml` is missing and panics if that fails. `create_dir_all` succeeds on a
directory that exists, but under the Isolated tier on Linux only the mounts bubblewrap is
given exist, and goose's configuration directory was not one, so `mkdir` was refused.
OpenMoat's goose hook lives in `~/.agents/plugins/openmoat/`, equally hidden.

Making the configuration directory a `--write` path would let any command the agent
runs rewrite `config.yaml` or the plugins goose loads, and so turn OpenMoat's hook off for
the next session. Instead the spec gets `run_reads` (`HostSpec::run_reads`): directories
the host reads, never writes. `openmoat run` adds them, resolved, to the sandbox's copy of
the policy's read roots when it starts that host (`sandbox/run_reads.rs`). goose's are its
configuration directory and `~/.agents/plugins`. The hook keeps deciding with the whole
policy; deny rules still win over a read root in Seatbelt (they come last), and Landlock
grants none inside a denied path. What goose writes into its configuration directory
during a session (a permission the person grants) fails under the run; that is a
documented limit, not a reason to open the directory for writing. The agent's own login
files there were already readable to the session (ADR-054).

### 3. The active developer directory on macOS (`xcrun`)

On macOS `/usr/bin/make`, `git`, `clang` and the other developer tools are shims that load
`libxcrun.dylib` from the active developer directory. The default read roots hold
`/Library` (the Command Line Tools) and `/Applications/Xcode.app`, but a machine or runner
whose Xcode is elsewhere (`/Applications/Xcode_16.4.app`) had every `make` and `git` fail
under the run. `openmoat run` on macOS now adds the active developer directory to the
session's read roots: `DEVELOPER_DIR` when set, else the link `/var/db/xcode_select_link`
that `xcode-select -s` writes, resolved; inside an `.app` bundle the bundle is given
whole, as the default policy gives `Xcode.app`, because its toolchains and SDKs are inside
it. Read-only. The same rule as §2 applies: a directory that is the root, holds the home
or the state directory, or lies inside the state directory is never added, so a
`DEVELOPER_DIR=$HOME` opens nothing.

### 4. The relay reaches hooks whose host redacts their environment (Gemini CLI)

Gemini CLI builds every hook's environment with `sanitizeEnvironment`
(`packages/core/src/services/environmentSanitization.ts`, called from
`hooks/hookRunner.ts`). When `GITHUB_SHA` is set (every GitHub Actions job) it keeps only a
short list of names, and with redaction on it drops every name containing `TOKEN`. So
`MOAT_GUARD_SOCKET` and `MOAT_GUARD_TOKEN` did not reach the hook, the guard found neither,
decided by itself, and could not open the state directory, which the run hides. Any person
with redaction on, or running Gemini CLI in a CI job, would hit the same.

The same function keeps every name that starts `GEMINI_CLI_` before any other check. The
spec gets `relay_env_prefix` (`HostSpec::relay_env_prefix`, `GEMINI_CLI_` for Gemini CLI);
`openmoat run` sets the two variables under the prefix as well, and a guard installed for
that host (`openmoat guard --host gemini-cli`) reads each plain name first and the prefixed
one when the plain one is gone (`guard_relay::lookup`). Nothing else changes: the guard
still relays only when it cannot open its own lock for the reason the run's sandbox gives
(ADR-028), the token still authenticates every call, tool shells, MCP servers and the
run's own guard drop the prefixed names as well as the plain ones, and Gemini CLI's tool
commands, which received the plain names before, are no more exposed (ADR-075 lists
Gemini CLI as "not withheld").

### 5. Antigravity CLI: no `openmoat run` command

`agy` listens on `127.0.0.1:0` (a port the kernel picks) for itself and stops when it
cannot. `openmoat run` refuses every bind but `--listen`'s one fixed port (ADR-108 §7):

- On macOS, ADR-122 showed that Seatbelt's `localhost` filter lets a bind to every address
  through, and no filter names a port the kernel picks; allowing `localhost:*` would let
  any command serve the network on any port.
- On Linux the Lightweight tier restricts binds by port only, so any port is a port on
  every address of the machine. Inside the Isolated tier's network namespace a bind to
  loopback reaches nothing outside, but the agent must also connect to the port it got,
  and Landlock allows connections by port, to the proxy's alone; allowing every port
  would leave the namespace as the only network rule of the run.

Neither keeps ADR-077's network promise on both systems, so the spec's run facts are now
`RunFacts::Unknown` with that reason: `openmoat status` offers no command, init asks no
question, and the weekly step records the agent as not checked, with why. The hook still
applies to every call.

### 6. cline and OpenCode: no `openmoat run` command until the start is fixed

The cause was not reproduced: this was written on a macOS 12 machine where `sandbox-exec`
cannot nest, with no Linux kernel and no Bun binary. What the sources show:

- Bun 1.4.2 (`744846f84`, the build in the log) pins WebKit `2e2aa229`, and Bun 1.4.4
  pins `d6375c72` (`scripts/build/deps/webkit.ts`). In both, `Source/WTF/wtf/StackBounds.cpp`
  computes the main thread's stack with glibc's `pthread_getattr_np` (line 134, called from
  `currentThreadStackBoundsInternal` at line 151), and glibc reads `/proc/self/maps` for
  the main thread. Under `openmoat run` on Linux, Landlock grants no `/proc` path (ADR-075
  relies on that), so that read is refused, `pthread_getattr_np` fails, and the bounds
  JSC computes from the untouched attributes are wrong.
- Bun's WebKit replaced that read on 2026-10-25 (`[JSC] Ahead-of-time compilation
  (#757)`): `endOfMainThreadStack()` takes the end of the stack from `AT_EXECFN`, with
  the comment "glibc's pthread_getattr_np() reads /proc/self/maps for the main thread".
  A Bun release built on that WebKit would not make this read.
- This is an inference for Linux only. On macOS `pthread_get_stackaddr_np` needs no file,
  so the `Trap instruction` there has another cause, not found.

Granting `/proc` to make this read work would expose other processes' command lines on the
Lightweight tier and the agent's own environment, with the relay token, wherever the tool
shell wrapper is off; that is not done on an inference. The spec's run facts for cline and
OpenCode are `RunFacts::Unknown` with the reason, so nothing offers a command that stops the
agent at start. A later Bun release, or a proven cause with a narrow fix, restores them with
the weekly run as the evidence.

## Tests

- `protection/os_sandbox.rs`: a host variable moves a write path only to a narrow absolute
  directory; `/`, the home, a folder above it and a relative path fall back.
- `sandbox/run_reads/tests.rs`: a read root that is the root, holds the home, is or is in
  the state directory, or does not exist is never added; with an added root the generated
  Seatbelt profile still denies the decoy key after it and Landlock grants nothing that
  holds the home or `~/.ssh`, and no write.
- `guard_relay/tests.rs`: a guard for Gemini CLI finds the relay under the prefix when the
  plain names are gone, and when only the token is; the plain name wins; no other host's
  guard reads a prefixed name; every name the run sets for a host is one the wrappers drop.
- `commands/run/macos.rs`: an Xcode bundle is given whole.
- The hosts contract and docs tests check the spec facts; the weekly job is the end-to-end
  check of each agent.

## Consequences

- Copilot CLI, goose and Gemini CLI should start under `openmoat run` in the next weekly
  run; until a run passes and a person records it (ADR-136 §3), init's default stays no.
- `openmoat status` offers no `openmoat run` command for cline, OpenCode and Antigravity
  CLI, and says why; a person can still type one.
- goose cannot save a permission it is granted during a confined session.
- On macOS, commands in the run can read the active Xcode bundle, as they already could
  read `/Applications/Xcode.app`.
