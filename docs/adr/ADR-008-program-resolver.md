# ADR-008: Executable pinning through a caller-supplied `ProgramResolver`

Status: accepted · Date: 2026-10-03 (#13, #14)

## Context

A shell rule names a program by its first word. `git` may be `/usr/bin/git`, a copy in
`node_modules/.bin` planted by a dependency, or a file in a directory an earlier command
prepended to `PATH` (`DESIGN.md` G3, T5). Checking this needs the filesystem, and
`moat-core` must stay pure: no I/O, builds for `wasm32`, dependency allowlist enforced by
an architecture test.

## Decision

- `moat-core` defines `trait ProgramResolver { fn resolve(&self, name) -> Option<path>;
  fn pinned(&self, name) -> Option<path> }` and `programs::check`, which compares the
  path a command's program resolves to with its pins: the policy's `executables:` table
  plus the installation pin. A mismatch, or a pinned program that cannot be resolved, is
  `deny` with rule `executables`. Unpinned programs are not checked. An argv0 that
  contains a path separator is compared literally.
- `CompiledPolicy::decide_with(action, &resolver)` takes the resolver;
  `CompiledPolicy::decide` uses `NoResolver` (unit tests, `moat policy check`).
- `moat init` captures `PATH` and the absolute location of a fixed list of
  security-relevant programs (`sh`, `git`, `curl`, `node`, `npm`, `python3`, `cargo`,
  `sudo`, …) into `~/.moat/environment.json`, pinned by the lock. `moat guard` loads the
  snapshot and resolves through *that* search path, never the hook's inherited
  environment.

## Consequences

- Planted binaries and `PATH` poisoning are caught at decision time for pinned programs,
  including absolute-path invocations of a copy elsewhere.
- Installing a tool in a new location requires `moat init` or `moat doctor --accept`.
- `moat policy check` has no snapshot: policy `executables:` pins deny bare program names
  as "not found" there; testing pins needs `guard` or a real hook.
- Known gaps (audit 2026-10-05): an empty `PATH` at init pins nothing and still reports
  success; on Windows only `.exe`, `.cmd` and `.bat` are tried, `PATHEXT` is ignored.
- Core purity holds; the only filesystem code is `crates/moat-cli/src/environment.rs`.

## Amendment 2026-12-13 — a program word known only at run time

- A program word the shell decides at run time (`$CMD status`, `$(printf git) status`, a
  glob) cannot be resolved, so no pin can be checked against it. When the policy or resolver
  may hold executable pins, it is reviewed under rule `UNPARSEABLE`, not passed as an
  unpinned literal that would let a pinned program hide behind an expansion. If the policy
  has no pins and the resolver confirms its complete pin inventory is empty, ordinary
  policy decisions apply without an additional pin verdict. The resolver's default stays
  conservative for callers that cannot enumerate their pins.

## Amendment 2026-11-24 — a pin names a file, not a spelling

- `ProgramResolver` gains `same_file(a, b)`, defaulting to string equality so callers
  without a filesystem (tests, `wasm32`) stay sound. The CLI implements it with the
  file's device and inode on Unix, or canonical paths in non-Unix builds.
  `programs::check` accepts any path that names the pinned file, so a distribution's
  hardlink (`/usr/bin/git` and `/usr/sbin/git` are one inode) and a project's virtualenv
  symlink to the recorded interpreter pass, while a planted copy is still denied.
- A path-invoked program is resolved through `paths::resolve` in every working directory
  the native shell classifier considers possible. Conditional or failed directory changes
  keep the previous directory, and subshells restore it. Every possible path must be
  vendored in its directory's project or meet its pin; an unknown directory cannot exempt a pinned
  relative program. Separate command strings start in the call's working directory.
  The classifier does not predict which conditional branch executes.
- A program vendored in `.venv/bin` or `node_modules/.bin` under the project root the
  caller resolves — the CLI answers through `ProjectResolver`; the core never touches
  the filesystem — is the project's choice and is not compared with a machine pin.
  A bare name, another local copy or a path outside the root still meets its pin.
  This is what lets a repository's `.venv/bin/python` run without making every copy of
  `python3` acceptable. Containment uses the caller's case sensitivity and preserves
  directory boundaries. The CLI's `project.rs` supplies this filesystem-backed root lookup;
  the earlier filesystem-only-in-`environment.rs` consequence applies to search-path
  resolution, not this amendment's project lookup. Windows keeps canonical-path identity,
  so alternate hardlink names remain a limitation there.
- The anchored `init` plans a snapshot from the PATH the control plane renders alongside
  the policy and lock update. Its plan reports a change only when resolution differs and
  the caller may record it; `PATHEXT` participates, but capture time does not. `init`
  without a terminal and without the anchor keeps the recorded snapshot. An empty or
  broken PATH keeps an existing snapshot, or refuses the run when none was recorded.
  Managed upgrades still need the qualification in
  [INSTALL.md](../INSTALL.md#ai-hub-managed-upgrades).

Reconciled for `0.32.0-dc1` on 2026-12-13 by Marlon Costa
([marlon.costa@datacosmos.com.br](mailto:marlon.costa@datacosmos.com.br)), restoring the
intent of [3c1fb5f](https://github.com/marlon-costa-dc/openmoat/commit/3c1fb5fde9b78bc2c1c0e57505b58d26144b4967)
and [4e7f9c4](https://github.com/marlon-costa-dc/openmoat/commit/4e7f9c475fde3b2d6b4bb7e79abf8c40009bdd58).
Current behavior and limits are in [POLICY.md §8.1](../POLICY.md#81-executable-pinning-and-the-environment-snapshot).

