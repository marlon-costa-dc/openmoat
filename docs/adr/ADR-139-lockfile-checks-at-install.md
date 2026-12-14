# ADR-139: The lockfile checks run before an install reads the lockfile

Status: accepted · Date: 2026-11-28 · Amends ADR-125 (lockfiles checked as direct
dependencies are) · Builds on ADR-030 (near misses), ADR-055 (the content checks), the push
check (POLICY.md §4.2)

## Context

ADR-125 made `openmoat policy check-diff` read every locked package's name, the install
scripts a lockfile records and `go.sum`'s hashes, in a pull request. Nothing ran those
checks in a session. When the hook saw `npm ci`, `npm install` with no package,
`pnpm install --frozen-lockfile`, `yarn install`, `pip install -r requirements.txt`, `uv
sync`, `poetry install`, `cargo build` or `go mod download`, the call was decided by its
command alone, and the shell classifier says of such an install that it names no
package (`shell/installs.rs`). A lockfile the agent had been steered to write, or one
that came with a repository it fetched, was installed with no question asked, though the
install fetches and runs every package in it.

## Decision

1. **The installs.** The classifier lists each install that reads a lockfile or a
   requirements file, with the directory the tool starts from (`--prefix`, `-C`, `--dir`,
   `--cwd`, `--project`, `--directory`, `--manifest-path`, after `cd`) and the
   requirements files the command names (`shell/installs/locked.rs`,
   `CompiledPolicy::lock_installs`), the way it lists pushes, so every spelling it reads
   counts. The subcommands are in POLICY.md §4.2.1. `npm install` with package names
   counts too: npm installs the whole locked tree.
2. **The files.** `openmoat guard` looks for the tool's lockfiles in that directory and
   each parent up to the project root (a workspace's root lockfile, read from inside a
   member), only in that directory outside the project; for pip and `uv pip`, the files
   named and the ones they include (`-r`). An absent file is nothing to check.
3. **The checks** are `check-diff`'s own (`diffscan::installed`), with one change of
   base. Every entry's name gets the near-miss test whatever the last commit holds: a
   look-alike that came with the repository is installed as surely as a new one. The
   install script, source and hash checks run on what changed since the copy at `HEAD`
   (`git rev-parse HEAD:./<file>`, `git cat-file blob`, read-only, with the options the
   push check turns off). A file git does not track has no committed copy, so every
   entry is new, as a first lockfile's are in `check-diff`, and no hash is compared. The
   diff is a patience diff: lines that occur once in both files anchor it, and each
   stretch between anchors is one block, so its cost follows the file's size.
4. **The verdict.** A finding holds the call with the builtin rule `lockfile-install`
   at the content check's level, set by `check_diff.levels` as for the merge check:
   review, deny for a changed hash. The reason names the install, the file, the entry,
   the content rule and the line. It is applied after the grant: an `openmoat allow`
   for the command approved the command, not the file it reads.
5. **Bounds.** A file over 16 MiB, one that is not text, more than 16 files for a call,
   an unknown directory, a committed copy git failed to read, or 3 s spent on the files
   of one call: review, with the reason. Nothing that was not read is allowed.
6. **Cache.** The findings of one file are kept in the session's cache rows of the
   audit log (`session_folds`, under the host's id with `+lockfiles`, so they never
   push the taint rows out), keyed by a SHA-256 of the release, the path, the committed
   copy's id and the file's bytes. A hit skips the committed copy's read and the check;
   the file is still read and hashed, and git still started once for the id.

## Consequences

- A look-alike that a dependency pulls in is held at the install that would fetch it,
  in the session, and not only in a pull request someone reviews later; so is an install
  script or an off-registry source an agent adds to a lockfile, and a swapped hash is
  refused.
- A real project's committed lockfile installs without a question: its install
  scripts are in the committed copy. A lockfile git does not track holds an install for
  each install script in it, once per call, until it is committed or
  `diff-install-script` is set `off`.
- The near-miss test asked once per entry made the check slow on a large lockfile: it
  walked the whole popular list per name, building two strings for each listed name.
  The lists are now indexed once (by key, by the name without separators, with runs
  collapsed, and by length), which answers the same name as the walk did, the most
  popular match first (`packages.rs`; the near-miss tests unchanged). Measured in a debug
  build on a loaded development Mac (`lock_install/tests.rs`, a committed
  `package-lock.json` of 3,000 entries, 775 KB): the first check 16.5 s before the index,
  3.2 s after; a cached call 0.36 s (the `git rev-parse` start, the read and the
  SHA-256 of the file). A release build was not measured; the debug build's
  unoptimised code is several times slower. Calls that are not such an install pay
  nothing, and an install with no lockfile pays the directory look-ups only.
- Not covered: Bun's lockfiles, `Gemfile.lock`, requirements `--hash` values, a file a
  later part of the same line writes, files outside the project's tree but the one the
  tool starts in, and a package's age or owner: no lockfile the check reads records a
  publish date it uses, and the guard asks no registry (ADR-125 §4). Release age stays
  `openmoat run`'s cut-off for npm and uv (ADR-030), which applies to resolution, not to
  versions a lockfile already pins.
