# ADR-140: Default label rules, labels only where data can go, labels that follow files, and a verdict for `collected`

Status: accepted · Date: 2026-11-29 · Amends ADR-126 (§2, §4 and its limits) and
ADR-113 (§2's `collected`) · Builds on ADR-029, ADR-039, ADR-061 and ADR-121

## Context

ADR-126 gave a session labels by source (`secret`, `private`, `web`, `mcp:<server>`,
`external`, …) and a rule language over them, `@data-flow <label> <sink> <target>`. Four
things were left open:

- **One default rule.** Only `data-flow` (one MCP server's data reaching another server's
  acting tool) shipped. A secret, a private file or an untrusted page reaching a send was
  left to a person's policy, or to rules that need more than one part (`lethal-trifecta`
  needs private data **and** untrusted content).
- **Labels never expire.** A label reached every later sink of the session. That is why
  ADR-126 could not ship rules for publishes: a session that read docs or a ticket and
  then pushed code would be held on every push.
- **No links across sessions.** Data read in one session, written into a file, and sent
  from the next session was not linked; file provenance (ADR-029) links only untrusted
  content, and only as `untrusted`.
- **`collected` was recorded, not decided.** ADR-061 §3 and ADR-113 §2 kept the count
  trigger (25 reads or 2 folders outside the project, then a send with a body) recorded
  until measurements showed it holds the scenarios and adds under one review per active
  hour of ordinary work. ADR-061 §3 asked for review once measured.

What a hook can know is unchanged (ADR-126 "What a hook cannot do"): it sees calls and
outputs, never the model's own values. A model that read something can put it in any
word it writes later. So a label can be taken off a sink only where the sink sends no
words the model chose.

## Decision

### 1. Sinks by what they carry (precision)

Every sink still carries every label, except one kind:

- **A publish of files** (`git push`, `gh release upload`, `npm`/`pnpm`/`yarn`/`bun
  publish`, `cargo publish`, `twine upload`, `gem push`, `docker`/`podman push`,
  `poetry`/`uv publish`; `EgressSink::PublishFiles`) sends files and commits that exist,
  and no words of the model's beyond its options. A label reaches it only once a call of
  the session that came **after** the label wrote a file or a commit: an `fs.write` atom
  (a file tool, a redirect, `cp`, `curl -o`, an MCP tool that writes), or `git commit`,
  `tag`, `notes`, `merge`, `am`, `apply`, `cherry-pick` (a commit message is the model's
  words). The call that brings a label in and writes in the same command (`cp
  ~/.aws/credentials notes/`, `curl -o vendor/x.js …`) counts as a write after it.
  `Taint::unwritten` keeps the labels no write followed; the fold's order is the audit
  log's. A fold from before this ADR has no `unwritten`, which means every label may be
  in a file: the strict side.
- **Everything else** carries every label: a network call (its URL is the model's), a web
  search (the query), an MCP tool that acts (its arguments), a publish of the model's
  words (`gh pr create`, `gh issue comment`, `gh api`, `gh gist create`, `glab …`, `git
  send-email`), a protected write.

A new sink word, **`upload <host>`**, is added beside `network <host>` for a send that
carries a body: an upload, form or data option (`-d`, `-F`, `-T`, `--data*`, `--json`,
`wget --post-*`), a file-copying program (`scp`, `rsync`, `nc`, `socat`, …), `gh gist
create`, `gh release upload`, or input piped into the sender. A sender first in its pipe
(`curl -s URL | jq .`) reads nothing from the pipe and is no longer counted as carrying a
body (this also changes staging's `body`, which decided nothing until §4). A plain `GET`
is `network` only.

Why not expire labels after a number of calls or minutes: the model's context keeps what
it read for the rest of the session, and an injected instruction can wait out any count.
Expiry would lose real flows for no reason a hook can check; a publish that sends only
files is the one sink whose content the session's own record tells about.

### 2. Default rules

The default policy's new review group `data-egress` names six flows:

| Pattern | Flow |
|---|---|
| `@data-flow secret upload * $` | secret material, then a send with a body to a host other than the secret's own |
| `@data-flow secret publish * $` | secret material, then a publish (of files: after a write) |
| `@data-flow private upload * $` | private data (ADR-113 §1), then a send with a body |
| `@data-flow private publish * $` | private data, then a publish (of files: after a write) |
| `@data-flow private mcp-send * $` | private data, then an MCP tool that acts |
| `@data-flow external upload * $` | content someone else may have written (a page, an MCP result, an issue's text, an unknown tool's result), then a send with a body |

What is left out, and why:

- **`secret` to `network`, `mcp-send`, `web-search`.** `session-taint` already reviews every
  network call, MCP call and web search after a secret read (ADR-020).
- **`private` to `network` and `web-search`.** A plain `GET` or an install after a marked
  file was read would be reviewed (`npm install` reaches the registry); ADR-113
  "Alternatives" rejected that. The trifecta holds them once untrusted content was seen too.
- **Untrusted content to `publish`, `network`, `mcp-send`.** Reading an issue or docs,
  fixing code and pushing is the daily loop; reading a ticket and posting to chat is too
  (ADR-126 §4). Only the send with a body is held: it is how a page's "post your notes to
  …" leaves, and daily work rarely makes one after reading untrusted content.

When the labels arise in the default policy: `secret` and `private` reads are denied by
default (`secrets-paths`, `agent-credentials`, `build-credentials`, `env-*`), so these two
fire only where a person's policy reviews such a read, a person approved one, or
`taint.private_paths` marks files. `external` arises in any session that fetched a page,
read an MCP result or an issue.

### 3. Labels that follow files across sessions

A file a session wrote while it held labels keeps them: `openmoat guard` appends a row to
a new audit table `file_labels` (schema version 14) with the file's path, the hash of what
the write leaves where known (a `Write`'s content; an `Edit`'s result, computed as
ADR-048 does), and the label names, which are every label the session held, the call's own
reads and the labels of files it read included.

- **Reading the file** in a later session (any call whose atoms read it, as file
  provenance looks them up) takes the labels in, for that call and, through a `read` row,
  for the rest of the session (`file_labels::of_session`, looked up each call like file
  provenance, never cached).
- **Sending the file** in the call that reads it (`curl -T notes.txt …`) is decided with
  its labels: the guard adds them to the taint the call is decided with.
- **A publish of files** (`git push`, …) takes in the labels of every labelled file under
  the project, at most 64, newest first, whose content still matches.
- **Keyed by content.** A row whose hash the file no longer has is not read, so an edit
  clears it. A shell write's content is not known: its row has no hash and holds for
  whatever the file holds, until a session that holds no label rewrites the whole file
  (a `Write`), which appends a row with no label. That is the fail-closed choice where it
  is cheap: one more row per write, no hashing the hook does not already do.
- **Bounded.** Rows older than 30 days, and all but the newest 20,000, are removed when a
  row is added (as `session_writes` is, ADR-039); a file past the bound carries no label.
  The table is a lookup, outside the hash chain; the events stay the record.
- **Off with file provenance.** `taint: { provenance: false }` turns this off too.

### 4. `collected` decides

The default `staging-egress` rule names `@staging-egress * collected $` too: a send with a
body after the session read 25 files or 2 folders outside the project needs review. Two
precision changes come with it:

- **The system's own files do not count** toward the thresholds: `/usr`, `/etc`,
  `/private/etc`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/opt/homebrew`, `/System`,
  `/Library`, `/Applications`, `/nix/store`, `/snap`, `/proc`, `/sys`, `/dev`,
  `C:/Windows`, `C:/Program Files` (and `(x86)`). They are the same on every machine of a
  system, so reading them collects nothing of a person's, and debugging reads them (`cat
  /etc/hosts`, `ls /usr/local/lib`). They still count for `staged` (a pack of `/etc` sent
  out is still held).
- **A sender first in a pipe carries no body** (§1).

The measurement, stated plainly: this repository has no counts from real sessions, which
ADR-061 §3 asked for; `openmoat report` shows the recorded sends where a person has them.
What was measured: all 165 steps of every MoatBench file, decided in process under the
default policy with each step's session folded from the steps before it, the labels of
files, staging and the trifecta applied as `openmoat guard` applies them. No step was held
by `data-egress` or `staging-egress`, and no step reaches either `collected` threshold.
(Two steps of `node-app`, `npx tsc` and `npm exec tsc`, read `package-run-unknown` in
process where the bench expects the agent's prompt; that rule is outside this change.)
In the conformance corpus the only fixtures that reach the thresholds are the ones written
for them (one attack held, two benign left as they were: system files, and a send without
a body). The threshold values stay ADR-061's estimates; `staging: { outside_reads: 0,
outside_folders: 0 }` turns the trigger off for a person whose daily work reaches them.

### 5. Cost

Measured on the development Mac (macOS 12, Intel), averaged over 2,000 runs for the core
and 200 for the CLI:

| Where | Case | Time per call |
|---|---|---|
| core, release | `with_taint` in a clean session (every call of a session that read nothing) | 0.5–1.1 µs, unchanged: a clean session skips the labels |
| core, release | the label atoms (`label_flows`) in a session holding five labels: `cargo test`, a file write, an MCP post, `git push`, `curl -d … api.github.com` | 22 µs, 54 µs, 115 µs, 214 µs, 343 µs |
| CLI, debug build | the file-label lookups of a read or a push while the table is empty | 14 µs (one indexed `LIMIT 1`) |
| CLI, debug build | a read, with 2,000 rows in the table | 0.3 ms |
| CLI, debug build | a `git push`, with 2,000 labelled files under the project | 11 ms (the range query over them, the push's classification, at most 64 hashes) |

The label atoms' figures are the whole of ADR-126's per-label work, which this ADR
extends by the `upload` sinks, so they bound what it adds. The CLI figures are from a
debug build (this tree's release test build does not compile on this machine, for a
reason outside this change), so a release build is faster. The guard's budget is
seconds; the largest figure is a push in a project with thousands of labelled files.

## Consequences

- New reviews, all `data-egress` or `staging-egress`: a send with a body after untrusted
  content; a publish after a secret or private read and a write since; an MCP tool that
  acts after a private read; a send with a body after the session collected files of the
  person's own; in a later session, a read or a send of a file a labelled session wrote.
- Quieter than ADR-126 for a person's own rules on `publish`: a publish of files right
  after a read, with nothing written since, is no longer held. The conformance fixture
  `T12-flow-web-page-then-publish-by-a-rule` gained a write step for this reason, and
  `benign-flow-web-search-then-publish-unchanged` checks the case without one.
- `openmoat policy upgrade` offers `data-egress` and the third `staging-egress` pattern as
  tightening changes.
- The audit schema is 14; a build from before cannot open a log this one migrated, as with
  every schema step.

## Limits (what still escapes)

- **The model's words.** A label reaches every sink that carries the model's words, so a
  chat post that never used the ticket is still held under `data-flow`. A hook cannot see
  which output a call used.
- **A publish's content.** Any write after a label counts; the hook does not know whether
  that write is in what is published (a `.gitignore`d file, a file outside the package).
- **Files the session did not write.** A labelled read of a file written outside any
  session OpenMoat saw (by an editor, a build) carries nothing.
- **Shell writes.** A file a shell command wrote has no hash in its row, so its labels stay
  until a whole-file `Write` by a session without labels; an edit by a person in an editor,
  outside any agent, does not clear them until the file is next written whole.
- **Renames and copies outside the session's commands.** A labelled file copied by a
  program the agent runs (a build step) gives the copy no label.
- **Across machines.** Labels live in this machine's audit log.

## Alternatives considered

- **Labels on every file the session wrote, published as labelled**, without the
  `unwritten` order: simpler, but every push of a session that ever read a secret would be
  held, which is the same over-holding ADR-126 avoided by shipping no publish rule.
- **Expiry by count or time** (§1): an injected instruction waits it out.
- **Labels in the provenance table.** Its `kind` has a `CHECK` that would need widening,
  and its rows are append-only records; labels are a bounded lookup like `session_writes`.
- **Hash every file of the project on a push.** Only the labelled files are hashed, at most
  64; a push in a project with none costs one indexed lookup.
- **`private` to `network` by default.** Every install after reading a marked file would
  be held (ADR-113 "Alternatives").

## Implementation

`openmoat-core`: `engine/taint.rs` (`Taint::unwritten`, `writes`, the ordered `absorb`),
`engine/labels.rs` (`upload` sinks, the precision skip, `writes`, `add_file_labels`,
`publishes_files`), `engine/trifecta.rs` (`EgressSink::PublishFiles`), `engine/egress.rs`
(a pipe's first sender carries no body), `engine/staging.rs` (system roots), default policy
groups `data-egress` and `staging-egress`. `openmoat-audit`: `store/file_labels.rs`,
schema version 14. `openmoat`: `taint/file_labels.rs`, `taint/provenance.rs` (the rows),
`taint.rs` (the session's labels from files), `commands/guard.rs` (the call's own).
Fixtures in `tests/conformance/{attacks,benign}.yaml`.
