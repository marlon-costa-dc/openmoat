# ADR-143: Prove the never-widen check for shell commands and request rules

Status: accepted · Date: 2026-11-30 · Amends: ADR-111 §2 · Builds on ADR-012 (shell
pattern exclusions), ADR-062 (request rules), ADR-113 (`when` conditions)

## Context

ADR-111 proves, for file, host, fetch, environment and MCP rules, that a policy change
moves no subject toward allow: it reads every glob as the automaton globset matches
with and walks the product of both policies' automata to the end. Shell commands,
request rules and whole calls were checked over sample cases only: the bundled
MoatBench calls, `--fixtures` files and cases generated from both policies' rules. A
change whose widening no sample spells was not found: a deny rule `wipe -[a-m]*`
narrowed to `wipe -[a-k]*` frees `wipe -l`, and no generated case holds an `l`. ADR-111
§4 left an SMT backend (roadmap "L2") as the way to close it. The core may depend
only on `serde`, `serde-saphyr`, `globset` and `thiserror` (AGENTS.md).

Both kinds of rule are regular, so the technique ADR-111 already uses decides them:

- A **shell pattern** (POLICY.md §3.1) is a sequence of tokens matched against a
  command's words as a prefix: a bare `*` takes any number of words that do not end a
  pipeline (`;`, `&&`, `||`, `&`), every other token takes one word its glob or
  literal accepts, and a trailing `$` takes only the end of the words. That is a
  regular language over words, and each word predicate is a regular language over
  bytes (globset's regex, or a literal).
- A **request rule** (`METHOD /path`, ADR-062) is a method compared exactly (deny: in
  capitals) and a sequence of path segments, each a literal (deny: compared in
  lowercase), `*` (one non-empty segment) or `**` (any number). That is a regular
  language over segments, and every predicate is a string equality or "not empty".

## Decision

1. **Shell commands and whole pipelines are searched over every list of words.**
   Each shell pattern of both policies is read as an automaton over words from the
   tokens the engine compiled (`ShellPattern::proof_tokens`): a literal word as an
   automaton that accepts exactly it, a glob word as the automaton of globset's regex,
   read with each `\` of a candidate as the matcher's stand-in byte (`pattern/word.rs`
   swaps them so a word matches the same on every platform). The search walks the
   product of every pattern breadth first, as ADR-111's search does, with the same
   verdict at each state (deny, repository review, allow, review, defer, default;
   `when` groups bounded on the safe side) and the same two stops (no changed pattern
   that may lower a verdict is alive; the new policy's least verdict is at least the
   old one's greatest).

   The words have no fixed alphabet, so at each state the search asks which classes
   of words the word predicates the live patterns read next tell apart, together with
   whether a word ends a pipeline. It finds every class, with the shortest word in it,
   by walking the product of those predicates' byte automata to the end; the classes
   are cached per set of predicates. Each step is then one class, so the walk is over
   every word list, and finite.

   Two reductions keep it fast without skipping a widening. A deny pattern the old
   policy has and the new one does not (a pattern rewritten with one more command in
   its list) is not counted among the changed patterns when one of the new policy's
   deny patterns is shown to deny every word list it denied: token by token when
   both have the same shape, else a walk of the two patterns and both lists'
   exclusions over their own word classes, trying the eight new deny patterns that
   share the most tokens with it. A pattern left uncovered stays among the changed
   ones; the word list its closest new spelling does not deny is decided by the
   engine first, and a confirmed widening ends the search (the kind widens). And shell
   patterns name no path of the evaluation context, so the search runs once, not per
   context.

   One shape is not read: a word token between two `*`s whose glob can be a list
   separator (`* ? * $`). The engine's matcher lets only the last `*` give a word
   back (`pattern/sequence.rs`), so on such a pattern it answers no where the
   language above says yes (`a ;`); the search leaves the kind not proven instead of
   reading it another way. No default pattern has that shape.

   Two atoms are searched: a command (`AtomicAction::Shell`,
   decided by `defaults.shell` when no rule matches) and a whole pipeline
   (`AtomicAction::Pipeline`, which no default decides, read as allow). A state that
   widens gives its words, which the engine decides before the case is listed
   (`shell "wipe -l": deny (keys) → review (default)`).

2. **Request rules are searched over every request to every host they name.** A host
   only the new policy names cannot widen (its entries only narrow). A host only the
   old one names widens: the old rules refuse at least a path the server could read as
   another (`GET /.`), which the new ones pass. For a host both name, the method falls
   in finitely many classes (each method a rule names, the same in lowercase, which a
   deny rule matches and an allow rule does not, and one no rule names), and so does a
   segment (each allow literal as written, each literal in other letters, the empty
   segment that ends a path with `/`, and one no rule names). Per method class the
   search walks the product of every rule of both policies over the paths a server
   reads (no empty segment but the last), deciding each state as `RequestRules::check`
   does: deny first, also against the path without its trailing `/`; then refused when
   an entry lists allow rules and none matches. It runs twice: for the rules the hook
   holds (every entry) and for those the proxy holds (without `hook_only` entries), so
   an entry turned `hook_only` is found as a widening at the proxy.

3. **What stays checked over cases only.** Whole calls: how a command line becomes
   atoms (the classifier, which is not a policy change), and what a call adds beyond
   the rule verdicts of its atoms: protected folders, session taint and labels,
   staging, the requests the hook reads from a command known only in part, and
   `executables` pins. These depend on the state of the session or the machine at the
   time of the call, not on the rules alone. Inside the searches, a widening that
   arises only through a `when` condition, a word that is not text, a pattern of more
   than 127 tokens, or a search past 250 000 product states (200 000 for one set of
   word classes) leaves the kind *not proven* with the reason, never proven.

4. **Where it runs and what it costs.** `widen::compare` adds the searches, so every
   place ADR-111 runs gets them unchanged: `policy diff --widen`, `policy upgrade`,
   `trust`, `policy install` and `check-diff`'s `diff-widens`. The report lists
   `shell`, `shell (a whole pipeline)`, `requests (hook)` and `requests (proxy)`
   once each, under the first context: none of them depends on it. Nothing runs at call time; the guard is unchanged.
   Measured on the development machine (macOS 12, release build, `policy_widen.rs`'s `proof_timings`, the CLI's two contexts, no corpus):
   the default policy against itself takes 0.36 to 0.52 s in all over three runs, of
   which the shell search is 12 to 34 ms (no pattern differs, so it stops at its first
   state); against the 0.24.0 default 1.65 to 2.27 s in all, of which the shell search
   was 1.05 s in a run that timed it (19 kernel-self deny patterns were rewritten with
   more commands; each is shown covered by its new spelling, so the search then stops
   too). In the debug build the tests use, the shell search of the reverse change
   (current default back to 0.24.0, which widens) takes about 30 s. Before the cover step and the
   context-independent run, the same comparison took 5.6 s in the shell search; before
   literals were split from globs in the word classes, it did not finish in 200 000
   word states.

5. **No new dependency.** No SMT solver: the regular part needs none, and the parts
   that are not regular are not rules.

## Consequences

- A shell rule broadened by a glob, a deny rule narrowed by a class, a `$` added to a
  pipeline rule, a request rule's `**` cut to `*` or an entry made `hook_only` is a
  listed widening with a command or request that shows it, found whether a sample
  spells it or not.
- The search is fast where few patterns change; a change to many patterns that keep
  several `*`-led globs alive together (words such as `*a*b*c*`) can reach the
  word-state bound and is then reported not proven, with the reason, and checked over
  cases as before.
- `the_default_policy_is_proven_against_itself` and the 0.24.0 upgrade test hold the
  default policy's shell and request rules as proven.
- The word automaton is tested against the engine's matcher on every pattern shape of
  the pattern tests and exhaustively on short patterns and lines; a globset release
  that writes other regex syntax leaves `shell` not proven, never wrongly proven.
- Unrelated to this decision and still future work: the loosening gate (ADR-117) asks
  for a one-time code, which proves the person holds the enrolled factor, not who
  the person is; Touch ID and FIDO2 factors are not built.
