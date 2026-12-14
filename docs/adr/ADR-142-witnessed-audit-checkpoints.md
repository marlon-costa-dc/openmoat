# ADR-142: Witnessed audit checkpoints, and no public transparency log

Status: accepted · Date: 2026-11-29 · Amends: ADR-110 §6

## Context

ADR-110 signs checkpoints of the audit log with an Ed25519 key kept in
`~/.moat/audit.key.ed25519`. The key is a file owned by the user, as the audit key is
(ADR-101): code running as the user outside any sandbox can read it, rewrite the log,
and sign a checkpoint of the rewritten log that verifies. A checkpoint copied off the
machine before the rewrite still shows it, but only if the person copied one. ADR-110 §6
left witnessing and transparency logs as a documented step, with no code.

C2SP publishes how a log asks a witness to cosign (checked on 2026-11-29 against the
editor's copies at `github.com/C2SP/C2SP`):

- **`tlog-witness`**: `POST <prefix>/add-checkpoint`, whose body is `old <size>`, at
  most 63 consistency-proof hashes in base64, one per line, a blank line, and the signed
  checkpoint. The witness answers `200` with its cosignature lines; `409` with the size
  it holds (`text/x.tlog.size`) when `old` is not that size; `422` when the proof does
  not verify, or `old` is 0 and the proof is not empty, or the sizes are equal and the
  roots differ; `403` when no signature by the log's known key verifies; `404` for a log
  it does not know; `400` when `old` is larger than the checkpoint's size. It stores the
  new checkpoint before it answers.
- **`tlog-cosignature`**: an Ed25519 cosignature signs `cosignature/v1`, `time <seconds>`,
  then the checkpoint's text, each line ending in a newline; the signature line carries
  `key id || 8-byte big-endian timestamp || signature`.
- **`tlog-checkpoint`** and **`signed-note`**: an Ed25519 cosigner's key id is the first
  4 bytes of `SHA-256(name || "\n" || 0x04 || public key)`; its verifier key is
  `<name>+<hex key id>+<base64(0x04 || public key)>`. Signatures by unknown keys are
  ignored; a known key's signature that does not verify makes the note fail. ML-DSA-44
  cosignatures are type `0x06`; `tlog-witness` says witnesses SHOULD use ML-DSA-44.

Witnesses that implement this exist: `litewitness` (`filippo.io/torchwood`) keeps a
log's origin and verifier key, which must be named after the origin, added with
`witnessctl add-log` and `add-key`, and signs with a key held by `ssh-agent`; the
transparency-dev witness does the same for configured logs. A witness cosigns only logs
its operator added, so a person runs one on another machine, or asks someone who runs
one to add their log.

Rekor v2, Sigstore's transparency log, takes two entry types, `hashedrekord` and `dsse`
(blog.sigstore.dev, "Rekor v2 GA"). Its search index was removed: there is no lookup by
key or hash, nor by log index or leaf hash. The public instance's URL is rotated each
year and clients must not hard-code it. Sigstore describes the log as one in which
"entries are never mutated or removed" (docs.sigstore.dev, logging overview).

## Decision

1. **Witnessing, opt-in, from a person's command.** `openmoat audit checkpoint --witness
   <url>` signs a checkpoint as before, then asks the witness at the submission prefix
   `<url>` (`https`, or `http` to a loopback address only, through
   `openmoat-proxy`'s `Poster`: no redirect, no proxy variable, link-local and metadata
   addresses refused) to cosign it. It starts from `old 0`; a `409` gives the size the
   witness holds, and the request is made once more from that size with an RFC 9162
   consistency proof (`checkpoint/proof.rs`). The answer's lines must be signature lines
   (at most 16), and at least one must verify with a witness key the person added; a
   line that names an added witness and its key id and does not verify is refused.
   Then the cosignature lines are added to the checkpoint's file. Nothing is sent
   without `--witness`: not by `openmoat init`, not by the guard's checkpoint every
   1000 events, not by `openmoat audit anchor`. Only Ed25519 cosigners (type `0x04`)
   are read; an ML-DSA-44 key is refused with a message that says so, since `ring` has
   no ML-DSA.
2. **What leaves the machine** is the request body
   (`openmoat_audit::add_checkpoint_request`) and the HTTP head (`POST`, `Host`,
   `Content-Length`, `Connection: close`): the line `old <size>`, the proof's hashes, and
   the signed checkpoint, which is the origin, the tree size, the root hash and the
   log's signature. A proof hash is a Merkle node over events' chain hashes. No event,
   command, path, session, host or reason is in it; a test serves a local witness and
   checks every byte it received. The origin is `openmoat.dev/audit/<16 hex of the
   public key's SHA-256>`, named after a random key, not after the machine or the
   person. The witness learns that this log exists, how many events it holds and when
   it was asked, and the address it was asked from. The command's output says what was
   sent and how many bytes.
3. **Witness keys are the person's.** `openmoat audit witness add <name> <key>` and
   `openmoat audit witness remove <name>` refuse without a terminal or with an agent
   among their parents (AGENTS.md §7), and go through the gate (ADR-117) when it is
   enrolled, since a key decides what `audit verify` reports as cosigned. The keys are
   kept in `~/.moat/witnesses.json`, which `kernel-self`'s `~/.moat/**` write rule
   denies agents; they are public keys, so reading them gives nothing.
   `openmoat audit witness list` shows each with its fingerprint, to compare with the
   one the witness's operator publishes.
4. **`audit verify` reports the cosignatures.** With `--checkpoint`, every cosignature
   by an added witness is checked (`openmoat_audit::cosignatures`). A verified one is
   reported with its time and what it means: the witness saw these events, so a
   rewrite of them, even by someone with this account and the signing key, is refused
   by the witness and fails the check. A forged one fails the command (exit 64). When
   none verifies, the output says that someone with this account can rewrite the
   events and sign a new checkpoint, and how to have one cosigned. When the log no
   longer holds what a cosigned checkpoint states, it says the events were changed
   after the witness saw them. `--format json` gives the list as `witnesses`.
5. **What a witness adds against someone with the user's account.** They hold the
   audit key and the signing key, and can rewrite the log, re-sign it and delete the
   local checkpoints. They cannot rewrite history a witness already cosigned without it
   showing: the witness keeps the size and root it cosigned, and refuses any later
   checkpoint that is not an extension of it (`422`), and a checkpoint with its
   cosignature, kept by the witness or copied anywhere, no longer holds over the log.
   History after the witness's last cosignature is not covered. Nor is the local
   `witnesses.json`: someone with the account can replace a witness key there with
   their own and forge a cosignature that the local `audit verify` accepts. The witness
   key to trust is the one the person holds off the machine, and the witness's own
   state is the record they cannot change.
6. **No public transparency log.** OpenMoat does not submit checkpoints to Rekor or
   another public log:
   - A public log is world-readable and permanent. An entry would publish this log's
     public key, its tree size (how many agent calls were checked) and the time of
     each submission, for good; a series of entries shows how much an agent was used
     and when. The origin does not name the machine, but the submitting address is
     seen by the log's operator.
   - It would not add what a witness adds. Rekor's `hashedrekord` records that bytes
     were signed by a key at a time; it does not check that one checkpoint extends the
     last, so a forked log's checkpoint is logged as readily as the real one. Finding
     the earlier entries would need a lookup by key, which Rekor v2 no longer has, so
     the person would have to keep each entry's index themselves, where the attacker
     can delete it.
   - The public instance's URL changes every year and must not be built in.
   A person who wants a public record can run `openmoat audit checkpoint --format json`
   and submit the note with their own Sigstore client; that choice stays theirs.
7. **ADR-110 §6 is amended**: witnessing is built as above; Rekor is decided against.
   The rest of ADR-110 stands.

## Consequences

- A person who runs a witness elsewhere (or uses one that added their log) and runs
  `openmoat audit checkpoint --witness <url>` now and then has a record of the log that
  someone with their account cannot rewrite without the next cosignature being refused
  and the earlier one failing `audit verify`. Without it, the signing key's limits in
  ADR-110 are unchanged.
- `openmoat-proxy`'s `Poster` now reads the body of a `409` answer too, as it read a
  `2xx` one, so the witness's size can be read. Live delivery (ADR-081) reads no `409`
  body.
- A consistency proof reads every chained event's hash up to the checkpoint's size: 32
  bytes per event in memory, once per `--witness` run.
- Witnesses that sign only with ML-DSA-44 cannot be used until a dependency offers it.
- No new dependency: Ed25519 through `ring` as in ADR-110, HTTP through
  `openmoat-proxy` as live delivery does.
