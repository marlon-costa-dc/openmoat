# ADR-133: A digest cache for the files the lock pins outside the state directory

Status: proposed (not built) · Date: 2026-11-28 · Builds on ADR-071 (the binary's digest
cache), ADR-080 (the latency budget; its 2026-11-28 amendment measures the lock check),
ADR-130 (the phase times)

## Context

`openmoat guard` verifies `policy.lock` before it decides (AGENTS.md invariant 9). On the
user's Mac, `openmoat bench` on release 0.30.0 put that check (`lock`, p50 9.7 ms, p95
13.6 ms) first among the guard's phases. ADR-080's 2026-11-28 amendment measured each
step of the check in a home `openmoat init` set up for 11 agents (24 pinned files, one
Codex `config.toml` pinned by part) and removed the work the check repeated. What it
left is the work the check exists for: each pinned file read and hashed, and two of
them parsed first. From that amendment's measurement (a heavily loaded development Mac,
so only the proportions carry over; p50 in µs, of about 15,700 for the per-file work):

| Step | p50 |
|---|---|
| Claude Code's `settings.json` (173 KB): parsed as JSON, `theme` taken out, written back sorted and hashed | 3,062 |
| Codex's `config.toml` (72 KB): parsed with `toml_edit` for the part OpenMoat owns | 2,255 |
| `policy.yaml` (105 KB) and `hosts.json` (86 KB) hashed | 621 and 569 |
| each of the other 17 present files read (and hashed) | about 190 |

The two parsed files are host files, outside OpenMoat's state directory. The state files
must be read whatever is decided: the guard decides by the very bytes the check matched
(`kept.rs`), so their read and hash cannot be skipped by any cache.

## Option

Keep, beside the lock (as `binary-hash.json` is kept), each host file's digest with the
file's stamp: length, modification time, change time (`ctime`) and, on Unix, device and
inode; on Windows the volume serial, file index and change time from
`GetFileInformationByHandleEx`. A file whose stamp matches is not read again; any other
is read, parsed and hashed as today, and the cache rewritten. A file the guard decides by
(the state files) is never served from the cache.

It would save the two parses and the reads of the 15 host files the lock pins whole: by
the table, about 8 ms of the roughly 13 ms the per-file work costs after the amendment, in the same
measurement (each host file still needs one `stat`).

## What it would trust that is not trusted today

- **That a write changes the stamp.** Today a changed byte is drift whatever the
  file's times say (`a_pinned_file_rewritten_with_its_times_restored_is_drift`). With
  the cache, a write that leaves length, modification time, change time and inode as
  they were passes. A process can put the modification time back (`utimes`), but not
  the change time, which the kernel sets on every write and every `utimes`; only the
  clock's owner (root, or whoever sets the system time) can choose it.
- **The file system's time resolution.** HFS+ and FAT keep whole seconds (FAT two). A
  write of the same length within the same tick as the write the cache recorded keeps
  every stamp field. Git calls such an entry "racily clean" and hashes it again when its
  time is not older than the index; the cache would need the same rule (a stamp no older
  than the cache entry is never trusted), and it would hold only where the file system
  keeps change times at all: some network and FUSE file systems do not, or let the
  client set them.
- **The cache file itself.** It sits in the state directory, which THREAT_MODEL §5
  already concedes: whoever can write the state directory can rewrite the lock, so the
  cache adds nothing for that writer. It does add something for a writer of the host
  file alone, which is the case the lock is there for: `kernel-self` denies the writes
  to hook files the hook can see, and the lock catches the ones it cannot (a command
  the shell parser does not follow, a program that writes the file itself, a write
  outside any hooked agent). That writer would then need to keep the stamp as well.
- **Windows.** The standard library gives no change time or file index; the stamp
  would need the platform call above, and ReFS file ids are 128 bits.

ADR-071 accepted the same kind of cache for the binary because a changed binary can
skip the check whatever the check does (THREAT_MODEL §5), so the cache gives nothing
away there. For a pinned host file the check is the protection, so the cache trades
part of it for time.

## Not proposed

- **Checking only the calling host's files.** Invariant 9 denies every call after any
  drift: a Cursor hook changed under a Claude Code session is drift for that session
  too, since the same writer could change Claude Code's next. Skipping other hosts'
  files would change decisions.
- **Another TOML or JSON parser.** The part digest of Codex's file and the canonical
  digest of Claude Code's are defined by `toml_edit`'s and `serde_json`'s readings; a
  different parser can read a file differently and so change which files verify.

## Decision

None yet. If taken, it needs: the racily-clean rule above, a stamp with change time and
file identity on every platform (no `(0, 0)` fallback, which would make a Windows stamp
length and modification time only), tests that a same-length write within one tick and
a write with restored times are still drift, and a THREAT_MODEL §5 entry.
