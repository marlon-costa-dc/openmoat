# ADR-150: End a session's proxy credential when the session ends

Status: accepted · Date: 2026-12-02 · Amends ADR-044 (standalone proxy sessions) ·
Builds on ADR-027 (session credentials), ADR-062 (trust files), ADR-141 §4
(`sandbox.proxy_tls_sessions`)

## Context

When Claude Code runs under the hook alone and its sandbox sends traffic to the
standalone `openmoat proxy` (`sandbox.proxy_port`), the `SessionStart` hook issues the
session a credential (ADR-044): a `Basic` pair whose user names the agent host, the
session id, an expiry and a trust mark, and whose password is an HMAC-SHA-256 of it
under `~/.moat/proxy.key`. The hook writes it as `HTTP_PROXY` and the other proxy
variables into the session's environment file (`CLAUDE_ENV_FILE`), which Claude Code
runs before each Bash command. So every process the session's commands start inherits
it, and a process started in the background keeps it after the command that started it
returned.

What already binds it (each with a test in `proxy_session/tests.rs`):

- **Per session.** The session id is signed: a credential cannot be edited into another
  session's, and a session's password opens no other session.
- **An expiry.** 24 hours after issue; one that claims longer is refused. Claude Code
  issues a new one at every start, resume, `/clear` and compaction.
- **File modes.** The key is made owner-only (0600) in OpenMoat's owner-only state
  directory, and a key others may read, or one in a folder others may write, is refused,
  not used. The environment file is left owner-only too. Its folder is Claude Code's
  (`~/.claude/session-env/<session>/`), not OpenMoat's.
- **Constant-time comparison.** The signature is checked whatever the expiry says, with
  `constant_time_eq`, so the time taken tells neither an expired credential from a forged
  one nor where a guess first differs.
- **The key stays out of reach.** `kernel-self` denies reading `~/.moat/proxy.key*` to
  every agent and sandboxed command, so a session cannot issue a credential itself.

What it lacked: a credential stayed valid for its whole 24 hours after its session
ended. A process the session left running, or anything it handed the credential to,
could go on sending through the proxy as that session for the rest of the day, under
that session's taint, after the person had closed it.

## Decision

1. OpenMoat installs a Claude Code `SessionEnd` hook (every reason; it cannot block).
   The guard records a row with the rule `session-end` in the session's audit history.
   It is recorded whatever the policy says: it only ever narrows what the proxy accepts.
2. The proxy's session taint lookup (`taint/issued.rs`), which already reads each
   session's rows in order, marks the session ended when its newest row of the two
   kinds is a `session-end` rather than a `proxy-credential` issue.
3. `Sessions::admit` refuses an issued credential of an ended session (`407`,
   "belongs to a session that has ended"), for proxy requests and the local helper
   protocol alike. A connection the session opened before it ended is closed at its
   next taint check (`proxy-session`).
4. A later start of the same session (`claude --resume`) records a new issue, and the
   session is served again; its new credential is the one in its environment file.

Credentials `openmoat run` holds (ADR-027) are not affected: they end with the run.

## Consequences

- A cross-session replay (session B, or any process, presenting session A's credential
  after A ended) is refused; `taint/issued/tests.rs` tests it end to end in one process
  with the real verifier and lookup, and `session/tests.rs` at the proxy.
- A credential is accepted again after a resume even if it was issued before the end:
  the proxy tells sessions apart, not issues within one session, and a resumed session
  is live again. Issue times are whole seconds, so two issues in the same second are
  the same credential.
- If Claude Code does not run the hook to its end (it is killed, it crashes, the hook
  times out, or hooks are off), nothing is recorded and the credential lasts until it
  expires, as before.
- Inheritance itself stays: in hook-only mode Claude Code, not OpenMoat, starts the
  session's commands, and every one of them, and every process they start, needs the
  credential to reach the network. What limits such a process is what limits the
  session: the policy's allow rules and the session's taint at the proxy, the secret's
  `allow` rules inside a decrypted tunnel, and now the session's end.
  `docs/THREAT_MODEL.md` §5 says so.
- After upgrading, `openmoat doctor` and `openmoat status` report Claude Code's hook
  entries as out of date until `openmoat init` adds `SessionEnd`; until then credentials
  last until they expire, as before.
