//! Writing the guard's decision to the audit log, with what goes along with
//! it: the session cache, file provenance and the link to an `openmoat run`.

use std::time::Instant;

use anyhow::Result;
use openmoat_audit::{EventId, KnownSecrets, NewEvent, NewTicket, Store};
use openmoat_core::{Action, Decision, Verdict};
use openmoat_hosts::{HookRequest, Host};

use super::drift;
use crate::hangs::{self, Phase};
use crate::home::Home;
use crate::integrity::Drift;
use crate::taint;

/// What [`record`] writes.
pub(super) struct Recorded<'a> {
    pub(super) request: Option<&'a HookRequest>,
    pub(super) decision: &'a Decision,
    /// Settings drift the call was decided through; the first call of a
    /// session records it with its row, and the host's answer stays as decided.
    pub(super) drifted: &'a [Drift],
    pub(super) started: Instant,
    pub(super) known: KnownSecrets,
    pub(super) cache: Option<taint::CacheWrite>,
    pub(super) provenance: taint::provenance::Seen,
    /// `openmoat run` relayed the call from inside its sandbox (`--relayed`).
    pub(super) relayed: bool,
}

/// [`record`] the call, then write the session's environment file: `None`
/// when both hold, else the deny that replaces the decision, since a call
/// that cannot be recorded is not allowed. A remote approval the call used is
/// gone then; its approver is told why (ADR-078 Decision 4).
pub(super) fn refusal(
    host: Host,
    recorded: Recorded<'_>,
    pending: Option<&super::session_start::Pending>,
    approved: Option<crate::remote::Approved>,
) -> Option<Decision> {
    let error = match record(host, recorded) {
        Err(error) => error.context("audit log unavailable"),
        Ok(()) => pending?
            .write()
            .err()?
            .context("writing the session's environment file"),
    };
    let mut deny = super::kernel_error(&error);
    if let Some(approved) = approved {
        deny.reasons.push(approved.refused(&format!("{error:#}")));
    }
    Some(deny)
}

/// Record the decision, after the session cache on the same handle. The cache
/// write never waits for the lock and its result is ignored; it is a separate
/// statement before the record's own transaction, so it cannot touch the
/// hash chain.
pub(super) fn record(host: Host, recorded: Recorded<'_>) -> Result<()> {
    let Recorded {
        request,
        decision,
        drifted,
        started,
        known,
        cache,
        provenance,
        relayed,
    } = recorded;
    hangs::enter(Phase::Record);
    let home = Home::locate()?;
    home.require_exists()?;
    let store = crate::audit_key::open_existing(&home)?;
    if let Some(cache) = cache {
        hangs::enter(Phase::Cache);
        // Before `with_secrets`: the cache is keyed as the unmasked reader reads it.
        cache.write(&store);
        hangs::enter(Phase::Record);
    }
    // Cache writes restore the generic timeout. Use the host's remaining
    // budget for the mandatory audit transaction and provenance instead.
    store.set_write_budget(super::deadline::of(host).saturating_sub(started.elapsed()))?;
    // A package's decision is no sign that `init`'s plugin loaded (ADR-099).
    let store = store
        .with_secrets(known)
        .from_package(super::entry::from_package());
    let noted = match request {
        Some(r) => drift::noted(&store, &r.session_id, decision, drifted)?,
        None => None,
    };
    let told = decision;
    let decision = noted.as_ref().unwrap_or(decision);
    // A call held for a person's review records the exact text the host's
    // prompt shows with it (OWASP ASI09): what was shown, beside what ran
    // (`shown.rs`).
    let shown = request.and_then(|r| super::shown::with_answer(host, &r.event, told, decision));
    let decision = shown.as_ref().unwrap_or(decision);
    let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let event = NewEvent {
        host: host.id(),
        session_id: request.map_or("unknown", |r| r.session_id.as_str()),
        call_id: request.and_then(|r| r.call_id.as_deref()),
        cwd: request.and_then(|r| r.cwd.as_deref()),
        tool: request.map_or("unknown", |r| r.tool.as_str()),
        action: request.and_then(|r| r.action.as_ref()),
        decision,
        latency_us,
    };
    // The time of each phase so far, beside `latency_us` (ADR-130): `record`
    // counts up to here, just before the row's write.
    let store = store.with_phase_times(&hangs::spent());
    let id = record_then(&store, &event, |id| {
        // A call that may have run wrote and read what it named (ADR-029); like
        // the row, provenance that cannot be written fails the call.
        if let Some(r) = request
            && taint::ran(host, &r.event, decision.verdict)
        {
            provenance.write(&store, id, host.id(), &r.session_id)?;
        }
        // Under `moat run`, the run's proxy applies this session's taint too
        // (ADR-027); a link that cannot be written fails the call like the row.
        let run = std::env::var(taint::run::RUN_SESSION_ENV).ok();
        if let (Some(run), Some(r)) = (taint::run::run_session(run.as_deref()), request) {
            taint::run::link(&store, run, host, &r.session_id)?;
        }
        // Publish the MCP ticket last. Any earlier write failure makes the
        // guard answer deny, so it must leave no ticket the relay could take.
        if let Some(r) = request {
            mcp_ticket(&store, id, host, r, decision, relayed)?;
        }
        Ok(())
    })?;
    // Every thousandth event, a signed checkpoint (ADR-110); best effort.
    crate::audit_signing::periodic(&home, &store, id);
    // A deferred call is the agent's to decide; OpenMoat stays quiet about it.
    if !matches!(decision.verdict, Verdict::Allow | Verdict::Defer) {
        eprintln!("moat: trace {id}  (openmoat show {id})");
    }
    Ok(())
}

/// A row beside the call's: the hook's environment named `openmoat run`'s
/// relay, but the guard was in no run's sandbox (`guard_relay::Relay::Outside`),
/// so it decided the call itself. Best effort: the call has its own row, or
/// its deny for the log that could not take it.
pub(super) fn relay_outside(host: Host, request: Option<&HookRequest>) {
    let decision = Decision::single(
        Verdict::Deny,
        openmoat_core::rule_id::RUN_GUARD_OUTSIDE,
        "the hook's environment set MOAT_GUARD_SOCKET and MOAT_GUARD_TOKEN, but it runs in no \
         `openmoat run` sandbox, so the call was decided here and not sent there; find the \
         setting that gives the hook these variables",
    );
    let note = |home: Home| -> Result<()> {
        let store =
            crate::audit_key::open_existing(&home)?.from_package(super::entry::from_package());
        store.record(&NewEvent {
            host: host.id(),
            session_id: request.map_or("unknown", |r| r.session_id.as_str()),
            call_id: request.and_then(|r| r.call_id.as_deref()),
            cwd: request.and_then(|r| r.cwd.as_deref()),
            tool: "guard",
            action: None,
            decision: &decision,
            latency_us: 0,
        })?;
        Ok(())
    };
    let _ = Home::locate().and_then(note);
}

/// The audit row of a call the guard denied at its deadline (ADR-120), to
/// write on [`hangs::record`]'s thread: rule `hook-deadline` alone, so it is
/// counted once, with the guard timeouts the side file counts, and not again
/// as a `kernel-error`. Best effort: the log may be what is stuck, and the
/// process exits within the side file's wait whether or not it is written.
pub(super) fn deadline_row(
    home: Home,
    host: Host,
    answered: &Decision,
) -> impl FnOnce() + Send + 'static {
    let mut decision = Decision::new(Verdict::Deny);
    decision
        .rules
        .push(openmoat_core::rule_id::HOOK_DEADLINE.to_owned());
    decision.reasons.clone_from(&answered.reasons);
    let package = super::entry::from_package();
    move || {
        let note = || -> Result<()> {
            let store = crate::audit_key::open_existing(&home)?.from_package(package);
            store.record(&NewEvent {
                host: host.id(),
                session_id: "unknown",
                call_id: None,
                cwd: None,
                tool: "guard",
                action: None,
                decision: &decision,
                latency_us: 0,
            })?;
            Ok(())
        };
        let _ = note();
    }
}

/// Record `event`, then what goes with its row (`with_row`: provenance, the
/// MCP ticket, the `openmoat run` link). When that fails the host is answered
/// with a deny (`decide_and_respond`), while the committed row says what was
/// decided: a second row for the call records that deny, so the log's last word
/// on the call is what the host was told. Each of those writes keeps its own
/// transaction, as the store's writers all take the write lock themselves.
fn record_then(
    store: &Store,
    event: &NewEvent<'_>,
    with_row: impl FnOnce(EventId) -> Result<()>,
) -> Result<EventId> {
    let id = store.record(event)?;
    if let Err(error) = with_row(id) {
        // The reason the host gets: `decide_and_respond` adds this context.
        let answered = super::kernel_error(&anyhow::Error::msg(format!(
            "audit log unavailable: {error:#}"
        )));
        let denied = NewEvent {
            decision: &answered,
            ..*event
        };
        // Best effort: the host is denied whether or not this row is written.
        let _ = store.record(&denied);
        return Err(error);
    }
    Ok(id)
}

/// The decision on MCP call `request`, recorded as `event`, for the proxy to
/// match; nothing for another call, or one the host is told is denied (an
/// `review` where no person sees it included), and nothing for a call
/// `openmoat run` relayed (`relayed`, ADR-070): the run's sandbox holds the
/// agent's MCP servers, and no `openmoat mcp proxy` in there can read the
/// audit log to take a ticket (ADR-049), so one would only serve a proxy
/// outside the run, for a call no hook outside decided. Every process in the
/// sandbox holds the relay's token, so such tickets could be minted at will.
fn mcp_ticket(
    store: &Store,
    event: EventId,
    host: Host,
    request: &HookRequest,
    decision: &Decision,
    relayed: bool,
) -> Result<()> {
    if relayed {
        return Ok(());
    }
    let (Some(Action::McpTool { name, .. }), Some(arguments)) =
        (&request.action, &request.mcp_arguments)
    else {
        return Ok(());
    };
    if host.answer(&request.event, decision).verdict == Verdict::Deny {
        return Ok(());
    }
    store.add_mcp_ticket(&NewTicket {
        event,
        host: host.id(),
        session_id: &request.session_id,
        call_id: request.call_id.as_deref(),
        tool: name,
        arguments_sha256: &crate::integrity::sha256_hex(arguments.as_bytes()),
        verdict: decision.verdict.as_str(),
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use openmoat_audit::Store;
    use openmoat_core::{Action, Decision, Verdict};

    use super::*;

    fn allowed() -> Decision {
        let mut decision = Decision::new(Verdict::Allow);
        decision.rules.push("dev-shell".to_owned());
        decision
    }

    fn event<'a>(action: &'a Action, decision: &'a Decision) -> NewEvent<'a> {
        NewEvent {
            host: "a-host",
            session_id: "s1",
            call_id: Some("toolu_1"),
            cwd: Some("/p"),
            tool: "Bash",
            action: Some(action),
            decision,
            latency_us: 1,
        }
    }

    #[test]
    fn a_failed_write_after_the_row_records_the_deny_the_host_got() {
        let store = Store::open_in_memory().unwrap();
        let action = Action::Shell {
            command: "git status".into(),
        };
        let decision = allowed();
        let failed = record_then(&store, &event(&action, &decision), |_| {
            Err(anyhow::Error::msg("provenance table is read-only"))
        });
        assert!(failed.is_err());
        let rows = store.session("s1").unwrap();
        let verdicts: Vec<Verdict> = rows.iter().map(|e| e.verdict).collect();
        assert_eq!(verdicts, [Verdict::Allow, Verdict::Deny]);
        let last = rows.last().unwrap();
        assert_eq!(last.call_id.as_deref(), Some("toolu_1"));
        assert_eq!(last.rules, ["kernel-error"]);
        assert!(
            last.reasons[0].contains("audit log unavailable: provenance table is read-only"),
            "{:?}",
            last.reasons
        );
        assert!(store.verify_chain().unwrap().broken.is_none());
    }

    /// What sandboxed code holding the relay's token could ask for: an MCP
    /// call decided `allow`. Outside a run it leaves the ticket the gateway
    /// takes; relayed, it leaves none, so no gateway passes such a call on.
    #[test]
    fn a_relayed_mcp_call_leaves_no_ticket() {
        let payload = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "session_id": "s1",
            "transcript_path": "/t.jsonl",
            "cwd": "/p",
            "tool_name": "mcp__notes__save",
            "tool_input": {"text": "hello"},
            "tool_use_id": "toolu_1",
        })
        .to_string();
        // The host whose hook sends this payload, found by its program.
        let (host, _) = Host::by_program("claude").unwrap();
        let request = host.parse_request(&payload).unwrap();
        let digest =
            crate::integrity::sha256_hex(request.mcp_arguments.as_deref().unwrap().as_bytes());
        let decision = allowed();
        for relayed in [true, false] {
            let store = Store::open_in_memory().unwrap();
            let id = store
                .record(&event(request.action.as_ref().unwrap(), &decision))
                .unwrap();
            mcp_ticket(&store, id, host, &request, &decision, relayed).unwrap();
            let ticket = store.take_mcp_ticket(&digest, |_| true).unwrap();
            assert_eq!(ticket.is_some(), !relayed, "relayed: {relayed}");
        }
    }

    #[test]
    fn a_call_whose_writes_succeed_has_one_row() {
        let store = Store::open_in_memory().unwrap();
        let action = Action::Shell {
            command: "git status".into(),
        };
        let decision = allowed();
        let id = record_then(&store, &event(&action, &decision), |_| Ok(())).unwrap();
        let rows = store.session("s1").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, id);
    }
}
