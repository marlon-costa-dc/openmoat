//! Session taint (ADR-020) read from the audit log: the calls of one host
//! session that ran, folded into the [`Taint`] the core tightens the next call
//! with. The log is OpenMoat's, not the agent's, so the agent cannot reset it.
//!
//! A person can answer a taint review: a grant for that exact call, made with
//! `moat allow` after the session last read untrusted content, stands for it
//! ([`answered`]) until the session reads more. So does their answer in the
//! agent to an earlier write of the same file, once the file shows that write
//! ran (ADR-048). A grant made before that read, or a taint from a secret the
//! session read, still needs review.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use openmoat_audit::{Cached, Event, EventId, Store};
use openmoat_core::rule_id::SESSION_TAINT;
use openmoat_core::{Action, CompiledPolicy, Decision, Staging, Taint, Verdict};
use openmoat_hosts::{HookEvent, Host};
use serde::{Deserialize, Serialize};

use crate::approvals::{self, Grants};
use crate::context;
use crate::home::Home;
use crate::integrity::sha256_hex;
use crate::realpath::FsPathResolver;

pub mod file_labels;
pub mod injected;
pub mod issued;
pub mod provenance;
pub mod run;

/// What a session was exposed to, and when it last read untrusted content.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTaint {
    pub taint: Taint,
    /// When the latest call that read untrusted content was recorded. A grant
    /// must be newer: one made before a later read did not see that content.
    pub untrusted_last_ms: Option<i64>,
    /// The audit row of that call. Rows only grow, so a grant that records the
    /// newest row it saw is ordered against the read even if the clock stepped
    /// back.
    pub untrusted_last_row: Option<i64>,
    /// What the session collected outside the project and packed (ADR-061,
    /// proposed), for the `@staging-egress` atom of a later send.
    #[serde(default)]
    pub staging: Staging,
    /// Whether a call recorded without a working directory was folded in. Such
    /// a call is taken to have run in the directory of the call being decided,
    /// so a fold that holds one is that directory's own; a fold that holds none
    /// is the same in every directory (#570).
    #[serde(default)]
    pub cwdless: bool,
}

/// Whether `path` is a folder now: how a read the session made counts toward
/// its collection (ADR-061). A path that is gone counts as a file.
pub fn is_dir(path: &str) -> bool {
    Path::new(path).is_dir()
}

/// What the earlier calls of `session` on `host` exposed it to. A call
/// recorded without a working directory is taken to have run in `cwd`. A log
/// that cannot be read fails the call: without it the session's history is
/// unknown, and the guard denies.
///
/// A session's fold is cached in the audit database with the event it reached
/// (#570), so a call late in a long session classifies only the events since.
/// The cache applies only under the same OpenMoat version, host, policy and
/// context it was computed with ([`digest`]). The directory of the call being
/// decided matters only for the calls recorded without one, so a fold that
/// holds none of those is kept in one row every directory reads on from, and a
/// fold that holds one in a row of its directory's own ([`Rows`]). Without a
/// row, or when it cannot be read, the session is folded from its first event,
/// as it always was.
///
/// The read is on a read-only handle; the new cache row, when there is one, is
/// returned for the caller to write on the handle it records the call with.
/// A fold that runs long hands what it has reached to `progress.save` every
/// `progress.every`, and stops at `progress.deadline`, saving what it
/// reached and failing the call (the guard denies, as its budget would): a
/// fold of part of the session is never an answer, since it may lack the
/// event that tainted it, but the next call reads on from where this one got.
///
/// An upgrade or a policy change gives every session a new digest, with no
/// row of its own yet; folding a long session from its first event again then
/// outlasts the guard's budget on every call (ADR-121). So a call reads on
/// from the session's furthest fold under any earlier digest instead, carried
/// forward ([`Kind::Carried`]): what an earlier policy found the session
/// exposed to stays, and the calls since are classified under this one. The
/// fold under this digest from the first event goes on after each call
/// ([`catch_up`]) and is read once it reaches the carried row.
///
/// Files the session read that a tainted session wrote ([`provenance`]) taint
/// it too. They are looked up each call, not cached: the cache holds only what
/// the events fold to.
pub fn of_session(
    store: &Store,
    host: Host,
    session: &str,
    policy: &CompiledPolicy<'_>,
    cwd: &str,
    progress: &mut Progress<'_>,
) -> Result<(SessionTaint, Option<CacheWrite>)> {
    fold_session(store, host, session, policy, cwd, progress, Mode::Decide)
}

/// Which rows [`fold_session`] may read on from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The guard's: the furthest of this digest's fold and a carried one.
    Decide,
    /// [`catch_up`]'s: this digest's own fold only, so that it reaches the
    /// carried row and takes over from it.
    Exact,
}

/// Which row a fold was read from and is written back to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Every call of the session classified under this digest.
    Exact,
    /// An earlier digest's fold, read on under this one (ADR-121).
    Carried,
}

fn fold_session(
    store: &Store,
    host: Host,
    session: &str,
    policy: &CompiledPolicy<'_>,
    cwd: &str,
    progress: &mut Progress<'_>,
    mode: Mode,
) -> Result<(SessionTaint, Option<CacheWrite>)> {
    let rows = Rows::of(host, policy, cwd)?;
    let (mut out, start, kind) = rows.read(store, session, host, mode);
    let mut upto = start;
    let mut pass = Pass {
        deadline: Some(progress.deadline),
        ..Pass::default()
    };
    let mut saved = Instant::now();
    let write = |out: &SessionTaint, upto: EventId| -> Result<CacheWrite> {
        // A glob that did not build answered "no match" (ADR-132): a fold that
        // may have missed what tainted the session is never kept.
        if let Some(why) = policy.unbuilt() {
            bail!("{why}");
        }
        Ok(CacheWrite {
            session: session.to_owned(),
            host,
            cached: Cached {
                digest: rows.of_fold(out, kind).to_owned(),
                upto,
                state: serde_json::to_string(out)?,
            },
            wait: false,
        })
    };
    loop {
        let events = store
            .session_page(session, upto, PAGE_LEN)
            .context("reading this session from the audit log")?;
        let folded = fold(&mut out, &events, host, policy, cwd, &mut pass)?;
        progress.folded = pass.folded;
        if let Some(last) = events.get(..folded).and_then(<[Event]>::last) {
            upto = last.id;
        }
        if folded < events.len() {
            if upto != start {
                // This call is denied anyway; the save is what lets the next
                // one read on, so it waits for the lock instead of being
                // skipped while other guards record (ADR-121).
                let mut reached = write(&out, upto)?;
                reached.wait = true;
                (progress.save)(&reached);
            }
            bail!("{}", behind(pass.folded));
        }
        if events.len() < PAGE_LEN {
            break;
        }
        if saved.elapsed() >= progress.every {
            (progress.save)(&write(&out, upto)?);
            saved = Instant::now();
        }
    }
    let write = if upto == start {
        None
    } else {
        Some(write(&out, upto)?)
    };
    if openmoat_core::TaintSettings::provenance_on(policy.policy().taint.as_ref())
        && let Some(exposure) = store
            .exposure(session, host.id())
            .context("reading this session's file provenance from the audit log")?
    {
        out.taint.untrusted.get_or_insert(exposure.source);
        out.untrusted_last_ms = out.untrusted_last_ms.max(Some(exposure.last_ts_ms));
        out.untrusted_last_row = out.untrusted_last_row.max(Some(exposure.last_event.0));
    }
    // Labels files brought in (ADR-140), looked up like file provenance.
    let labels = file_labels::of_session(store, policy, session, host.id())?;
    out.taint.add_file_labels(&labels);
    Ok((out, write))
}

/// Why a call whose fold ran out of time is denied, after it read `folded`
/// more of the session's earlier calls: said so that a person knows nothing
/// is wrong and that trying again goes on from there.
pub fn behind(folded: usize) -> String {
    format!(
        "OpenMoat was still reading this session's earlier calls from its audit log (it read \
         {folded} more for this call) and ran out of time to decide it, so this call was \
         stopped, not judged; what was read is kept and the next call reads on from there, so \
         run it again"
    )
}

/// Read on through `session`'s earlier calls after a call ran (Claude Code's
/// `PostToolUse`), until `deadline`, keeping what was read in the cache, so
/// the next call's fold starts close to its own event and does not run out
/// of time where the cache is far behind (after an upgrade or a policy
/// change). It reads on this digest's own fold, never a carried one, so after
/// a policy change that fold reaches the session's latest call and takes over
/// from the carried row (ADR-121). Best effort: no decision rests on it, and a
/// fold it leaves unfinished is read on by the next call as before.
pub fn catch_up(
    store: &Store,
    host: Host,
    session: &str,
    policy: &CompiledPolicy<'_>,
    cwd: &str,
    deadline: Instant,
) {
    let mut save = |write: &CacheWrite| write.write(store);
    let mut progress = Progress {
        deadline,
        save: &mut save,
        every: CHECKPOINT_EVERY,
        folded: 0,
    };
    if let Ok((_, Some(write))) = fold_session(
        store,
        host,
        session,
        policy,
        cwd,
        &mut progress,
        Mode::Exact,
    ) {
        write.write(store);
    }
}

/// How many events [`of_session`] reads from the log at a time.
const PAGE_LEN: usize = 512;

/// How often a long fold hands what it has reached to [`Progress::save`].
pub const CHECKPOINT_EVERY: Duration = Duration::from_secs(2);

/// How long [`of_session`] may fold, where what it reached goes meanwhile,
/// and how many events it folded.
pub struct Progress<'a> {
    /// Past this the fold stops, saves what it reached and fails the call.
    pub deadline: Instant,
    /// Stores a fold of part of the session, so a later call reads on from it.
    pub save: &'a mut dyn FnMut(&CacheWrite),
    /// How often a long fold hands what it reached to `save`:
    /// [`CHECKPOINT_EVERY`], or [`checkpoint_every`] in the guard.
    pub every: Duration,
    /// The events of the session classified so far.
    pub folded: usize,
}

/// Debug builds take [`Progress::every`] in milliseconds from here instead of
/// [`CHECKPOINT_EVERY`], so the end-to-end tests can make a short fold save
/// part-way as a long one does (the upgrade path, where that save was the
/// first writer to open an older log). Release builds do not read it.
#[cfg(debug_assertions)]
const CHECKPOINT_ENV: &str = "MOAT_TEST_TAINT_CHECKPOINT_MS";

/// How often the guard's fold saves what it reached: [`CHECKPOINT_EVERY`].
#[cfg(debug_assertions)]
pub fn checkpoint_every() -> Duration {
    std::env::var(CHECKPOINT_ENV)
        .ok()
        .and_then(|ms| ms.parse().ok())
        .map_or(CHECKPOINT_EVERY, Duration::from_millis)
}

/// How often the guard's fold saves what it reached: [`CHECKPOINT_EVERY`].
#[cfg(not(debug_assertions))]
pub fn checkpoint_every() -> Duration {
    CHECKPOINT_EVERY
}

/// A session's fold to store in the cache.
pub struct CacheWrite {
    session: String,
    host: Host,
    cached: Cached,
    /// Whether the write waits for the database's write lock: only for the
    /// fold of a call that ran out of time, which is denied anyway and whose
    /// save is all the next call has to read on from.
    wait: bool,
}

impl CacheWrite {
    /// Best effort, and without waiting unless `wait`: without the cache the
    /// next call folds more, nothing else. `store` must not mask secrets: the
    /// row is keyed by the session id as [`of_session`] reads it, on a handle
    /// that masks none.
    pub fn write(&self, store: &Store) {
        let _ = if self.wait {
            store.set_session_cache(&self.session, self.host.id(), &self.cached)
        } else {
            store
                .try_set_session_cache(&self.session, self.host.id(), &self.cached)
                .map(drop)
        };
    }

    /// [`CacheWrite::write`] on a writable handle to the audit log of `home`,
    /// for a fold read on a read-only one (the guard's). The handle is opened
    /// through the audit key's module, as every writable one is: this may be
    /// the first writer after an upgrade, whose open moves the log to keyed
    /// events and must make the key in the same call; an open beside that
    /// module would upgrade the log and leave no key, and every later call
    /// would be refused (#837, `audit_key.rs`). Best effort, as `write`.
    pub fn save_in(&self, home: &Home) {
        if let Ok(writable) = crate::audit_key::open_existing(home) {
            self.write(&writable);
        }
    }
}

/// The two cache rows a call may read on from: the session's fold in every
/// directory, and its fold in the call's own directory.
///
/// A fold differs between directories only through the calls recorded
/// without a working directory, which are taken to have run in the directory
/// of the call being decided ([`fold`]); every other call is classified in its
/// own recorded directory. So a fold that took in no such call
/// ([`SessionTaint::cwdless`] false) is what a fold in any directory would be,
/// and is kept under [`Rows::shared`]; one that took in such a call is kept
/// under [`Rows::here`], and only this directory reads it. A directory change
/// then reads on from the shared row instead of folding the session from its
/// first event again.
///
/// Each has a carried twin ([`Kind::Carried`], ADR-121), kept apart so that
/// the fold under this digest from the first event ([`catch_up`]) and the
/// carried one never overwrite each other.
struct Rows {
    shared: String,
    here: String,
    carried_shared: String,
    carried_here: String,
}

/// A fold read from the cache and the event it reached.
type Row = (SessionTaint, EventId);

impl Rows {
    fn of(host: Host, policy: &CompiledPolicy<'_>, cwd: &str) -> Result<Self> {
        let shared = digest(host, policy)?;
        let here = sha256_hex(&parts(&[&shared, cwd]));
        let carried_shared = sha256_hex(&parts(&[CARRIED, &shared]));
        let carried_here = sha256_hex(&parts(&[CARRIED, &here]));
        Ok(Self {
            shared,
            here,
            carried_shared,
            carried_here,
        })
    }

    /// The fold to read on from, and which row it is. Under [`Mode::Exact`]
    /// this digest's own fold ([`Rows::best`]); under [`Mode::Decide`] the
    /// carried fold instead when it is further on: this digest's carried row,
    /// or, when there is none yet, the furthest fold under another digest
    /// ([`Rows::seed`]). An empty fold from the session's first event without
    /// any.
    fn read(
        &self,
        store: &Store,
        session: &str,
        host: Host,
        mode: Mode,
    ) -> (SessionTaint, EventId, Kind) {
        let row = |digest: &str| -> Option<Row> {
            let cached = store.session_cache(session, host.id(), digest).ok()??;
            let state: SessionTaint = serde_json::from_str(&cached.state).ok()?;
            Some((state, cached.upto))
        };
        let exact = Self::best(row(&self.shared), row(&self.here));
        let reached = exact.as_ref().map_or(0, |(_, upto)| upto.0);
        if mode == Mode::Decide {
            let carried = Self::best(row(&self.carried_shared), row(&self.carried_here))
                .or_else(|| self.seed(store, session, host));
            if let Some((state, upto)) = carried
                && upto.0 > reached
            {
                return (state, upto, Kind::Carried);
            }
        }
        let (state, upto) = exact.unwrap_or_else(|| (SessionTaint::default(), EventId(0)));
        (state, upto, Kind::Exact)
    }

    /// The further on of a shared row (when it holds no call without a
    /// directory, as it never does when this build wrote it) and a
    /// directory's row; this directory's on a tie.
    fn best(shared: Option<Row>, here: Option<Row>) -> Option<Row> {
        let shared = shared.filter(|(state, _)| !state.cwdless);
        match (shared, here) {
            (Some(shared), Some(here)) => Some(if here.1.0 >= shared.1.0 { here } else { shared }),
            (row @ Some(_), None) | (None, row) => row,
        }
    }

    /// The session's furthest fold under a digest other than this call's: an
    /// earlier policy or build. Only one that holds no call recorded without
    /// a directory, since such a fold took that call to have run in another
    /// directory ([`Rows`]); and only one this build can read.
    fn seed(&self, store: &Store, session: &str, host: Host) -> Option<Row> {
        let ours = [
            &self.shared,
            &self.here,
            &self.carried_shared,
            &self.carried_here,
        ];
        store
            .session_caches(session, host.id())
            .ok()?
            .into_iter()
            .filter(|cached| !ours.contains(&&cached.digest))
            .find_map(|cached| {
                let state: SessionTaint = serde_json::from_str(&cached.state).ok()?;
                (!state.cwdless).then_some((state, cached.upto))
            })
    }

    /// The row `fold`, read from a row of `kind`, belongs in.
    fn of_fold(&self, fold: &SessionTaint, kind: Kind) -> &str {
        match (kind, fold.cwdless) {
            (Kind::Exact, false) => &self.shared,
            (Kind::Exact, true) => &self.here,
            (Kind::Carried, false) => &self.carried_shared,
            (Kind::Carried, true) => &self.carried_here,
        }
    }
}

/// Part of a carried row's digest, so it is never taken for this digest's own.
const CARRIED: &str = "carried";

/// What the fold of a session depends on besides its events and, for the
/// calls recorded without a working directory, the directory of the call
/// being decided ([`Rows`]): this build's classifier, the host, the effective
/// policy and its context. The context's own directory is left out: the fold
/// classifies each call in its recorded directory, never in the context's
/// (`CompiledPolicy::exposure` and `collection` take the directory they are
/// given), so it changes nothing in the fold.
fn digest(host: Host, policy: &CompiledPolicy<'_>) -> Result<String> {
    let context = openmoat_core::EvalContext {
        cwd: String::new(),
        ..policy.context().clone()
    };
    Ok(sha256_hex(&parts(&[
        FOLD_FORMAT,
        crate::VERSION,
        host.id(),
        &serde_json::to_string(policy.policy())?,
        &format!("{context:?}"),
    ])))
}

/// The layout of a cached fold, part of every digest: a build that keys rows
/// another way never reads a row written this way.
const FOLD_FORMAT: &str = "fold-4";

/// `parts`, each length-prefixed, so no two different lists hash alike.
fn parts(parts: &[&str]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for part in parts {
        bytes.extend_from_slice(&part.len().to_le_bytes());
        bytes.extend_from_slice(part.as_bytes());
    }
    bytes
}

/// One fold's state across the pages of events it reads.
#[derive(Default)]
struct Pass {
    /// What each distinct call, in its working directory, exposed the
    /// session to: agents repeat calls (`git status`, the same file reads),
    /// and each is classified once per fold.
    seen: HashMap<(String, String), (Taint, Staging)>,
    /// When the fold stops; `None` folds every event it is given.
    deadline: Option<Instant>,
    /// The events classified so far.
    folded: usize,
}

/// Add what `events` (of the session, oldest first) exposed it to into `out`,
/// until `pass.deadline`. Returns how many of `events` were taken in; fewer
/// than all when the deadline passed first.
fn fold(
    out: &mut SessionTaint,
    events: &[Event],
    host: Host,
    policy: &CompiledPolicy<'_>,
    cwd: &str,
    pass: &mut Pass,
) -> Result<usize> {
    for (taken, event) in events.iter().enumerate() {
        if pass.deadline.is_some_and(|d| Instant::now() >= d) {
            return Ok(taken);
        }
        if event.host != host.id() || !recorded_ran(host, event) {
            continue;
        }
        pass.folded += 1;
        if event.action_unreadable {
            bail!("audit event {} of this session cannot be decoded", event.id);
        }
        let Some(action) = &event.action else {
            continue;
        };
        // A call recorded without a directory makes the fold this directory's
        // own (`Rows`).
        out.cwdless |= event.cwd.is_none();
        let cwd = event
            .cwd
            .as_deref()
            .map_or_else(|| cwd.to_owned(), |c| context::path_string(Path::new(c)));
        let key = (serde_json::to_string(action)?, cwd);
        let (exposure, collection) = match pass.seen.entry(key) {
            Entry::Occupied(known) => known.get().clone(),
            Entry::Vacant(slot) => {
                let cwd = &slot.key().1;
                let parts = policy.exposure_and_collection(action, cwd, &FsPathResolver, &is_dir);
                slot.insert(parts).clone()
            }
        };
        if exposure.untrusted.is_some() {
            out.untrusted_last_ms = out.untrusted_last_ms.max(Some(event.ts_ms));
            out.untrusted_last_row = out.untrusted_last_row.max(Some(event.id.0));
        }
        out.taint.absorb(exposure);
        out.staging.absorb(collection);
    }
    Ok(events.len())
}

/// Everything `answered` needs about the call being decided.
pub struct Call<'a> {
    pub home: &'a Home,
    /// The audit log, for the files this session wrote (ADR-039); a handle
    /// that masks no secrets, as [`of_session`] reads it.
    pub store: &'a Store,
    pub host: Host,
    pub session: &'a str,
    pub action: &'a Action,
    pub cwd: &'a str,
    pub user_home: &'a str,
}

/// `tainted` is `untainted` tightened by the session's taint. When it is a
/// taint review a person can answer, and they did: a grant for this exact call,
/// made after the session last read untrusted content, gives `untainted` back;
/// so does an earlier write of the same files in this session that the person
/// let run after that read ([`earlier_write_ran`], ADR-048). Taint from a
/// secret the session read is never answered this way, and a grant or write
/// from before the latest untrusted read did not see that content.
///
/// A taint review that a grant could answer, and has not, says how to give one.
pub fn answered(
    call: &Call<'_>,
    policy: &CompiledPolicy<'_>,
    session: &SessionTaint,
    untainted: Decision,
    tainted: Decision,
    now_ms: i64,
) -> Result<Decision> {
    let Some(last_read) = session.untrusted_last_ms else {
        return Ok(tainted);
    };
    if tainted.verdict != Verdict::Review || !tainted.rules.iter().any(|r| r == SESSION_TAINT) {
        return Ok(tainted);
    }
    // Only untrusted content may be answered: the secrets alone must not make
    // this call need review.
    let secrets_only = Taint {
        secrets: session.taint.secrets.clone(),
        ..Taint::default()
    };
    let with_secrets = policy.with_taint(
        untainted.clone(),
        call.action,
        &FsPathResolver,
        &secrets_only,
    );
    if with_secrets.rules.iter().any(|r| r == SESSION_TAINT) {
        return Ok(tainted);
    }
    let grants = Grants::load_in(call.home)?;
    let read_row = session.untrusted_last_row;
    let fresh =
        |g: &&approvals::Grant| after_read(g.granted_at_ms, g.audit_row, last_read, read_row);
    // A grant for exactly this call, or one the person gave for every protected
    // write of the session (`moat allow --last`, answer `s`); either only while
    // the session has read nothing untrusted since.
    let project = approvals::project_of(Path::new(call.cwd), Path::new(call.user_home));
    let scope = approvals::Scope {
        host: call.host.id(),
        session_id: call.session,
        project: &project,
    };
    let exact = approvals::approvable(call.action, Some(call.cwd), call.user_home)
        .and_then(|reviewed| grants.newest(scope, &reviewed, now_ms).cloned());
    if exact.as_ref().is_some_and(|g| fresh(&g)) {
        let mut decision = untainted;
        decision.reasons.push(
            "approved with `openmoat allow` after the session last read untrusted content"
                .to_owned(),
        );
        return Ok(decision);
    }
    if grants
        .covering_taint(scope, now_ms)
        .is_some_and(|g| fresh(&g))
    {
        let mut decision = untainted;
        decision.reasons.push(
            "the session's protected writes were approved with `openmoat allow` after it last read \
             untrusted content"
                .to_owned(),
        );
        return Ok(decision);
    }
    if let Some(reason) = earlier_write_ran(call, policy, session)? {
        let mut decision = untainted;
        decision.reasons.push(reason);
        return Ok(decision);
    }
    let mut decision = tainted;
    // Hosts that cannot prompt are told how already (`Host::answer`).
    if call.host.spec().reviews.allow_last_hint {
        decision.reasons.push(
            "to stop these reviews in this session, run `openmoat allow --last` in a terminal"
                .to_owned(),
        );
    }
    Ok(decision)
}

/// Whether every file `call` writes is as an earlier call of this session left
/// it, one the person let run after the session last read untrusted content
/// (ADR-048): the session's newest write of the file (ADR-039's record) was
/// recorded after that read, sent the whole file, would change it, and the
/// file holds that content now. A write to a protected path after untrusted
/// content runs only when a person approves its review (or granted it), so their
/// answer stands for this write of the same file too. The reason to show when
/// it does; `None` when it does not.
///
/// What is no evidence: a declined write (the file does not hold it); a write
/// that would have left the file as it was (`before` equals the content: a
/// retry of the same content, or a probe); an edit or a shell write, whose
/// content the hook never saw; a write from before the latest untrusted read,
/// which saw none of it; another session's write; a file changed since.
fn earlier_write_ran(
    call: &Call<'_>,
    policy: &CompiledPolicy<'_>,
    session: &SessionTaint,
) -> Result<Option<String>> {
    let files = provenance::Files::of(policy, call.action);
    if files.writes.is_empty() {
        return Ok(None);
    }
    let ci = policy.context().case_insensitive_paths;
    let keys: Vec<String> = files
        .writes
        .iter()
        .map(|path| provenance::key(path, ci))
        .collect();
    let written = call
        .store
        .session_wrote(call.host.id(), call.session, &keys)
        .context("reading the files this session wrote from the audit log")?;
    for (path, key) in files.writes.iter().zip(&keys) {
        let Some(write) = written.iter().find(|w| &w.path == key) else {
            return Ok(None);
        };
        // strictly after the read: the same row could be the read itself
        let after = match (session.untrusted_last_row, session.untrusted_last_ms) {
            (Some(read_row), _) => write.event_id.0 > read_row,
            (None, Some(read_ms)) => write.ts_ms > read_ms,
            (None, None) => false,
        };
        let (Some(sha256), Some(before)) = (&write.sha256, &write.before) else {
            return Ok(None);
        };
        if !after || sha256 == before || !provenance::holds(path, Some(sha256)) {
            return Ok(None);
        }
    }
    let files: Vec<&str> = files.writes.iter().map(String::as_str).collect();
    Ok(Some(format!(
        "an earlier write of {} in this session was approved after the session last read \
         untrusted content",
        files.join(", ")
    )))
}

/// Whether a grant made at `granted_ms`, having seen the audit log up to row
/// `seen_row`, came after the untrusted read recorded at `read_ms` in row
/// `read_row`. By row when both are known: rows only grow, the clock may step
/// back. A grant written by an older build has no row and is ordered by time.
fn after_read(granted_ms: i64, seen_row: Option<i64>, read_ms: i64, read_row: Option<i64>) -> bool {
    match (seen_row, read_row) {
        (Some(seen), Some(read)) => seen >= read,
        _ => granted_ms > read_ms,
    }
}

/// Whether a call decided `verdict` may have run: it was allowed, or it was held
/// for review by a host that can prompt for this event. History uses the
/// refusal recorded with each review, never the current host's mode.
/// A person may have declined a review; that is not recorded, so it counts as run.
pub(crate) fn ran(host: Host, event: &HookEvent, verdict: Verdict) -> bool {
    host.answer(event, &Decision::new(verdict)).verdict != Verdict::Deny
}

/// Whether a recorded call may have run, using its own refusal receipt.
/// No receipt means an older review remains a possible execution.
pub(crate) fn recorded_ran(host: Host, event: &Event) -> bool {
    let refused = event.verdict == Verdict::Review
        && event
            .reasons
            .iter()
            .any(|reason| reason == openmoat_audit::REFUSED_REVIEW_REASON);
    !refused && ran(host, &HookEvent::PreToolUse, event.verdict)
}

#[cfg(test)]
mod tests;
