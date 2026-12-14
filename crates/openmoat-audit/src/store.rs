//! The audit database: schema, writes and row decoding.

use std::fmt;
use std::path::Path;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use openmoat_core::{Action, Decision, Verdict};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{ChainKey, KnownSecrets};

mod chain;
mod checkpoint;
mod export;
mod export_verify;
mod file_labels;
mod injected_inputs;
mod mcp_flow;
mod mcp_tickets;
mod package;
mod phases;
mod provenance;
mod rules;
mod schema;
mod seen;
mod select;
mod session_cache;
mod session_writes;
mod shown;

#[cfg(any(test, feature = "test-support"))]
pub(crate) use chain::rehash_from;
pub use chain::{BreakKind, ChainBreak, ChainHead, ChainReport, GENESIS};
pub use export::{ExportFilter, ExportFormat, ExportedEvent};
pub use export_verify::{
    AnchorCheck, ExportBreak, ExportReport, verify_export, verify_export_keyed,
};
pub use file_labels::{FileLabelKind, FileLabels, MAX_LABELLED_FILES, NewFileLabels};
pub use injected_inputs::{MAX_PER_SESSION as MAX_INJECTED_PER_SESSION, NewInjected};
pub use mcp_flow::{MAX_AGE_MS as MCP_FLOW_MAX_AGE_MS, MAX_SESSION_ROWS as MCP_FLOW_SESSION_ROWS};
pub use mcp_tickets::{MAX_AGE_MS as MCP_TICKET_MAX_AGE_MS, NewTicket, Ticket};
pub use phases::PhaseTimes;
pub use provenance::{Exposure, FileProvenance, NewProvenance, ProvenanceKind};
pub use rules::RuleSeen;
#[cfg(any(test, feature = "test-support"))]
pub(crate) use schema::create_at;
pub use seen::StartedSession;
pub use session_cache::Cached;
pub use session_writes::{RecordedWrite, SessionWrite, Written};
pub use shown::{HeldForReview, RAN_AFTER_REVIEW_TOOL, REFUSED_REVIEW_REASON, SHOWN_PREFIX};

const BUSY_TIMEOUT_MS: u64 = 2000;

/// Why the audit database could not be used. `guard` denies on any of these.
///
/// Messages include their cause, so no variant also exposes it as `source`:
/// a chained report (`{:#}`) would print it twice.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StoreError {
    /// `SQLite` failed (open, query, constraint).
    #[error("audit database: {0}")]
    Sqlite(rusqlite::Error),
    /// The database was written by a newer `moat`.
    #[error(
        "audit database schema version {found} is newer than this build supports ({supported})"
    )]
    SchemaTooNew {
        /// Schema version in the file.
        found: i64,
        /// Schema version this build supports.
        supported: i64,
    },
    /// A `moat show <id>` argument is not a hex event id.
    #[error("invalid event id `{0}`; expected hex such as 1f")]
    InvalidId(String),
    /// An event could not be encoded for storage.
    #[error("encoding event: {0}")]
    Encode(serde_json::Error),
    /// The database file could not be created or restricted.
    #[error("audit database file: {0}")]
    Io(std::io::Error),
    /// The known secret values are too large to match together (`KnownSecrets`).
    #[error("the known secret values are too large to mask")]
    Secrets,
    /// A cell of an exported event does not decode (verdict, rules or reasons).
    #[error("exported event {id}: {reason}")]
    Decode {
        /// The event.
        id: EventId,
        /// What does not decode.
        reason: String,
    },
    /// An event was to be recorded on a handle without the audit key
    /// (ADR-101). Nothing is written: an event without its MAC would read as
    /// rewritten, so recording it unkeyed is refused, never done quietly.
    #[error("the audit key was not given, so no event is recorded without its MAC (ADR-101)")]
    KeyMissing,
    /// The audit key file does not parse ([`ChainKey::parse`]); the reason
    /// never quotes the file.
    #[error("the audit key file is not valid: {0}")]
    KeyInvalid(String),
    /// The log ends before the event the key says keyed events start after:
    /// events were deleted since the key was made.
    #[error(
        "the audit log ends at event {newest}, but its key was made when it reached event {after}: \
         events were deleted. Keep the file as evidence: move it aside and run `openmoat init` \
         to start a new log"
    )]
    KeyAhead {
        /// The newest event in the log.
        newest: EventId,
        /// Where the key says keyed events start after.
        after: EventId,
    },
    /// Event `after` the key starts from is no longer the one it was made
    /// after: the events before the key were rewritten.
    #[error(
        "event {after} of the audit log no longer has the hash it had when the audit key was \
         made: the events before the key were rewritten. Keep the file as evidence: move it \
         aside and run `openmoat init` to start a new log"
    )]
    KeyStartChanged {
        /// Where the key says keyed events start after.
        after: EventId,
    },
    /// The newest event comes after the key's start and has no hash: the
    /// chain was stripped from keyed events, and a new event would start a
    /// fresh chain on top of them.
    #[error(
        "event {newest} of the audit log has no hash although it was written after the audit key \
         was made: the chain was removed. Keep the file as evidence: move it aside and run \
         `openmoat init` to start a new log"
    )]
    KeyedEventUnhashed {
        /// The newest event in the log.
        newest: EventId,
    },
}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(error: serde_json::Error) -> Self {
        Self::Encode(error)
    }
}

impl From<std::io::Error> for StoreError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// Row id, shown, parsed and serialised as lowercase hex (`moat show 1f`,
/// `"id": "1f"`). The integers older builds serialised still deserialise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "WireId")]
pub struct EventId(pub i64);

impl From<EventId> for String {
    fn from(id: EventId) -> Self {
        id.to_string()
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WireId {
    Hex(String),
    Row(i64),
}

impl TryFrom<WireId> for EventId {
    type Error = StoreError;

    fn try_from(wire: WireId) -> Result<Self, Self::Error> {
        match wire {
            WireId::Hex(text) => text.parse(),
            WireId::Row(id) => Ok(Self(id)),
        }
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.0, f)
    }
}

impl FromStr for EventId {
    type Err = StoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let digits = s.trim().trim_start_matches('#');
        i64::from_str_radix(digits, 16)
            .ok()
            .filter(|id| *id > 0)
            .map(EventId)
            .ok_or_else(|| StoreError::InvalidId(s.to_owned()))
    }
}

/// What a caller records. Secrets are redacted before storage.
#[derive(Debug, Clone)]
pub struct NewEvent<'a> {
    /// Host id.
    pub host: &'a str,
    /// Host session id.
    pub session_id: &'a str,
    /// Host call id, when sent.
    pub call_id: Option<&'a str>,
    /// Working directory, when sent.
    pub cwd: Option<&'a str>,
    /// Tool name as the host spells it.
    pub tool: &'a str,
    /// The governed action; `None` for an ungoverned tool.
    pub action: Option<&'a Action>,
    /// The decision taken.
    pub decision: &'a Decision,
    /// Time spent deciding, in microseconds.
    pub latency_us: u64,
}

/// A stored decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// Row id.
    pub id: EventId,
    /// Time recorded (ms since the epoch).
    pub ts_ms: i64,
    /// Host id.
    pub host: String,
    /// Host session id.
    pub session_id: String,
    /// Host call id, when sent.
    pub call_id: Option<String>,
    /// Working directory, when sent.
    pub cwd: Option<String>,
    /// Tool name as the host spells it.
    pub tool: String,
    /// The governed action (redacted); `None` for an ungoverned tool.
    pub action: Option<Action>,
    /// The stored action could not be decoded (a corrupt or hand-edited row);
    /// `action` is then `None` although the tool was governed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub action_unreadable: bool,
    /// The verdict.
    pub verdict: Verdict,
    /// Rule ids that produced the verdict.
    pub rules: Vec<String>,
    /// One redacted reason per rule.
    pub reasons: Vec<String>,
    /// Time spent deciding, in microseconds.
    pub latency_us: i64,
    /// How long each step of `openmoat guard` took on the call, in
    /// microseconds, by step name (`phases.rs`); `None` for a row from before
    /// schema version 13 or from another writer. Not in the hash chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phases_us: Option<PhaseTimes>,
    /// Hash of the event before it in the chain; `None` for an event written
    /// before the chain existed.
    #[serde(default)]
    pub prev_hash: Option<String>,
    /// This event's chain hash (lowercase hex SHA-256, see `verify_chain`);
    /// `None` for an event written before the chain existed.
    #[serde(default)]
    pub hash: Option<String>,
}

/// A handle to the audit database.
#[derive(Debug)]
pub struct Store {
    pub(crate) conn: Connection,
    /// The schema version of the database as this handle reads it: only a
    /// read-only handle on a database no newer build has opened yet is below
    /// [`schema::SCHEMA_VERSION`], and lacks what later versions added.
    version: i64,
    /// Masked in every event this handle records.
    secrets: KnownSecrets,
    /// Every event this handle records was decided for a package of the
    /// agent's own plugin channel ([`Store::from_package`]).
    from_package: bool,
    /// The audit key (ADR-101): what this handle MACs the events it records
    /// with, and checks the MACs with in [`Store::verify_chain`].
    /// Boxed, so a handle stays the size it was without one.
    key: Option<Box<ChainKey>>,
    /// This handle upgraded the database from a version below 12 itself.
    upgraded_to_keyed: bool,
    /// The guard's step times, recorded with each event ([`Store::with_phase_times`]).
    phase_times: Option<Vec<(&'static str, u64)>>,
}

impl Store {
    /// Bound SQLite writer contention by the calling hook's remaining budget.
    pub fn set_write_budget(&self, remaining: std::time::Duration) -> Result<(), StoreError> {
        self.conn.busy_timeout(remaining)?;
        Ok(())
    }

    /// Open (creating if needed) the audit database at `path`.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        create_owner_only(path)?;
        let conn = Connection::open_with_flags(path, flags)?;
        Self::initialise(conn)
    }

    /// Writable handle to an existing database. Unlike [`Store::open`] it does
    /// not create one, so a deleted audit log is an error rather than a silent
    /// fresh start.
    pub fn open_existing(path: &Path) -> Result<Self, StoreError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        Self::initialise(conn)
    }

    /// Read-only handle; fails if the database does not exist.
    pub fn open_read_only(path: &Path) -> Result<Self, StoreError> {
        // `NO_MUTEX` as in the other opens: a `Store` owns its `Connection`, which
        // is not `Sync`, so one thread uses it at a time.
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        conn.busy_timeout(std::time::Duration::from_millis(BUSY_TIMEOUT_MS))?;
        let found = schema::version(&conn)?;
        // A newer build's rows may hold what this one cannot read (a new verdict):
        // refuse, as the writing path does, instead of showing them wrongly.
        if found > schema::SCHEMA_VERSION {
            return Err(StoreError::SchemaTooNew {
                found,
                supported: schema::SCHEMA_VERSION,
            });
        }
        Ok(Self {
            conn,
            version: found,
            secrets: KnownSecrets::default(),
            from_package: false,
            key: None,
            upgraded_to_keyed: false,
            phase_times: None,
        })
    }

    /// A throwaway database for tests, keyed with a fixed key that protects
    /// nothing: the database is gone with the handle.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Ok(Self::initialise(Connection::open_in_memory()?)?.with_chain_key(ChainKey::throwaway()))
    }

    fn initialise(conn: Connection) -> Result<Self, StoreError> {
        conn.busy_timeout(std::time::Duration::from_millis(BUSY_TIMEOUT_MS))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        let added_mac = schema::migrate(&conn)?;
        Ok(Self {
            conn,
            version: schema::SCHEMA_VERSION,
            secrets: KnownSecrets::default(),
            from_package: false,
            key: None,
            upgraded_to_keyed: added_mac,
            phase_times: None,
        })
    }

    /// This handle, recording with the audit key and checking its MACs
    /// (ADR-101). Without one, [`Store::record`] refuses and
    /// [`Store::verify_chain`] stops at the first keyed event.
    #[must_use]
    pub fn with_chain_key(self, key: ChainKey) -> Self {
        Self {
            key: Some(Box::new(key)),
            ..self
        }
    }

    /// Whether this handle's own open upgraded the database from a version
    /// before keyed events (below 12), adding the MAC column: the one moment a
    /// writer that is not a person's `openmoat init` may make the audit key for
    /// a log with events. A version set back by hand keeps the column, so it
    /// does not count.
    #[must_use]
    pub fn upgraded_to_keyed(&self) -> bool {
        self.upgraded_to_keyed
    }

    /// Where a key made now starts: the newest event and its chain hash, or
    /// `(EventId(0), None)` for an empty log.
    pub fn key_start(&self) -> Result<(EventId, Option<String>), StoreError> {
        let newest: Option<(i64, Option<String>)> = self
            .conn
            .query_row(
                &format!(
                    "SELECT id, {} FROM events ORDER BY id DESC LIMIT 1",
                    if self.chained() { "hash" } else { "NULL" }
                ),
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(newest.map_or((EventId(0), None), |(id, hash)| (EventId(id), hash)))
    }

    /// Whether the log holds events written after it was upgraded to keyed
    /// events: past the mark version 12 left, or past 0 where the mark is
    /// gone. Such events need the audit key that keyed them, so a writer that
    /// finds no key must not make a new one. `false` below version 12.
    pub fn has_keyed_events(&self) -> Result<bool, StoreError> {
        if !self.keyed() {
            return Ok(false);
        }
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM events WHERE id > COALESCE(
                 (SELECT value FROM meta WHERE key = 'unkeyed_last_id'), 0))",
            [],
            |r| r.get(0),
        )?)
    }

    /// Whether this database keys its events: schema version 12 or later.
    #[must_use]
    pub fn keys_events(&self) -> bool {
        self.keyed()
    }

    /// The schema has the audit key's MAC column (version 12).
    fn keyed(&self) -> bool {
        self.version >= schema::KEYED_VERSION
    }

    /// The schema has the chain columns (version 2).
    fn chained(&self) -> bool {
        self.version >= schema::CHAIN_VERSION
    }

    /// The schema has the provenance table (version 4).
    fn provenance(&self) -> bool {
        self.version >= schema::PROVENANCE_VERSION
    }

    /// The schema has the session writes table (version 5).
    fn session_writes(&self) -> bool {
        self.version >= schema::SESSION_WRITES_VERSION
    }

    /// The schema has the MCP call decisions table (version 6).
    fn mcp_tickets(&self) -> bool {
        self.version >= schema::MCP_TICKETS_VERSION
    }

    /// The schema has the MCP result pieces table (version 9).
    fn mcp_flow(&self) -> bool {
        self.version >= schema::MCP_FLOW_VERSION
    }

    /// The session writes keep the state of the file before the write (version 7).
    fn write_before(&self) -> bool {
        self.version >= schema::WRITE_BEFORE_VERSION
    }

    /// The schema has the injected-input fingerprints table (version 10).
    fn injected_inputs(&self) -> bool {
        self.version >= schema::INJECTED_INPUTS_VERSION
    }

    /// This handle, masking `secrets` in every event it records from now on.
    #[must_use]
    pub fn with_secrets(self, secrets: KnownSecrets) -> Self {
        Self { secrets, ..self }
    }

    /// Mask `secrets` from now on in place of those set before: a proxy whose
    /// brokered values are renewed while it runs (ADR-087) masks each new one.
    pub fn set_secrets(&mut self, secrets: KnownSecrets) {
        self.secrets = secrets;
    }

    /// Append one decision and return its id.
    pub fn record(&self, event: &NewEvent<'_>) -> Result<EventId, StoreError> {
        self.record_at(event, now_ms())
    }

    /// Append one decision with an explicit timestamp (milliseconds since the epoch).
    pub fn record_at(&self, event: &NewEvent<'_>, ts_ms: i64) -> Result<EventId, StoreError> {
        // Every text is redacted here, in one place, so each writer (guard,
        // proxy) and the export built from the rows are covered. That includes
        // the host, session and call ids and the tool name: a host payload or
        // an agent can put a secret in any of them. [`Store::session`] redacts
        // its argument the same way, so a session is still found by its id.
        let secrets = &self.secrets;
        let host = secrets.redact(event.host);
        let session_id = secrets.redact(event.session_id);
        let call_id = event.call_id.map(|c| secrets.redact(c));
        let tool = secrets.redact(event.tool);
        let action_json = match event.action {
            Some(action) => {
                serde_json::to_string(&secrets.redact_value(serde_json::to_value(action)?))?
            }
            None => "null".to_owned(),
        };
        let reasons: Vec<String> = event
            .decision
            .reasons
            .iter()
            .map(|r| secrets.redact(r))
            .collect();
        let cwd = event.cwd.map(|c| secrets.redact(c));
        let rules = serde_json::to_string(&event.decision.rules)?;
        let reasons = serde_json::to_string(&reasons)?;
        // Every event from version 12 on carries the key's MAC: without the
        // key nothing is recorded (ADR-101).
        let key = self.key.as_ref().ok_or(StoreError::KeyMissing)?;
        // Reading the newest hash and appending must be one step, or two
        // concurrent `guard` processes would link to the same event and fork
        // the chain. `BEGIN IMMEDIATE` takes the write lock up front (waiting up
        // to the busy timeout); dropping the transaction on error rolls back.
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let (id, prev_hash) = chain::next_link(&tx, key)?;
        // An event at or before where the key says keyed events start would
        // pass as older than the key: the log lost events since it was made.
        if id <= key.after().0 {
            return Err(StoreError::KeyAhead {
                newest: EventId(id - 1),
                after: key.after(),
            });
        }
        // Nor on top of events before the key that were rewritten (or dropped
        // with every keyed one after them): the start must be as it was.
        chain::check_key_start(&tx, key)?;
        let fields = chain::Fields {
            id,
            ts_ms,
            host: &host,
            session_id: &session_id,
            call_id: call_id.as_deref(),
            cwd: cwd.as_deref(),
            tool: &tool,
            action: &action_json,
            verdict: event.decision.verdict.as_str(),
            rules: &rules,
            reasons: &reasons,
            latency_us: i64::try_from(event.latency_us).unwrap_or(i64::MAX),
            prev_hash: &prev_hash,
        };
        let hash = fields.hash();
        tx.execute(
            "INSERT INTO events (id, ts_ms, host, session_id, call_id, cwd, tool, action, verdict, rules, reasons, latency_us, prev_hash, hash, mac, phases_us)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                fields.id,
                fields.ts_ms,
                fields.host,
                fields.session_id,
                fields.call_id,
                fields.cwd,
                fields.tool,
                fields.action,
                fields.verdict,
                fields.rules,
                fields.reasons,
                fields.latency_us,
                fields.prev_hash,
                hash,
                key.mac(&hash),
                self.phases_cell(),
            ],
        )?;
        if self.from_package {
            package::mark(&tx, id)?;
        }
        tx.commit()?;
        Ok(EventId(id))
    }

    /// One event by id.
    pub fn get(&self, id: EventId) -> Result<Option<Event>, StoreError> {
        self.conn
            .query_row(
                &format!("{} WHERE id = ?1", self.select()),
                params![id.0],
                row_to_event,
            )
            .optional()
            .map_err(Into::into)
    }

    /// All events of one session, oldest first. `session_id` is matched as
    /// [`Store::record`] stored it, redacted.
    pub fn session(&self, session_id: &str) -> Result<Vec<Event>, StoreError> {
        let mut stmt = self.conn.prepare(&format!(
            "{} WHERE session_id = ?1 ORDER BY id",
            self.select()
        ))?;
        let session_id = self.secrets.redact(session_id);
        let rows = stmt.query_map(params![session_id], row_to_event)?;
        rows.collect::<Result<_, _>>().map_err(Into::into)
    }

    /// Number of stored events.
    pub fn count(&self) -> Result<u64, StoreError> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
        Ok(u64::try_from(n).unwrap_or_default())
    }

    /// The id of the newest event, if any. Ids only grow, so an event recorded
    /// later has a larger one whatever the clock says.
    pub fn latest_id(&self) -> Result<Option<EventId>, StoreError> {
        let id: Option<i64> = self
            .conn
            .query_row("SELECT MAX(id) FROM events", [], |r| r.get(0))?;
        Ok(id.map(EventId))
    }
}

pub(crate) fn row_to_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<Event> {
    fn decode<T: serde::de::DeserializeOwned>(
        row: &rusqlite::Row<'_>,
        index: usize,
    ) -> rusqlite::Result<T> {
        let text: String = row.get(index)?;
        serde_json::from_str(&text).map_err(|e| json_error(e, row))
    }
    // A row whose action cell cannot be decoded (corrupt or hand-edited) still
    // reports its verdict, rules and reasons instead of failing the whole
    // query, and says that its action is unreadable.
    let decoded: Result<Option<Action>, _> = decode(row, 7);
    let action_unreadable = decoded.is_err();
    let verdict_text: String = row.get(8)?;
    let verdict = verdict_text.parse::<Verdict>().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(e))
    })?;
    Ok(Event {
        id: EventId(row.get(0)?),
        ts_ms: row.get(1)?,
        host: row.get(2)?,
        session_id: row.get(3)?,
        call_id: row.get(4)?,
        cwd: row.get(5)?,
        tool: row.get(6)?,
        action: decoded.unwrap_or(None),
        action_unreadable,
        verdict,
        rules: decode(row, 9)?,
        reasons: decode(row, 10)?,
        latency_us: row.get(11)?,
        prev_hash: row.get(12)?,
        hash: row.get(13)?,
        phases_us: phases::decode(row.get::<_, Option<String>>(14)?.as_deref()),
    })
}

fn json_error(e: serde_json::Error, row: &rusqlite::Row<'_>) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        row.as_ref().column_count(),
        rusqlite::types::Type::Text,
        Box::new(e),
    )
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Create the database file owner-only before `SQLite` opens it. `SQLite` gives the
/// `-wal` and `-shm` files the main file's permissions, so the whole log stays
/// unreadable to other users; an existing file is tightened.
fn create_owner_only(path: &Path) -> Result<(), StoreError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(0o600);
        options.open(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    options.open(path)?;
    Ok(())
}

#[cfg(test)]
mod tests;
