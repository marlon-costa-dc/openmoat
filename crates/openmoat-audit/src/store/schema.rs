//! Schema versions and the migration ladder.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::StoreError;

/// Schema version this build writes, kept in `PRAGMA user_version`.
pub(super) const SCHEMA_VERSION: i64 = 14;

/// The first version with the hash chain ([`V2`]).
pub(super) const CHAIN_VERSION: i64 = 2;
/// The first version with file provenance ([`V4`]).
pub(super) const PROVENANCE_VERSION: i64 = 4;
/// The first version with the files each session wrote ([`V5`]).
pub(super) const SESSION_WRITES_VERSION: i64 = 5;
/// The first version with the hook's MCP call decisions ([`V6`]).
pub(super) const MCP_TICKETS_VERSION: i64 = 6;
/// The first version that keeps, with each file a session wrote, the state of
/// the file before the write ([`V7`]).
pub(super) const WRITE_BEFORE_VERSION: i64 = 7;
/// The first version with the pieces of MCP tool results ([`V9`]).
pub(super) const MCP_FLOW_VERSION: i64 = 9;
/// The first version with the fingerprints of untrusted content each session
/// read ([`V10`]).
pub(super) const INJECTED_INPUTS_VERSION: i64 = 10;
/// The first version that marks the events a package from an agent's own
/// plugin channel decided ([`V11`]).
pub(super) const PACKAGE_EVENTS_VERSION: i64 = 11;
/// The first version whose events carry the audit key's MAC ([`V12`]).
pub(super) const KEYED_VERSION: i64 = 12;
/// The first version whose events carry the guard's step times ([`V13`]).
pub(super) const PHASES_VERSION: i64 = 13;
/// The first version with the data labels files carry ([`V14`]).
pub(super) const FILE_LABELS_VERSION: i64 = 14;

/// Version 1: the events table.
const V1: &str = "
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY,
    ts_ms       INTEGER NOT NULL,
    host        TEXT    NOT NULL,
    session_id  TEXT    NOT NULL,
    call_id     TEXT,
    cwd         TEXT,
    tool        TEXT    NOT NULL,
    action      TEXT    NOT NULL,
    verdict     TEXT    NOT NULL CHECK (verdict IN ('allow','ask','deny')),
    rules       TEXT    NOT NULL,
    reasons     TEXT    NOT NULL,
    latency_us  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS events_session ON events(session_id, id);
CREATE INDEX IF NOT EXISTS events_ts ON events(ts_ms);
";

/// Version 2: the hash chain (`chain.rs`). Rows already present are not hashed:
/// they were written without protection, and hashing them now would vouch for
/// whatever they contain today. `legacy_last_id` records where they end, so a
/// later event without a hash is reported instead of passing as old.
const V2: &str = "
ALTER TABLE events ADD COLUMN prev_hash TEXT;
ALTER TABLE events ADD COLUMN hash TEXT;
CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
INSERT INTO meta (key, value) VALUES ('legacy_last_id', COALESCE((SELECT MAX(id) FROM events), 0));
";

/// Version 3: the `defer` verdict (ADR-025), by [`widen_check`]. [`V3_REBUILD`] is
/// the fallback for a table whose `CHECK` is not the text this ladder wrote.
const V3: Widening = Widening {
    table: "events",
    from: "CHECK (verdict IN ('allow','ask','deny'))",
    to: "CHECK (verdict IN ('allow','defer','ask','deny'))",
};

/// Version 3 by a rebuild: every row keeps its id, values and hashes, so the
/// chain still verifies, but every row is copied.
const V3_REBUILD: &str = "
CREATE TABLE events_v3 (
    id          INTEGER PRIMARY KEY,
    ts_ms       INTEGER NOT NULL,
    host        TEXT    NOT NULL,
    session_id  TEXT    NOT NULL,
    call_id     TEXT,
    cwd         TEXT,
    tool        TEXT    NOT NULL,
    action      TEXT    NOT NULL,
    verdict     TEXT    NOT NULL CHECK (verdict IN ('allow','defer','ask','deny')),
    rules       TEXT    NOT NULL,
    reasons     TEXT    NOT NULL,
    latency_us  INTEGER NOT NULL,
    prev_hash   TEXT,
    hash        TEXT
);
INSERT INTO events_v3 (id, ts_ms, host, session_id, call_id, cwd, tool, action, verdict, rules,
                       reasons, latency_us, prev_hash, hash)
    SELECT id, ts_ms, host, session_id, call_id, cwd, tool, action, verdict, rules,
           reasons, latency_us, prev_hash, hash FROM events;
DROP TABLE events;
ALTER TABLE events_v3 RENAME TO events;
CREATE INDEX events_session ON events(session_id, id);
CREATE INDEX events_ts ON events(ts_ms);
";

/// Version 4: file provenance (ADR-029, `provenance.rs`). Rows are only
/// appended: the triggers refuse an update or a delete, so a later row, never
/// an edit, is what changes a file's provenance. `IF NOT EXISTS`: a database
/// whose version was set back by hand still migrates.
const V4: &str = "
CREATE TABLE IF NOT EXISTS provenance (
    id          INTEGER PRIMARY KEY,
    event_id    INTEGER NOT NULL,
    ts_ms       INTEGER NOT NULL,
    host        TEXT    NOT NULL,
    session_id  TEXT    NOT NULL,
    kind        TEXT    NOT NULL CHECK (kind IN ('tainted-write','clean-write','tainted-read')),
    path        TEXT    NOT NULL,
    sha256      TEXT,
    source      TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS provenance_path ON provenance(path, id);
CREATE INDEX IF NOT EXISTS provenance_session ON provenance(session_id, host, id);
CREATE TRIGGER IF NOT EXISTS provenance_no_update BEFORE UPDATE ON provenance
    BEGIN SELECT RAISE(ABORT, 'provenance rows are append-only'); END;
CREATE TRIGGER IF NOT EXISTS provenance_no_delete BEFORE DELETE ON provenance
    BEGIN SELECT RAISE(ABORT, 'provenance rows are append-only'); END;
";

/// Version 5: the files each session wrote (ADR-039, `session_writes.rs`).
/// One row per file and session, replaced when the session writes the file
/// again; rows older than a bound or past a row limit are removed when a row
/// is added, so the table stays small. `IF NOT EXISTS`, as for [`V4`].
const V5: &str = "
CREATE TABLE IF NOT EXISTS session_writes (
    id          INTEGER PRIMARY KEY,
    event_id    INTEGER NOT NULL,
    ts_ms       INTEGER NOT NULL,
    host        TEXT    NOT NULL,
    session_id  TEXT    NOT NULL,
    path        TEXT    NOT NULL,
    sha256      TEXT,
    UNIQUE (host, session_id, path)
);
CREATE INDEX IF NOT EXISTS session_writes_ts ON session_writes(ts_ms);
";

/// Version 6: the MCP calls the hook let through, which `openmoat mcp proxy`
/// matches the calls it relays against (ADR-045, `mcp_tickets.rs`). A lookup
/// like [`V5`]: each row is removed when the proxy takes it or when it is an
/// hour old. `IF NOT EXISTS`, as for [`V4`].
const V6: &str = "
CREATE TABLE IF NOT EXISTS mcp_tickets (
    id                INTEGER PRIMARY KEY,
    event_id          INTEGER NOT NULL,
    ts_ms             INTEGER NOT NULL,
    host              TEXT    NOT NULL,
    session_id        TEXT    NOT NULL,
    call_id           TEXT,
    tool              TEXT    NOT NULL,
    arguments_sha256  TEXT    NOT NULL,
    verdict           TEXT    NOT NULL CHECK (verdict IN ('allow','defer','ask'))
);
CREATE INDEX IF NOT EXISTS mcp_tickets_arguments ON mcp_tickets(arguments_sha256, id);
CREATE INDEX IF NOT EXISTS mcp_tickets_ts ON mcp_tickets(ts_ms);
";

/// Version 7: the hash of a file as it was when a call that writes it was
/// decided, beside the hash of what the call writes (`session_writes.rs`), so
/// a later call can tell that the write ran and changed the file (ADR-048).
/// Added to the table only when it is not there yet: a database whose version
/// was set back by hand still migrates, as for [`V4`].
const V7: &str = "
ALTER TABLE session_writes ADD COLUMN before_sha256 TEXT;
";

/// Version 8: the `review` verdict, called `ask` before (ADR-053). New rows
/// record `review`; rows already written keep `ask`, which every reader takes
/// as `review`, because the chain hashes the stored text and rewriting a row
/// would break it. Both `CHECK`s are widened in place by [`widen_check`]: no
/// row is copied, so the step takes the same few milliseconds on a log of a
/// million rows as on an empty one. The guard is what opens the log after an
/// upgrade, inside its time budget; a rebuild there (0.14.0 did one) took
/// minutes on a large log and denied every call while it ran.
const V8: [Widening; 2] = [
    Widening {
        table: "events",
        from: "CHECK (verdict IN ('allow','defer','ask','deny'))",
        to: "CHECK (verdict IN ('allow','defer','review','ask','deny'))",
    },
    Widening {
        table: "mcp_tickets",
        from: "CHECK (verdict IN ('allow','defer','ask'))",
        to: "CHECK (verdict IN ('allow','defer','review','ask'))",
    },
];

/// Version 8's `events` by a rebuild, the fallback of [`V8`] for a table whose
/// `CHECK` is not the text this ladder wrote: each row keeps its id, values and
/// hashes, so the chain still verifies.
const V8_REBUILD_EVENTS: &str = "
CREATE TABLE events_v8 (
    id          INTEGER PRIMARY KEY,
    ts_ms       INTEGER NOT NULL,
    host        TEXT    NOT NULL,
    session_id  TEXT    NOT NULL,
    call_id     TEXT,
    cwd         TEXT,
    tool        TEXT    NOT NULL,
    action      TEXT    NOT NULL,
    verdict     TEXT    NOT NULL CHECK (verdict IN ('allow','defer','review','ask','deny')),
    rules       TEXT    NOT NULL,
    reasons     TEXT    NOT NULL,
    latency_us  INTEGER NOT NULL,
    prev_hash   TEXT,
    hash        TEXT
);
INSERT INTO events_v8 (id, ts_ms, host, session_id, call_id, cwd, tool, action, verdict, rules,
                       reasons, latency_us, prev_hash, hash)
    SELECT id, ts_ms, host, session_id, call_id, cwd, tool, action, verdict, rules,
           reasons, latency_us, prev_hash, hash FROM events;
DROP TABLE events;
ALTER TABLE events_v8 RENAME TO events;
CREATE INDEX events_session ON events(session_id, id);
CREATE INDEX events_ts ON events(ts_ms);
";

/// Version 8's `mcp_tickets` by a rebuild, as [`V8_REBUILD_EVENTS`].
const V8_REBUILD_TICKETS: &str = "
CREATE TABLE mcp_tickets_v8 (
    id                INTEGER PRIMARY KEY,
    event_id          INTEGER NOT NULL,
    ts_ms             INTEGER NOT NULL,
    host              TEXT    NOT NULL,
    session_id        TEXT    NOT NULL,
    call_id           TEXT,
    tool              TEXT    NOT NULL,
    arguments_sha256  TEXT    NOT NULL,
    verdict           TEXT    NOT NULL CHECK (verdict IN ('allow','defer','review','ask'))
);
INSERT INTO mcp_tickets_v8 (id, event_id, ts_ms, host, session_id, call_id, tool,
                            arguments_sha256, verdict)
    SELECT id, event_id, ts_ms, host, session_id, call_id, tool, arguments_sha256, verdict
    FROM mcp_tickets;
DROP TABLE mcp_tickets;
ALTER TABLE mcp_tickets_v8 RENAME TO mcp_tickets;
CREATE INDEX mcp_tickets_arguments ON mcp_tickets(arguments_sha256, id);
CREATE INDEX mcp_tickets_ts ON mcp_tickets(ts_ms);
";

/// Version 9: the pieces of the MCP tool results each session received, by
/// server (ADR-058, `mcp_flow.rs`). A lookup like [`V6`]: rows hold hashes,
/// never text, and are removed by age and past a row limit per session.
/// `IF NOT EXISTS`, as for [`V4`].
const V9: &str = "
CREATE TABLE IF NOT EXISTS mcp_flow (
    id          INTEGER PRIMARY KEY,
    ts_ms       INTEGER NOT NULL,
    host        TEXT    NOT NULL,
    session_id  TEXT    NOT NULL,
    server      TEXT    NOT NULL,
    piece       TEXT    NOT NULL,
    UNIQUE (host, session_id, server, piece)
);
CREATE INDEX IF NOT EXISTS mcp_flow_piece ON mcp_flow(host, session_id, piece);
CREATE INDEX IF NOT EXISTS mcp_flow_ts ON mcp_flow(ts_ms);
";

/// Version 10: keyed fingerprints of the distinctive parts of untrusted content
/// each session read (ADR-057, `injected_inputs.rs`). A lookup like [`V5`]:
/// one row per fingerprint and session, bounded per session and in all.
/// `IF NOT EXISTS`, as for [`V4`].
const V10: &str = "
CREATE TABLE IF NOT EXISTS injected_inputs (
    id          INTEGER PRIMARY KEY,
    ts_ms       INTEGER NOT NULL,
    host        TEXT    NOT NULL,
    session_id  TEXT    NOT NULL,
    fingerprint TEXT    NOT NULL,
    source      TEXT    NOT NULL,
    UNIQUE (host, session_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS injected_inputs_ts ON injected_inputs(ts_ms);
";

/// Version 11: the events `openmoat guard --plugin` decided (ADR-099), one row
/// each, written in the event's own transaction. They come from a package of
/// the agent's own channel, not from `openmoat init`'s hook or plugin, so they
/// never count as `init`'s plugin having loaded (`seen.rs`). A row is an id
/// only; the event itself stays in the chain. `IF NOT EXISTS`, as for [`V4`].
const V11: &str = "
CREATE TABLE IF NOT EXISTS package_events (
    event_id    INTEGER PRIMARY KEY
);
";

/// Version 12: the audit key's MAC of each event (ADR-101, `key.rs`). Rows
/// already present get none: a MAC made now would vouch for whatever they hold
/// today, as [`V2`] says of hashes. They keep verifying under the unkeyed chain,
/// and `unkeyed_last_id` records where they end, for a reader without the key;
/// the key file keeps its own copy, which is the one that counts. Adding a
/// column copies no row. Added only when it is not there yet, as for [`V7`].
const V12: &str = "
ALTER TABLE events ADD COLUMN mac TEXT;
";

/// Version 12's mark of where the unkeyed events end, as [`V12`] says, and the
/// trigger that refuses an event past it without a MAC. A process of an older
/// build that opened the log before the upgrade (a long-running `openmoat
/// proxy` or `openmoat mcp proxy`) still holds its handle and would append
/// events without one; refused, it fails closed as on any audit error, rather
/// than leaving rows the next verification reports as rewritten. An insert
/// that leaves the id to `SQLite` (`NEW.id` is then -1 before the insert) is
/// refused too.
const V12_MARK: &str = "
INSERT OR REPLACE INTO meta (key, value)
    VALUES ('unkeyed_last_id', COALESCE((SELECT MAX(id) FROM events), 0));
CREATE TRIGGER IF NOT EXISTS events_keyed BEFORE INSERT ON events
    WHEN NEW.mac IS NULL
     AND (NEW.id IS NULL OR NEW.id < 0
          OR NEW.id > COALESCE((SELECT value FROM meta WHERE key = 'unkeyed_last_id'), 0))
    BEGIN SELECT RAISE(ABORT, 'an audit event needs the audit key''s MAC (ADR-101): restart this OpenMoat process'); END;
";

/// Version 13: how long each step of `openmoat guard` took on the call, beside
/// `latency_us` (ADR-130, `phases.rs`). Rows already present get none, and
/// readers take a missing value as none. Outside the hash chain, so no chain
/// or MAC changes. Adding a column copies no row; added only when it is not
/// there yet, as for [`V7`].
const V13: &str = "
ALTER TABLE events ADD COLUMN phases_us TEXT;
";

/// Version 14: the data labels a file carries from the session that wrote it,
/// and those a session took in from files (ADR-140, `file_labels.rs`). A
/// lookup like [`V5`], bounded when a row is added. `IF NOT EXISTS`, as for
/// [`V4`].
const V14: &str = "
CREATE TABLE IF NOT EXISTS file_labels (
    id          INTEGER PRIMARY KEY,
    event_id    INTEGER NOT NULL,
    ts_ms       INTEGER NOT NULL,
    host        TEXT    NOT NULL,
    session_id  TEXT    NOT NULL,
    kind        TEXT    NOT NULL,
    path        TEXT    NOT NULL,
    sha256      TEXT,
    labels      TEXT    NOT NULL,
    source      TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS file_labels_path ON file_labels(path, id);
CREATE INDEX IF NOT EXISTS file_labels_session ON file_labels(session_id, host, id);
CREATE INDEX IF NOT EXISTS file_labels_ts ON file_labels(ts_ms);
";

/// A `CHECK` of one table that a step widens: `from` becomes `to`, which
/// accepts every value `from` accepts, and more.
struct Widening {
    table: &'static str,
    from: &'static str,
    to: &'static str,
}

/// Apply `step` without copying a row. `SQLite` keeps a table's definition as
/// text in `sqlite_master`, and changing a `CHECK` is a change it documents as
/// safe to make by editing that text (<https://sqlite.org/lang_altertable.html#otheralter>)
/// when every row already stored meets the new one, as each row meets a wider
/// one. So the step costs the same on a log of a million rows as on an empty one.
///
/// Returns `false`, having changed nothing, when the table's text does not
/// hold `from` exactly once (a table this ladder did not write): the caller
/// rebuilds the table instead. Returns `true` when it already holds `to`.
fn widen_check(tx: &Transaction<'_>, step: &Widening) -> Result<bool, StoreError> {
    let sql: Option<String> = tx
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [step.table],
            |r| r.get(0),
        )
        .optional()?;
    let Some(sql) = sql else {
        return Ok(false);
    };
    if sql.contains(step.to) {
        return Ok(true);
    }
    if sql.matches(step.from).count() != 1 {
        return Ok(false);
    }
    let widened = sql.replacen(step.from, step.to, 1);
    // A definition `SQLite` cannot parse would leave the database unreadable:
    // try it on a scratch database first, and rebuild instead if it fails.
    if Connection::open_in_memory()?
        .execute_batch(&widened)
        .is_err()
    {
        return Ok(false);
    }
    let schema_version: i64 = tx.pragma_query_value(None, "schema_version", |r| r.get(0))?;
    tx.pragma_update(None, "writable_schema", true)?;
    // Moving the schema version makes every other connection read the new
    // definition before its next statement.
    let edited = tx
        .execute(
            "UPDATE sqlite_master SET sql = ?1 WHERE type = 'table' AND name = ?2",
            params![widened, step.table],
        )
        .and_then(|_| tx.pragma_update(None, "schema_version", schema_version + 1));
    // `RESET` turns editing off again and makes this connection read the new
    // definition too; on an error the transaction rolls the edit back.
    tx.execute_batch("PRAGMA writable_schema = RESET")?;
    edited?;
    Ok(true)
}

/// Whether `table` has a column named `column`.
pub(super) fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, StoreError> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let names = stmt.query_map([], |r| r.get::<_, String>(1))?;
    for name in names {
        if name? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The `user_version` of the open database.
pub(super) fn version(conn: &Connection) -> Result<i64, StoreError> {
    Ok(conn.pragma_query_value(None, "user_version", |r| r.get(0))?)
}

/// Nothing to migrate for a database at `found`, at least [`SCHEMA_VERSION`]:
/// fine at that version, refused past it (a newer build's schema).
pub(super) fn too_new(found: i64) -> Result<(), StoreError> {
    if found > SCHEMA_VERSION {
        return Err(StoreError::SchemaTooNew {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    Ok(())
}

/// Bring the database to [`SCHEMA_VERSION`]. Several `moat guard` processes may
/// open an old database at once, so the version is re-read under the write lock
/// and each step runs at most once.
/// Returns whether this call added the audit key's MAC column, which only an
/// upgrade from before version 12 does (a version set back by hand keeps the
/// column).
pub(super) fn migrate(conn: &Connection) -> Result<bool, StoreError> {
    let found = version(conn)?;
    if found >= SCHEMA_VERSION {
        return too_new(found).map(|()| false);
    }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let found = version(&tx)?;
    if found >= SCHEMA_VERSION {
        // Another process migrated first, perhaps a newer build that went past
        // this one's version: what it wrote is read under the lock, so there is
        // nothing to recheck and no second pass.
        drop(tx);
        return too_new(found).map(|()| false);
    }
    let added_mac = climb(&tx, found, SCHEMA_VERSION)?;
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.commit()?;
    Ok(added_mac)
}

/// Run the ladder's steps past `found` up to and including `to`: [`migrate`]
/// climbs to [`SCHEMA_VERSION`]; the upgrade tests climb a new database only
/// to an older version, so it is laid out as that version's build laid it out.
/// Returns whether the climb added the audit key's MAC column.
fn climb(tx: &Transaction<'_>, found: i64, to: i64) -> Result<bool, StoreError> {
    let step = |v: i64| found < v && v <= to;
    let mut added_mac = false;
    if step(1) {
        tx.execute_batch(V1)?;
    }
    if step(CHAIN_VERSION) {
        tx.execute_batch(V2)?;
    }
    if step(3) && !widen_check(tx, &V3)? {
        tx.execute_batch(V3_REBUILD)?;
    }
    if step(PROVENANCE_VERSION) {
        tx.execute_batch(V4)?;
    }
    if step(SESSION_WRITES_VERSION) {
        tx.execute_batch(V5)?;
    }
    if step(MCP_TICKETS_VERSION) {
        tx.execute_batch(V6)?;
    }
    if step(WRITE_BEFORE_VERSION) && !has_column(tx, "session_writes", "before_sha256")? {
        tx.execute_batch(V7)?;
    }
    if step(8) {
        let [events, tickets] = &V8;
        if !widen_check(tx, events)? {
            tx.execute_batch(V8_REBUILD_EVENTS)?;
        }
        if !widen_check(tx, tickets)? {
            tx.execute_batch(V8_REBUILD_TICKETS)?;
        }
    }
    if step(MCP_FLOW_VERSION) {
        tx.execute_batch(V9)?;
    }
    if step(INJECTED_INPUTS_VERSION) {
        tx.execute_batch(V10)?;
    }
    if step(PACKAGE_EVENTS_VERSION) {
        tx.execute_batch(V11)?;
    }
    if step(KEYED_VERSION) {
        if !has_column(tx, "events", "mac")? {
            tx.execute_batch(V12)?;
            added_mac = true;
        }
        tx.execute_batch(V12_MARK)?;
    }
    if step(PHASES_VERSION) && !has_column(tx, "events", "phases_us")? {
        tx.execute_batch(V13)?;
    }
    if step(FILE_LABELS_VERSION) {
        tx.execute_batch(V14)?;
    }
    Ok(added_mac)
}

/// Lay out the new database `conn` as the build of schema `version` (1 to
/// [`SCHEMA_VERSION`]) did, by the same ladder steps, for the tests that open
/// a log an older build wrote.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn create_at(conn: &Connection, version: i64) -> Result<(), StoreError> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    climb(&tx, 0, version)?;
    tx.pragma_update(None, "user_version", version)?;
    tx.commit()?;
    Ok(())
}

/// The version-1 schema, for tests that open a database an older build wrote.
#[cfg(test)]
pub(super) fn create_v1(conn: &Connection) -> Result<(), StoreError> {
    create_at(conn, 1)
}
