//! Where the chain and the audit key start, as [`Store::verify_chain`] and
//! a writer take them: the last event from before the chain, and the event
//! the audit key was made after (ADR-101).

use rusqlite::{OptionalExtension, params};

use super::BreakKind;
use crate::ChainKey;
use crate::store::{EventId, Store, StoreError};

impl Store {
    /// The last event written before the hash chain existed, which may carry
    /// no hash. The `meta` mark version 2 left is in the file being checked,
    /// so whoever can write the file can move it; with the audit key it is
    /// capped at the key's own start ([`ChainKey::after`]), which the key file
    /// holds: every event after the key must be chained whatever the mark
    /// says, and a key made on an empty log allows no unchained event at all.
    /// Below the key's start, chained events stay pinned by the key's record
    /// of that event's hash ([`key_start`]).
    pub(super) fn legacy_last_id(&self) -> Result<i64, StoreError> {
        let marked: i64 = self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'legacy_last_id'",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        Ok(match self.chain_key() {
            Some(key) => marked.min(key.after().0),
            None => marked,
        })
    }
}

/// What became of the event an audit key was made after.
pub(in crate::store) enum KeyStart {
    /// It is there with the hash the key recorded (or the key starts at 0).
    Holds,
    /// It is gone: the log ends before it, or it was deleted.
    Missing,
    /// It has another hash.
    Changed,
}

impl KeyStart {
    pub(super) fn break_kind(&self) -> Option<BreakKind> {
        match self {
            Self::Holds => None,
            Self::Missing => Some(BreakKind::Truncated),
            Self::Changed => Some(BreakKind::KeyStartChanged),
        }
    }
}

/// Look up the event `key` was made after.
pub(in crate::store) fn key_start(
    conn: &rusqlite::Connection,
    key: &ChainKey,
) -> Result<KeyStart, StoreError> {
    let after = key.after().0;
    if after == 0 {
        return Ok(KeyStart::Holds);
    }
    let stored: Option<Option<String>> = conn
        .query_row(
            "SELECT hash FROM events WHERE id = ?1",
            params![after],
            |r| r.get(0),
        )
        .optional()?;
    Ok(match stored {
        None => KeyStart::Missing,
        Some(hash) if hash.as_deref() == key.after_hash() => KeyStart::Holds,
        Some(_) => KeyStart::Changed,
    })
}

/// [`key_start`] for a writer: an error unless the start holds.
pub(in crate::store) fn check_key_start(
    conn: &rusqlite::Connection,
    key: &ChainKey,
) -> Result<(), StoreError> {
    match key_start(conn, key)? {
        KeyStart::Holds => Ok(()),
        KeyStart::Missing => {
            let newest: Option<i64> =
                conn.query_row("SELECT MAX(id) FROM events", [], |r| r.get(0))?;
            Err(StoreError::KeyAhead {
                newest: EventId(newest.unwrap_or(0)),
                after: key.after(),
            })
        }
        KeyStart::Changed => Err(StoreError::KeyStartChanged { after: key.after() }),
    }
}
