//! Data labels that follow a file (ADR-140): the labels a session held when
//! it wrote a file, so a later session that reads the file, or sends it, is
//! labelled as if it had read the source itself; and the labels each session
//! took in that way.
//!
//! A lookup for running sessions, as `session_writes.rs` is, so it is
//! bounded: adding a row removes those older than [`MAX_AGE_MS`] and all but
//! the newest [`MAX_ROWS`] (every [`PRUNE_EVERY`] rows). A file whose row was
//! removed carries no label, as a file written before this table does. Rows
//! are keyed by the content's hash where it is known, so a file changed since
//! no longer matches its row; that check is the caller's (it reads files).

use rusqlite::{OptionalExtension as _, Transaction, TransactionBehavior, params};

use super::{EventId, Store, StoreError, now_ms, schema};

/// Rows older than this are removed: 30 days, as for the files sessions wrote.
pub(super) const MAX_AGE_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// At most this many rows are kept, the newest first.
pub(super) const MAX_ROWS: i64 = 20_000;

/// Rows past the bounds are removed when a new row's id passes a multiple of this.
const PRUNE_EVERY: i64 = 64;

/// At most this many labelled files are returned by [`Store::labelled_under`].
pub const MAX_LABELLED_FILES: usize = 64;

/// What a row records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileLabelKind {
    /// A session holding the labels wrote the file; with no label, a write
    /// that leaves the file without the labels an earlier row gave it.
    Write,
    /// A session read or sent a labelled file and took in its labels.
    Read,
}

impl FileLabelKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Write => "write",
            Self::Read => "read",
        }
    }
}

/// A row to append. Its texts are redacted as an event's are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewFileLabels {
    /// What the row records.
    pub kind: FileLabelKind,
    /// The file, in the caller's lookup form.
    pub path: String,
    /// Lowercase hex SHA-256 of what the write leaves, when known; `None`
    /// for a read, or a write whose content is not known (a shell write),
    /// whose labels then stay with whatever the file holds.
    pub sha256: Option<String>,
    /// The label names (`secret`, `private`, `mcp:<server>`, …).
    pub labels: Vec<String>,
    /// What brought them in, for reasons.
    pub source: String,
}

/// The newest write row of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLabels {
    /// The file, as stored (redacted).
    pub path: String,
    /// The session that wrote it.
    pub session_id: String,
    /// The hash of what it wrote, when known.
    pub sha256: Option<String>,
    /// The labels it holds; empty when the newest write left none.
    pub labels: Vec<String>,
    /// What brought them in.
    pub source: String,
}

impl Store {
    /// The schema has the `file_labels` table (version 14).
    fn file_labels_kept(&self) -> bool {
        self.version >= schema::FILE_LABELS_VERSION
    }

    /// Whether any row exists; when none does, a session that holds no label
    /// has nothing to look up or record.
    pub fn has_file_labels(&self) -> Result<bool, StoreError> {
        if !self.file_labels_kept() {
            return Ok(false);
        }
        let found: Option<i64> = self
            .conn
            .prepare_cached("SELECT 1 FROM file_labels LIMIT 1")?
            .query_row([], |r| r.get(0))
            .optional()?;
        Ok(found.is_some())
    }

    /// The newest write row of `path`, if any.
    pub fn file_labels(&self, path: &str) -> Result<Option<FileLabels>, StoreError> {
        if !self.file_labels_kept() {
            return Ok(None);
        }
        let path = self.secrets.redact(path);
        let row = self
            .conn
            .prepare_cached(
                "SELECT path, session_id, sha256, labels, source FROM file_labels
                 WHERE path = ?1 AND kind = 'write' ORDER BY id DESC LIMIT 1",
            )?
            .query_row(params![path], row_of)
            .optional()?;
        Ok(row)
    }

    /// The files under the folder `prefix` (in lookup form, without a
    /// trailing `/`) whose newest write row holds labels, newest first, at
    /// most [`MAX_LABELLED_FILES`]: what a publish of that folder may send.
    pub fn labelled_under(&self, prefix: &str) -> Result<Vec<FileLabels>, StoreError> {
        if !self.file_labels_kept() {
            return Ok(Vec::new());
        }
        let prefix = self.secrets.redact(prefix.trim_end_matches('/'));
        // `/` sorts just before `0`: every path below the folder, and no other
        let low = format!("{prefix}/");
        let high = format!("{prefix}0");
        let mut stmt = self.conn.prepare_cached(
            "SELECT path, session_id, sha256, labels, source FROM file_labels AS f
             WHERE kind = 'write' AND path >= ?1 AND path < ?2
               AND id = (SELECT MAX(id) FROM file_labels
                         WHERE path = f.path AND kind = 'write')
               AND labels != ''
             ORDER BY id DESC LIMIT ?3",
        )?;
        let limit = i64::try_from(MAX_LABELLED_FILES).unwrap_or(i64::MAX);
        let rows = stmt.query_map(params![low, high, limit], row_of)?;
        rows.collect::<Result<_, _>>().map_err(Into::into)
    }

    /// The labels `session_id` on `host` took in from files, each with what
    /// brought it in, the first source of each label kept.
    pub fn session_file_labels(
        &self,
        session_id: &str,
        host: &str,
    ) -> Result<Vec<(String, String)>, StoreError> {
        if !self.file_labels_kept() {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare_cached(
            "SELECT labels, source FROM file_labels
             WHERE session_id = ?1 AND host = ?2 AND kind = 'read' ORDER BY id",
        )?;
        let rows = stmt.query_map(
            params![self.secrets.redact(session_id), self.secrets.redact(host)],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )?;
        let mut out: Vec<(String, String)> = Vec::new();
        for row in rows {
            let (labels, source) = row?;
            for name in split(&labels) {
                if !out.iter().any(|(known, _)| *known == name) {
                    out.push((name, source.clone()));
                }
            }
        }
        Ok(out)
    }

    /// Append `rows`, which the call recorded as `event` of `session_id` on
    /// `host` produced, in one transaction, and remove rows past the bounds.
    pub fn add_file_labels(
        &self,
        event: EventId,
        host: &str,
        session_id: &str,
        rows: &[NewFileLabels],
    ) -> Result<(), StoreError> {
        if rows.is_empty() || !self.file_labels_kept() {
            return Ok(());
        }
        let secrets = &self.secrets;
        let host = secrets.redact(host);
        let session_id = secrets.redact(session_id);
        let ts_ms = now_ms();
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        for row in rows {
            tx.execute(
                "INSERT INTO file_labels
                 (event_id, ts_ms, host, session_id, kind, path, sha256, labels, source)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    event.0,
                    ts_ms,
                    host,
                    session_id,
                    row.kind.as_str(),
                    secrets.redact(&row.path),
                    row.sha256,
                    secrets.redact(&row.labels.join("\n")),
                    secrets.redact(&row.source),
                ],
            )?;
        }
        let newest = tx.last_insert_rowid();
        if newest % PRUNE_EVERY < i64::try_from(rows.len()).unwrap_or(i64::MAX) {
            tx.execute(
                "DELETE FROM file_labels WHERE ts_ms < ?1",
                params![ts_ms.saturating_sub(MAX_AGE_MS)],
            )?;
            tx.execute(
                "DELETE FROM file_labels WHERE id <= ?1 - ?2",
                params![newest, MAX_ROWS],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

fn row_of(r: &rusqlite::Row<'_>) -> rusqlite::Result<FileLabels> {
    let labels: String = r.get(3)?;
    Ok(FileLabels {
        path: r.get(0)?,
        session_id: r.get(1)?,
        sha256: r.get(2)?,
        labels: split(&labels),
        source: r.get(4)?,
    })
}

fn split(labels: &str) -> Vec<String> {
    labels
        .split('\n')
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}
