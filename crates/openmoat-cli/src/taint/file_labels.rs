//! Data labels that follow a file across sessions (ADR-140).
//!
//! A file a session wrote while it held labels (ADR-126) keeps them, by its
//! path and the hash of what the write left where that is known; a later
//! session that reads the file, or publishes the project that holds it,
//! takes them in, as if it had read the source itself. The call that does
//! takes them in at once, so a read and a send in one command (`curl -T
//! notes.txt …`) is decided with them. A whole-file rewrite by a session that
//! holds none clears them, and so does any change where the hash is known: a
//! row whose hash the file no longer has is not read.
//!
//! Turned off with file provenance (`taint: { provenance: false }`).

use anyhow::{Context as _, Result};
use openmoat_audit::{FileLabelKind, NewFileLabels, SessionWrite, Store};
use openmoat_core::{CompiledPolicy, TaintLabel, TaintSettings};

use super::provenance::{Call, Files, holds, key};
use crate::realpath::FsPathResolver;

/// Longest `source` a row keeps.
const MAX_SOURCE_CHARS: usize = 300;

/// What one call does with labelled files.
#[derive(Debug, Default)]
pub struct Found {
    /// The rows to append with the call's event.
    pub rows: Vec<NewFileLabels>,
    /// The labels the call takes in from files it reads or publishes, which
    /// its own decision already carries.
    pub taken: Vec<TaintLabel>,
}

/// The labels `call` takes in from labelled files it reads (`files.reads`)
/// or, when it publishes files (`git push`), from those of its project; and
/// the rows its writes (`written`) leave, carrying every label the session
/// holds, the call's own reads' included. No file is looked up while no row
/// exists at all.
pub fn observe(
    store: &Store,
    policy: &CompiledPolicy<'_>,
    call: &Call<'_>,
    files: &Files,
    written: &[SessionWrite],
) -> Result<Found> {
    let mut found = Found::default();
    if !TaintSettings::provenance_on(policy.policy().taint.as_ref()) {
        return Ok(found);
    }
    let held = call.taint.label_set();
    let rows = store.has_file_labels().context(READING)?;
    if rows {
        let ci = policy.context().case_insensitive_paths;
        for path in &files.reads {
            let path = key(path, ci);
            found.take(store.file_labels(&path).context(READING)?);
        }
        if let Some(project) = &policy.context().project
            && policy.publishes_files(call.action, &FsPathResolver)
        {
            for row in store.labelled_under(&key(project, ci)).context(READING)? {
                found.take(Some(row));
            }
        }
    }
    if written.is_empty() {
        return Ok(found);
    }
    let cwd = &policy.context().cwd;
    let own = policy
        .exposure(call.action, cwd, &FsPathResolver)
        .label_set();
    let mut carried: Vec<TaintLabel> = Vec::new();
    for label in held.into_iter().chain(found.taken.clone()).chain(own) {
        if !carried.iter().any(|known| known.name == label.name) {
            carried.push(label);
        }
    }
    for write in written {
        let row = if let Some(first) = carried.first() {
            Some(NewFileLabels {
                kind: FileLabelKind::Write,
                path: write.path.clone(),
                sha256: write.sha256.clone(),
                labels: carried.iter().map(|l| l.name.clone()).collect(),
                source: clip(&format!(
                    "which session {} wrote while it held data from {} ({})",
                    call.session, first.name, first.source
                )),
            })
        } else {
            // A whole-file rewrite by a session that holds no label leaves
            // what it wrote and nothing else; a partial one may keep the rest.
            let rewrites = rows && call.content.is_some() && write.sha256.is_some();
            let labelled = rewrites
                && store
                    .file_labels(&write.path)
                    .context(READING)?
                    .is_some_and(|row| !row.labels.is_empty());
            (rewrites && labelled).then(|| NewFileLabels {
                kind: FileLabelKind::Write,
                path: write.path.clone(),
                sha256: write.sha256.clone(),
                labels: Vec::new(),
                source: String::new(),
            })
        };
        found.rows.extend(row);
    }
    Ok(found)
}

const READING: &str = "reading the labels of files from the audit log";

impl Found {
    /// Take in the labels of `row`, a file's newest write row, when it holds
    /// some and the file still holds what that write left.
    fn take(&mut self, row: Option<openmoat_audit::FileLabels>) {
        let Some(row) = row.filter(|row| !row.labels.is_empty()) else {
            return;
        };
        if self.rows.iter().any(|r| r.path == row.path) || !holds(&row.path, row.sha256.as_deref())
        {
            return;
        }
        let source = clip(&format!("read {}, {}", row.path, row.source));
        for name in &row.labels {
            if !self.taken.iter().any(|l| l.name == *name) {
                self.taken.push(TaintLabel {
                    name: name.clone(),
                    source: source.clone(),
                });
            }
        }
        self.rows.push(NewFileLabels {
            kind: FileLabelKind::Read,
            path: row.path,
            sha256: None,
            labels: row.labels,
            source,
        });
    }
}

fn clip(text: &str) -> String {
    match text.char_indices().nth(MAX_SOURCE_CHARS) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// The labels `session` on `host` took in from files in earlier calls, for
/// its fold (`of_session`): looked up each call, never cached, as file
/// provenance is.
pub fn of_session(
    store: &Store,
    policy: &CompiledPolicy<'_>,
    session: &str,
    host: &str,
) -> Result<Vec<TaintLabel>> {
    if !TaintSettings::provenance_on(policy.policy().taint.as_ref()) {
        return Ok(Vec::new());
    }
    Ok(store
        .session_file_labels(session, host)
        .context(READING)?
        .into_iter()
        .map(|(name, source)| TaintLabel { name, source })
        .collect())
}

#[cfg(test)]
mod tests;
