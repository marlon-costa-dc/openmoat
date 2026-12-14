//! The data labels files carry (ADR-140): the newest write row wins, a folder's
//! range holds only its own files, a session's read rows add up, and a
//! version-13 database opens with the table empty.

use super::*;
use crate::store::file_labels::{MAX_AGE_MS, MAX_ROWS};

fn event(store: &Store, session: &str) -> EventId {
    let d = decision(Verdict::Allow, "project-fs", "ok");
    let action = Action::FsWrite {
        path: "/p/x.md".into(),
    };
    let mut e = sample(&d, &action);
    e.session_id = session;
    store.record(&e).unwrap()
}

fn row(kind: FileLabelKind, path: &str, labels: &[&str]) -> NewFileLabels {
    NewFileLabels {
        kind,
        path: path.to_owned(),
        sha256: Some("ab".to_owned()),
        labels: labels.iter().map(|l| (*l).to_owned()).collect(),
        source: format!("source of {path}"),
    }
}

#[test]
fn the_newest_write_of_a_file_is_its_labels() {
    let store = Store::open_in_memory().unwrap();
    assert!(!store.has_file_labels().unwrap());
    assert_eq!(store.file_labels("/p/x.md").unwrap(), None);
    let e = event(&store, "a");
    let rows = [row(
        FileLabelKind::Write,
        "/p/x.md",
        &["private", "mcp:tickets"],
    )];
    store.add_file_labels(e, "claude-code", "a", &rows).unwrap();
    assert!(store.has_file_labels().unwrap());
    let found = store.file_labels("/p/x.md").unwrap().unwrap();
    assert_eq!(found.labels, ["private", "mcp:tickets"]);
    assert_eq!(found.session_id, "a");
    // a later write with no label clears it; a read row does not count as one
    let e = event(&store, "b");
    let rows = [
        row(FileLabelKind::Write, "/p/x.md", &[]),
        row(FileLabelKind::Read, "/p/x.md", &["secret"]),
    ];
    store.add_file_labels(e, "claude-code", "b", &rows).unwrap();
    let cleared = store.file_labels("/p/x.md").unwrap().unwrap();
    assert_eq!(cleared.labels, Vec::<String>::new());
}

#[test]
fn a_folder_range_holds_only_its_own_labelled_files() {
    let store = Store::open_in_memory().unwrap();
    let e = event(&store, "a");
    let rows = [
        row(FileLabelKind::Write, "/p/docs/a.md", &["private"]),
        row(FileLabelKind::Write, "/p/b.md", &["secret"]),
        row(FileLabelKind::Write, "/p2/c.md", &["private"]),
        row(FileLabelKind::Write, "/p-old/d.md", &["private"]),
        row(FileLabelKind::Write, "/p/cleared.md", &["private"]),
        row(FileLabelKind::Write, "/p/cleared.md", &[]),
    ];
    store.add_file_labels(e, "claude-code", "a", &rows).unwrap();
    let mut paths: Vec<String> = store
        .labelled_under("/p")
        .unwrap()
        .into_iter()
        .map(|f| f.path)
        .collect();
    paths.sort();
    assert_eq!(paths, ["/p/b.md", "/p/docs/a.md"]);
    assert_eq!(store.labelled_under("/p/").unwrap().len(), 2);
}

#[test]
fn a_sessions_read_rows_add_up_first_source_kept() {
    let store = Store::open_in_memory().unwrap();
    let e = event(&store, "s");
    let rows = [
        row(FileLabelKind::Read, "/p/a.md", &["private"]),
        row(FileLabelKind::Read, "/p/b.md", &["private", "mcp:mail"]),
    ];
    store.add_file_labels(e, "claude-code", "s", &rows).unwrap();
    let got = store.session_file_labels("s", "claude-code").unwrap();
    assert_eq!(
        got,
        [
            ("private".to_owned(), "source of /p/a.md".to_owned()),
            ("mcp:mail".to_owned(), "source of /p/b.md".to_owned()),
        ]
    );
    let none: Vec<(String, String)> = Vec::new();
    assert_eq!(store.session_file_labels("s", "other-host").unwrap(), none);
    assert_eq!(store.session_file_labels("t", "claude-code").unwrap(), none);
}

#[test]
fn rows_past_the_bounds_are_removed() {
    let store = Store::open_in_memory().unwrap();
    let e = event(&store, "a");
    // an old row, written straight into the table
    store
        .conn
        .execute(
            "INSERT INTO file_labels (event_id, ts_ms, host, session_id, kind, path, sha256, labels, source)
             VALUES (?1, ?2, 'claude-code', 'a', 'write', '/p/old.md', NULL, 'private', 's')",
            rusqlite::params![e.0, now_ms() - MAX_AGE_MS - 1],
        )
        .unwrap();
    assert!(store.file_labels("/p/old.md").unwrap().is_some());
    // enough new rows to pass a pruning point
    let rows: Vec<NewFileLabels> = (0..64)
        .map(|i| row(FileLabelKind::Write, &format!("/p/n{i}.md"), &["web"]))
        .collect();
    store.add_file_labels(e, "claude-code", "a", &rows).unwrap();
    assert_eq!(store.file_labels("/p/old.md").unwrap(), None);
    assert_eq!(
        store.file_labels("/p/n0.md").unwrap().unwrap().labels,
        ["web"]
    );
}

#[test]
fn past_the_row_limit_the_oldest_rows_go() {
    let store = Store::open_in_memory().unwrap();
    let e = event(&store, "a");
    let first = [row(FileLabelKind::Write, "/p/first.md", &["private"])];
    store
        .add_file_labels(e, "claude-code", "a", &first)
        .unwrap();
    // move the ids on past the limit without writing that many rows
    store
        .conn
        .execute(
            "INSERT INTO file_labels (id, event_id, ts_ms, host, session_id, kind, path, sha256, labels, source)
             VALUES (?1, ?2, ?3, 'claude-code', 'a', 'read', '/p/gap', NULL, '', '')",
            rusqlite::params![MAX_ROWS + 1, e.0, now_ms()],
        )
        .unwrap();
    let rows: Vec<NewFileLabels> = (0..64)
        .map(|i| row(FileLabelKind::Write, &format!("/p/m{i}.md"), &["web"]))
        .collect();
    store.add_file_labels(e, "claude-code", "a", &rows).unwrap();
    assert_eq!(store.file_labels("/p/first.md").unwrap(), None);
}

/// A version-13 database has no `file_labels` table: a read-only handle reads
/// none and records none, and the first writable open adds the table while
/// keeping the events and the chain.
#[test]
fn a_version_13_database_is_migrated_to_file_labels() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    {
        let store = Store::open(&path).unwrap().with_chain_key(key());
        event(&store, "a");
    }
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("DROP TABLE file_labels; PRAGMA user_version = 13;")
        .unwrap();
    let old = Store::open_read_only(&path).unwrap();
    assert!(!old.has_file_labels().unwrap());
    assert_eq!(old.file_labels("/p/x").unwrap(), None);
    assert_eq!(old.labelled_under("/p").unwrap(), Vec::new());
    old.add_file_labels(
        EventId(1),
        "claude-code",
        "a",
        &[row(FileLabelKind::Write, "/p/x", &["web"])],
    )
    .unwrap();
    drop(old);
    let store = Store::open(&path).unwrap().with_chain_key(key());
    assert!(!store.has_file_labels().unwrap());
    let e = event(&store, "a");
    store
        .add_file_labels(
            e,
            "claude-code",
            "a",
            &[row(FileLabelKind::Write, "/p/x", &["web"])],
        )
        .unwrap();
    assert_eq!(store.file_labels("/p/x").unwrap().unwrap().labels, ["web"]);
}
