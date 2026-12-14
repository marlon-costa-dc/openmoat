//! A writer without the audit key that removes the chain itself: every hash,
//! link and MAC set to NULL, the `meta` mark of where pre-chain events end
//! moved past the newest, and then any event edited or deleted. The mark is in
//! the file being checked; the key's own start is not (ADR-101).

use openmoat_core::{Decision, Verdict};
use rusqlite::Connection;

use super::*;

fn record(store: &Store, command: &str) -> Result<EventId, StoreError> {
    let decision = Decision::new(Verdict::Allow);
    let action = Action::Shell {
        command: command.to_owned(),
    };
    store.record(&NewEvent {
        host: "claude-code",
        session_id: "s",
        call_id: None,
        cwd: None,
        tool: "Bash",
        action: Some(&action),
        decision: &decision,
        latency_us: 1,
    })
}

/// A log of four keyed events, rewritten as the attack does.
fn stripped_log() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let store = Store::open(&path).unwrap().with_chain_key(key());
    for i in 0..4 {
        record(&store, &format!("echo {i}")).unwrap();
    }
    let report = store.verify_chain().unwrap();
    assert_eq!((report.broken, report.keyed), (None, 4));
    drop(store);
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "UPDATE events SET hash = NULL, prev_hash = NULL, mac = NULL;
             INSERT OR REPLACE INTO meta (key, value) VALUES ('legacy_last_id', 1000000);
             UPDATE events SET verdict = 'allow' WHERE id = 3;
             DELETE FROM events WHERE id = 2;",
        )
        .unwrap();
    (dir, path)
}

#[test]
fn a_chain_removed_after_the_key_is_a_break_not_unchained_events() {
    let (_dir, path) = stripped_log();
    let report = Store::open_read_only(&path)
        .unwrap()
        .with_chain_key(key())
        .verify_chain()
        .unwrap();
    assert_eq!(
        report.broken,
        Some(ChainBreak {
            id: EventId(1),
            kind: BreakKind::Unhashed
        }),
        "{report:?}"
    );
    assert_eq!(report.unchained, 0);
}

#[test]
fn no_event_is_recorded_on_top_of_a_removed_chain() {
    let (_dir, path) = stripped_log();
    let store = Store::open_existing(&path).unwrap().with_chain_key(key());
    let refused = record(&store, "echo after");
    assert!(
        matches!(refused, Err(StoreError::KeyedEventUnhashed { .. })),
        "{refused:?}"
    );
    assert_eq!(store.count().unwrap(), 3, "nothing was written");
}

#[test]
fn a_schema_version_set_back_with_a_key_is_a_break() {
    let (_dir, path) = stripped_log();
    Connection::open(&path)
        .unwrap()
        .pragma_update(None, "user_version", 1)
        .unwrap();
    let report = Store::open_read_only(&path)
        .unwrap()
        .with_chain_key(key())
        .verify_chain()
        .unwrap();
    assert_eq!(
        report.broken.as_ref().map(|b| b.kind),
        Some(BreakKind::SchemaSetBack),
        "{report:?}"
    );
}

/// The mark still counts below the key's start: a log from before the chain,
/// keyed when it was upgraded, verifies with its old events unchained.
#[test]
fn events_from_before_the_chain_stay_unchained_below_the_keys_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let store = Store::open(&path).unwrap().with_chain_key(key());
    for i in 0..3 {
        record(&store, &format!("echo {i}")).unwrap();
    }
    drop(store);
    crate::testing::as_written_by(&path, 1, 1).unwrap();
    let store = Store::open_existing(&path).unwrap();
    let (after, after_hash) = store.key_start().unwrap();
    assert_eq!(after_hash, None, "a pre-chain event has no hash");
    let made = || ChainKey::new(&[9; 32], after, after_hash.as_deref());
    let store = store.with_chain_key(made());
    record(&store, "echo keyed").unwrap();
    drop(store);
    let report = Store::open_read_only(&path)
        .unwrap()
        .with_chain_key(made())
        .verify_chain()
        .unwrap();
    assert_eq!(report.broken, None, "{report:?}");
    assert_eq!(report.unchained, u64::try_from(after.0).unwrap());
    assert_eq!(report.keyed, 1);
}
