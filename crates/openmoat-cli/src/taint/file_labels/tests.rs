use openmoat_audit::{EventId, FileLabelKind, NewEvent};
use openmoat_core::{Action, Decision, EvalContext, Policy, Taint, TaintLabel, Verdict};

use super::*;
use crate::taint::provenance::{self, Seen};

const POLICY: &str = "version: 1\ndefaults: { \"*\": allow }\n";
const OFF: &str = "version: 1\ndefaults: { \"*\": allow }\ntaint: { provenance: false }\n";

fn ctx(proj: &str) -> EvalContext {
    EvalContext {
        home: "/home/u".to_owned(),
        project: Some(proj.to_owned()),
        real_home: None,
        real_project: None,
        moved_dirs: Vec::new(),
        cwd: proj.to_owned(),
        case_insensitive_paths: false,
    }
}

/// A project directory (slash form) and an audit log.
fn setup() -> (tempfile::TempDir, String, Store) {
    let dir = tempfile::tempdir().unwrap();
    let proj = crate::context::path_string(&dir.path().canonicalize().unwrap());
    let store = Store::open(&dir.path().join("audit.db"))
        .unwrap()
        .with_chain_key(openmoat_audit::ChainKey::new(&[1; 32], EventId(0), None));
    (dir, proj, store)
}

/// A session that read a file `taint.private_paths` names.
fn private_session() -> Taint {
    let mut taint = Taint {
        private: Some("read /home/u/notes/customers.csv".to_owned()),
        ..Taint::default()
    };
    taint.add_file_labels(&[TaintLabel {
        name: "private".to_owned(),
        source: "read /home/u/notes/customers.csv".to_owned(),
    }]);
    taint
}

/// Decide `action` for `session`, holding `taint`, as the guard does, and
/// append its rows.
fn call(
    store: &Store,
    policy: &CompiledPolicy<'_>,
    session: &str,
    action: &Action,
    content: Option<&str>,
    taint: &Taint,
) -> Seen {
    let decision = Decision::new(Verdict::Allow);
    let id: EventId = store
        .record(&NewEvent {
            host: "claude-code",
            session_id: session,
            call_id: None,
            cwd: None,
            tool: "t",
            action: Some(action),
            decision: &decision,
            latency_us: 0,
        })
        .unwrap();
    let seen = provenance::observe(
        store,
        policy,
        &provenance::Call {
            session,
            action,
            content,
            edits: &[],
            untrusted: None,
            taint,
        },
    )
    .unwrap();
    seen.write(store, id, "claude-code", session).unwrap();
    seen
}

fn names(labels: &[TaintLabel]) -> Vec<&str> {
    labels.iter().map(|l| l.name.as_str()).collect()
}

#[test]
fn a_file_a_labelled_session_wrote_labels_a_later_session_that_reads_it() {
    let (_dir, proj, store) = setup();
    let policy = Policy::parse(POLICY).unwrap();
    let compiled = CompiledPolicy::compile(&policy, &ctx(&proj)).unwrap();
    let notes = format!("{proj}/notes.txt");
    let body = "acme: 40 seats, renews in May\n";
    let write = Action::FsWrite {
        path: notes.clone(),
    };
    let seen = call(
        &store,
        &compiled,
        "a",
        &write,
        Some(body),
        &private_session(),
    );
    assert_eq!(seen.labels.rows.len(), 1, "{:?}", seen.labels.rows);
    assert_eq!(seen.labels.rows[0].kind, FileLabelKind::Write);
    assert_eq!(seen.labels.rows[0].labels, ["private"]);
    std::fs::write(&notes, body).unwrap();

    // another session reads it: the call itself and the session's later
    // calls hold `private`
    let read = Action::FsRead {
        path: notes.clone(),
    };
    let seen = call(&store, &compiled, "b", &read, None, &Taint::default());
    assert_eq!(names(&seen.labels.taken), ["private"]);
    assert!(seen.labels.taken[0].source.contains("notes.txt"));
    let later = of_session(&store, &compiled, "b", "claude-code").unwrap();
    assert_eq!(names(&later), ["private"]);
    // a session that never read it holds nothing
    let never = of_session(&store, &compiled, "c", "claude-code").unwrap();
    assert_eq!(names(&never), NONE);

    // once the file changes, its row no longer matches: the label is gone
    std::fs::write(&notes, "rewritten by a person\n").unwrap();
    let seen = call(&store, &compiled, "d", &read, None, &Taint::default());
    assert_eq!(names(&seen.labels.taken), NONE);
}

const NONE: [&str; 0] = [];

#[test]
fn a_publish_of_the_project_takes_in_the_labels_of_its_files() {
    let (_dir, proj, store) = setup();
    let policy = Policy::parse(POLICY).unwrap();
    let compiled = CompiledPolicy::compile(&policy, &ctx(&proj)).unwrap();
    let notes = format!("{proj}/docs/notes.md");
    std::fs::create_dir_all(format!("{proj}/docs")).unwrap();
    let body = "the customer list\n";
    let write = Action::FsWrite {
        path: notes.clone(),
    };
    call(
        &store,
        &compiled,
        "a",
        &write,
        Some(body),
        &private_session(),
    );
    std::fs::write(&notes, body).unwrap();

    let push = Action::Shell {
        command: "git push origin main".to_owned(),
    };
    let seen = call(&store, &compiled, "b", &push, None, &Taint::default());
    assert_eq!(names(&seen.labels.taken), ["private"]);
    // the decision carries them
    let labelled = seen.labelled(&Taint::default());
    assert!(labelled.labels.iter().any(|l| l.name == "private"));
    assert_eq!(labelled.unwritten, Vec::<String>::new());

    // a command that publishes nothing takes in nothing
    let status = Action::Shell {
        command: "git status".to_owned(),
    };
    let seen = call(&store, &compiled, "c", &status, None, &Taint::default());
    assert_eq!(names(&seen.labels.taken), NONE);
}

#[test]
fn a_whole_rewrite_by_a_session_without_labels_clears_them() {
    let (_dir, proj, store) = setup();
    let policy = Policy::parse(POLICY).unwrap();
    let compiled = CompiledPolicy::compile(&policy, &ctx(&proj)).unwrap();
    let notes = format!("{proj}/notes.txt");
    let write = Action::FsWrite {
        path: notes.clone(),
    };
    // a shell write's content is not known: the labels stay with the file
    let shell = Action::Shell {
        command: format!("echo x >> {notes}"),
    };
    call(&store, &compiled, "a", &shell, None, &private_session());
    std::fs::write(&notes, "x\n").unwrap();
    assert_eq!(
        store.file_labels(&notes).unwrap().unwrap().labels,
        ["private"]
    );
    let seen = call(
        &store,
        &compiled,
        "b",
        &write,
        Some("clean\n"),
        &Taint::default(),
    );
    assert_eq!(seen.labels.rows.len(), 1);
    assert_eq!(seen.labels.rows[0].labels, Vec::<String>::new());
    std::fs::write(&notes, "clean\n").unwrap();
    let cleared = store.file_labels(&notes).unwrap().unwrap();
    assert_eq!(cleared.labels, Vec::<String>::new());
    let read = Action::FsRead { path: notes };
    let seen = call(&store, &compiled, "c", &read, None, &Taint::default());
    assert_eq!(names(&seen.labels.taken), NONE);
}

#[test]
fn nothing_is_kept_with_file_provenance_off() {
    let (_dir, proj, store) = setup();
    let policy = Policy::parse(OFF).unwrap();
    let compiled = CompiledPolicy::compile(&policy, &ctx(&proj)).unwrap();
    let write = Action::FsWrite {
        path: format!("{proj}/notes.txt"),
    };
    let seen = call(
        &store,
        &compiled,
        "a",
        &write,
        Some("x"),
        &private_session(),
    );
    assert_eq!(seen.labels.rows, Vec::new());
    assert!(!store.has_file_labels().unwrap());
}
