use openmoat_audit::NewEvent;
use openmoat_core::rule_id::PROXY_CREDENTIAL;
use openmoat_core::{Action, Decision, TaintSecret};

use super::*;

/// A home whose policy makes reading `<project>/secret.txt` need review, an empty
/// audit log, and the project directory.
fn home() -> (tempfile::TempDir, Home, String) {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("state"));
    std::fs::create_dir_all(home.root()).unwrap();
    let project = dir.path().join("p");
    std::fs::create_dir_all(&project).unwrap();
    let project = context::path_string(&project);
    let policy = format!(
        "version: 1\ndefaults: {{ \"*\": allow }}\nreview:\n  - {{ id: secrets-paths, fs.read: [\"{project}/secret.txt\"] }}\n"
    );
    std::fs::write(home.policy_path(), policy).unwrap();
    crate::audit_key::open(&home).unwrap();
    (dir, home, project)
}

fn record(home: &Home, session: &str, row: (&str, Option<&Action>, &str, &str)) {
    let (tool, action, rule, cwd) = row;
    let store = crate::audit_key::open_existing(home).unwrap();
    let decision = Decision::single(Verdict::Allow, rule, "test");
    store
        .record(&NewEvent {
            host: Host::ClaudeCode.id(),
            session_id: session,
            call_id: None,
            cwd: Some(cwd),
            tool,
            action,
            decision: &decision,
            latency_us: 0,
        })
        .unwrap();
}

fn issued(home: &Home, session: &str, cwd: &str) {
    record(home, session, ("SessionStart", None, PROXY_CREDENTIAL, cwd));
}

fn read(home: &Home, session: &str, path: &str, cwd: &str) {
    let action = Action::FsRead {
        path: path.to_owned(),
    };
    record(home, session, ("Read", Some(&action), "secrets-paths", cwd));
}

#[test]
fn a_session_is_tainted_by_its_own_secret_read_only() {
    let (_dir, home, project) = home();
    issued(&home, "s-a", &project);
    issued(&home, "s-b", &project);
    let lookup = IssuedTaint::new(Home::at(home.root().to_path_buf()));
    assert_eq!(
        lookup.taint("s-a").unwrap().secrets,
        Vec::<TaintSecret>::new()
    );
    let before = lookup.version();
    read(&home, "s-a", &format!("{project}/secret.txt"), &project);
    assert_ne!(lookup.version(), before, "a new event changes the version");
    // Read on from where the last lookup got.
    assert_eq!(lookup.taint("s-a").unwrap().secrets.len(), 1);
    assert_eq!(
        lookup.taint("s-b").unwrap().secrets,
        Vec::<TaintSecret>::new()
    );
}

fn ended(home: &Home, session: &str, cwd: &str) {
    record(
        home,
        session,
        ("SessionEnd", None, openmoat_core::rule_id::SESSION_END, cwd),
    );
}

/// The `Basic` header of an issued credential, as a client sends it.
fn header(issued: &crate::proxy_session::Issued) -> String {
    let url = issued.proxy_url(18080);
    let userinfo = url
        .strip_prefix("http://")
        .and_then(|rest| rest.split_once('@'))
        .unwrap()
        .0;
    format!(
        "Basic {}",
        crate::secrets::mint::encode::base64(userinfo.as_bytes())
    )
}

/// The proxy's own check, end to end in process: the verifier of the
/// session-start hook's key and this lookup. A session's credential opens
/// nothing once the session ended, so a process the session left running,
/// or another session that got hold of the credential, cannot replay it; a
/// credential issued again (a resume) is accepted; other sessions go on.
#[test]
fn a_credential_is_refused_after_its_session_ends_until_it_is_issued_again() {
    use crate::proxy_session::{self, Key, Verifier};
    use openmoat_proxy::{AuthError, Sessions};

    let (_dir, home, project) = home();
    let key = Key::load_or_create(&home).unwrap();
    let now = proxy_session::now_s();
    let a = proxy_session::issue(&key, Host::ClaudeCode, "s-a", now, false).unwrap();
    let b = proxy_session::issue(&key, Host::ClaudeCode, "s-b", now, false).unwrap();
    issued(&home, "s-a", &project);
    issued(&home, "s-b", &project);
    let verifier = Verifier::open(&home).unwrap();
    let lookup = IssuedTaint::new(Home::at(home.root().to_path_buf()));
    let sessions = Sessions::issued(&verifier, &lookup);
    assert_eq!(sessions.verify(&[header(&a)]).as_deref(), Ok("s-a"));
    assert!(!lookup.ended("s-a"));

    ended(&home, "s-a", &project);
    assert!(lookup.ended("s-a"));
    assert_eq!(sessions.verify(&[header(&a)]), Err(AuthError::Ended));
    // Session B is untouched, and A's credential never opens B.
    assert_eq!(sessions.verify(&[header(&b)]).as_deref(), Ok("s-b"));
    assert!(!lookup.ended("s-b"));

    // `claude --resume`: a new issue row, and the session is served again.
    let again = proxy_session::issue(&key, Host::ClaudeCode, "s-a", now, false).unwrap();
    issued(&home, "s-a", &project);
    assert!(!lookup.ended("s-a"));
    assert_eq!(sessions.verify(&[header(&again)]).as_deref(), Ok("s-a"));
}

/// Without the row its credential was issued with, the proxy knows neither
/// the session's host nor its project: its requests are refused.
#[test]
fn a_session_without_an_issue_row_has_no_taint_to_trust() {
    let (_dir, home, project) = home();
    read(&home, "s-c", &format!("{project}/other.txt"), &project);
    let lookup = IssuedTaint::new(Home::at(home.root().to_path_buf()));
    let error = lookup.taint("s-c").unwrap_err();
    assert!(error.contains("no proxy credential was issued"), "{error}");
}
