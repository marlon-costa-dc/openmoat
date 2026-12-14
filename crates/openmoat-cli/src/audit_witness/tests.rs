//! Witnessing against a local test witness behind a loopback listener
//! (ADR-142): what is sent, and what a rewritten, cut or wrongly cosigned
//! log gets. Where a sandbox refuses binding a loopback port, the same
//! requests go to the witness in memory, and only the request head is not
//! checked; CI runs them over the network.

use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use openmoat_audit::NewEvent;
use openmoat_audit::testing::{TestWitness, rewrite_without_key, truncate_after};
use openmoat_core::{Action, Decision, Verdict};

use super::*;

const TIME: u64 = 1_790_000_000;

fn home() -> (tempfile::TempDir, Home) {
    let dir = tempfile::tempdir().unwrap();
    // Not `.moat`: a sandbox the tests may run in refuses writes to one.
    let home = Home::at(dir.path().join("state"));
    std::fs::create_dir_all(home.root()).unwrap();
    (dir, home)
}

/// Events whose every cell carries a marker no request may contain.
fn record(store: &Store, from: usize, n: usize) {
    let decision = Decision::single(Verdict::Allow, "dev-shell", "marker-reason");
    for i in from..from + n {
        let action = Action::Shell {
            command: format!("echo marker-command-{i}"),
        };
        store
            .record(&NewEvent {
                host: "marker-agent",
                session_id: "marker-session",
                call_id: Some("marker-call"),
                cwd: Some("/marker/project"),
                tool: "Bash",
                action: Some(&action),
                decision: &decision,
                latency_us: 1,
            })
            .unwrap();
    }
}

fn logged(home: &Home, n: usize) -> Store {
    crate::audit_key::open(home).unwrap();
    let store = crate::audit_key::open_existing(home).unwrap();
    record(&store, 0, n);
    store
}

/// A loopback listener, or `None` (the test skips) where binding is refused.
fn bind() -> Option<TcpListener> {
    match TcpListener::bind("127.0.0.1:0") {
        Ok(listener) => Some(listener),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            eprintln!("skipped: this sandbox refuses binding a loopback port ({e})");
            None
        }
        Err(e) => panic!("binding a loopback port: {e}"),
    }
}

type Raw = Arc<Mutex<Vec<Vec<u8>>>>;

/// Serve `witness` over HTTP on a loopback port: its URL, and every request
/// received, head and body, byte for byte.
fn serve(witness: Arc<Mutex<TestWitness>>) -> Option<(String, Raw)> {
    let listener = bind()?;
    let url = format!("http://{}/witness/", listener.local_addr().unwrap());
    let raw: Raw = Arc::default();
    let seen = raw.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut head, mut length) = (Vec::new(), 0usize);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                head.extend_from_slice(line.as_bytes());
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let (status, answer) = witness
                .lock()
                .unwrap()
                .add_checkpoint(std::str::from_utf8(&body).unwrap(), TIME);
            head.extend_from_slice(&body);
            seen.lock().unwrap().push(head);
            let reply = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            );
            stream.write_all(reply.as_bytes()).unwrap();
        }
    });
    Some((url, raw))
}

fn poster() -> Poster {
    Poster::new(
        &openmoat_proxy::Roots::System,
        Box::new(openmoat_proxy::SystemResolver),
    )
    .unwrap()
}

struct Setup {
    _dir: tempfile::TempDir,
    home: Home,
    store: Store,
    witness: Arc<Mutex<TestWitness>>,
    url: String,
    /// Every request as received: head and body over the network, the body
    /// alone in memory.
    raw: Raw,
    /// Whether requests go over a loopback port, or straight to the witness
    /// in memory where the sandbox refuses binding one.
    networked: bool,
}

fn setup(events: usize) -> Setup {
    let (dir, home) = home();
    let store = logged(&home, events);
    let (key, _) = crate::audit_signing::ensure(&home).unwrap();
    let witness = Arc::new(Mutex::new(TestWitness::new(
        &[4; 32],
        "witness.example/test",
        key.verifier().clone(),
    )));
    let (url, raw, networked) = match serve(witness.clone()) {
        Some((url, raw)) => (url, raw, true),
        None => (
            "http://127.0.0.1:9/witness/".to_owned(),
            Raw::default(),
            false,
        ),
    };
    Setup {
        _dir: dir,
        home,
        store,
        witness,
        url,
        raw,
        networked,
    }
}

fn witness_key(s: &Setup) -> WitnessKey {
    s.witness.lock().unwrap().key().clone()
}

/// Sign a checkpoint of the log now and ask the witness to cosign it.
fn checkpoint_and_cosign(s: &Setup, keys: &[WitnessKey]) -> Result<Witnessed> {
    let (key, _) = crate::audit_signing::ensure(&s.home)?;
    let written = crate::audit_signing::sign_now(&s.home, &s.store, &key)?;
    let mut memory = |endpoint: &Endpoint, body: &[u8]| -> Result<Answer> {
        assert_eq!(endpoint.path, "/witness/add-checkpoint");
        s.raw.lock().unwrap().push(body.to_vec());
        let (status, answer) = s
            .witness
            .lock()
            .unwrap()
            .add_checkpoint(std::str::from_utf8(body).unwrap(), TIME);
        Ok(Answer {
            status,
            retry_after_s: None,
            body: Some(answer.into_bytes()),
        })
    };
    let poster = poster();
    let mut network = over(&poster);
    let post: &mut Post<'_> = if s.networked {
        &mut network
    } else {
        &mut memory
    };
    cosign(
        &s.store,
        key.verifier(),
        &written.checkpoint,
        &written.note,
        &s.url,
        keys,
        post,
    )
}

#[test]
fn a_cosigned_checkpoint_carries_a_verified_cosignature_and_the_witness_moves_on() {
    let s = setup(5);
    let keys = [witness_key(&s)];
    let first = checkpoint_and_cosign(&s, &keys).unwrap();
    assert_eq!(first.old, 0);
    assert_eq!(
        first.cosigned,
        [Cosignature::Verified {
            witness: "witness.example/test".into(),
            time: TIME
        }]
    );
    // The cosigned note still opens with the log's key.
    let (key, _) = crate::audit_signing::ensure(&s.home).unwrap();
    assert_eq!(
        Checkpoint::open(&first.note, key.verifier()).unwrap().size,
        5
    );
    // More events: the witness holds 5, says so (409), and gets a proof from 5.
    record(&s.store, 5, 4);
    let second = checkpoint_and_cosign(&s, &keys).unwrap();
    assert_eq!(second.old, 5);
    assert_eq!(s.witness.lock().unwrap().size(), 9);
    assert!(second.sent.starts_with("old 5\n"), "{}", second.sent);
}

// The attack: someone with the account and the signing key rewrites an event
// the witness saw, re-hashes the chain and signs a new checkpoint.
#[test]
fn a_log_rewritten_after_a_cosigned_checkpoint_is_refused_by_the_witness() {
    let s = setup(6);
    let keys = [witness_key(&s)];
    let cosigned = checkpoint_and_cosign(&s, &keys).unwrap();
    let (key, _) = crate::audit_signing::ensure(&s.home).unwrap();
    let seen = Checkpoint::open(&cosigned.note, key.verifier()).unwrap();
    rewrite_without_key(&s.home.root().join("audit.db"), 2, "deny").unwrap();
    record(&s.store, 6, 2);
    let error = format!("{:#}", checkpoint_and_cosign(&s, &keys).unwrap_err());
    assert!(error.contains("not consistent"), "{error}");
    assert!(error.contains("6 events"), "{error}");
    assert_eq!(
        s.witness.lock().unwrap().size(),
        6,
        "the witness kept what it saw"
    );
    // And the cosigned checkpoint no longer holds over the log.
    assert!(!s.store.check_checkpoint(&seen).unwrap().holds());
}

#[test]
fn a_log_cut_below_what_the_witness_cosigned_is_refused() {
    let s = setup(6);
    let keys = [witness_key(&s)];
    checkpoint_and_cosign(&s, &keys).unwrap();
    truncate_after(&s.home.root().join("audit.db"), 3).unwrap();
    let error = format!("{:#}", checkpoint_and_cosign(&s, &keys).unwrap_err());
    assert!(error.contains("more than the 3 it holds now"), "{error}");
}

#[test]
fn a_cosignature_by_a_key_not_added_is_not_kept() {
    let s = setup(3);
    let (key, _) = crate::audit_signing::ensure(&s.home).unwrap();
    let other = TestWitness::new(&[8; 32], "witness.example/test", key.verifier().clone());
    let error = format!(
        "{:#}",
        checkpoint_and_cosign(&s, &[other.key().clone()]).unwrap_err()
    );
    assert!(
        error.contains("no cosignature by a witness key you added"),
        "{error}"
    );
    let error = format!("{:#}", checkpoint_and_cosign(&s, &[]).unwrap_err());
    assert!(error.contains("openmoat audit witness add"), "{error}");
}

/// Every byte sent: a request head of four lines, and a body of `old`, the
/// proof's hashes and the signed checkpoint. No cell of any event.
#[test]
fn the_request_holds_the_checkpoint_and_proof_only_never_log_content() {
    let s = setup(7);
    let keys = [witness_key(&s)];
    let first = checkpoint_and_cosign(&s, &keys).unwrap();
    record(&s.store, 7, 6);
    let second = checkpoint_and_cosign(&s, &keys).unwrap();
    let raw = s.raw.lock().unwrap();
    assert_eq!(raw.len(), 3, "one, then a 409 and the retry");
    for request in raw.iter() {
        let text = std::str::from_utf8(request).unwrap();
        // Every text cell of every event carries "marker"; none is sent.
        for marker in ["marker", "dev-shell"] {
            assert!(!text.contains(marker), "{marker} was sent: {text}");
        }
        // Over the network the head is checked too; in memory there is none.
        let body = match text.split_once("\r\n\r\n") {
            Some((head, body)) if s.networked => {
                let names: Vec<&str> = head
                    .lines()
                    .skip(1)
                    .map(|l| l.split(':').next().unwrap())
                    .collect();
                assert_eq!(names, ["Host", "Content-Length", "Connection"], "{head}");
                assert!(
                    head.starts_with("POST /witness/add-checkpoint HTTP/1.1"),
                    "{head}"
                );
                body
            }
            _ => text,
        };
        let (proof, note) = body.split_once("\n\n").unwrap();
        let mut lines = proof.lines();
        assert!(lines.next().unwrap().starts_with("old "));
        assert!(lines.all(|l| l.len() == 44), "hashes only: {proof}");
        // The note: origin, size, root, a blank line, the log's signature.
        let note: Vec<&str> = note.lines().collect();
        assert_eq!(note.len(), 5, "{note:?}");
        assert!(note[0].starts_with(openmoat_audit::ORIGIN_PREFIX));
    }
    assert!(
        std::str::from_utf8(&raw[2])
            .unwrap()
            .ends_with(&second.sent)
    );
    assert!(first.sent.starts_with("old 0\n\n"));
}

#[test]
fn witness_keys_are_added_once_and_only_cosigner_keys() {
    let (_dir, home) = home();
    let log = openmoat_audit::SigningKey::from_seed(&[1; 32]).unwrap();
    let w = TestWitness::new(&[4; 32], "witness.example/test", log.verifier().clone());
    let vkey = w.key().to_string();
    assert_eq!(list(&home).unwrap(), []);
    add(&home, "mine", &vkey).unwrap();
    assert!(add(&home, "mine", &vkey).is_err(), "one name once");
    assert!(add(&home, "again", &vkey).is_err(), "one key once");
    assert!(
        add(&home, "log", &log.verifier().to_string()).is_err(),
        "a log key"
    );
    assert!(add(&home, "has space", &vkey).is_err());
    assert_eq!(keys(&home).unwrap(), [w.key().clone()]);
    assert!(remove(&home, "mine").unwrap());
    assert!(!remove(&home, "mine").unwrap());
    assert_eq!(keys(&home).unwrap(), []);
}

#[test]
fn the_endpoint_is_add_checkpoint_under_the_prefix() {
    assert_eq!(
        endpoint("https://w.example").unwrap().path,
        "/add-checkpoint"
    );
    assert_eq!(
        endpoint("https://w.example/a/b/").unwrap().path,
        "/a/b/add-checkpoint"
    );
    assert!(endpoint("https://w.example/?log=x").is_err());
    assert!(
        endpoint("http://w.example/").is_err(),
        "plain http off the machine"
    );
    assert!(endpoint("https://user:pw@w.example/").is_err());
}
