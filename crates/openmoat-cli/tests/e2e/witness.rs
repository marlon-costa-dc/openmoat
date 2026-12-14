//! A witness's cosignature on an audit checkpoint (ADR-142), end to end
//! against a local test witness on a loopback port: the person adds its key,
//! `audit checkpoint --witness` has it cosign, `audit verify` checks the
//! cosignature, and a rewrite or a forged cosignature fails with a clear
//! message.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use openmoat_audit::VerifierKey;
use openmoat_audit::testing::{TestWitness, rewrite_without_key};
use serde_json::Value;

use crate::common::{OK, Sandbox, USAGE, bash_payload, stdout, text};
use crate::hosts::dir_of;
use openmoat_hosts::Host;

/// Serve `witness` on a loopback port and give its URL, or `None` where the
/// sandbox refuses binding one (CI runs it).
fn serve(witness: Arc<Mutex<TestWitness>>) -> Option<String> {
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(listener) => listener,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            eprintln!("skipped: this sandbox refuses binding a loopback port ({e})");
            return None;
        }
        Err(e) => panic!("binding a loopback port: {e}"),
    };
    let url = format!("http://{}/", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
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
                .add_checkpoint(std::str::from_utf8(&body).unwrap(), 1_790_000_000);
            let reply = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            );
            stream.write_all(reply.as_bytes()).unwrap();
        }
    });
    Some(url)
}

fn decide(sb: &Sandbox, from: usize, count: usize) {
    let project = sb.project();
    for i in from..from + count {
        let out = sb.guard(
            Host::ClaudeCode.id(),
            &bash_payload("s1", &project, &format!("echo {i}")),
        );
        assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    }
}

fn json(out: &std::process::Output) -> Value {
    assert_eq!(out.status.code(), Some(OK), "{}", text(out));
    serde_json::from_str(stdout(out).trim()).unwrap()
}

// coverage: ASI10
#[test]
fn a_witnessed_checkpoint_shows_a_later_rewrite_and_a_forged_cosignature() {
    let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
    decide(&sb, 0, 4);
    // The log's key, which the witness's operator is given.
    let first = json(&sb.moat_as_person(&["audit", "checkpoint", "--format", "json"]));
    let log = VerifierKey::parse(first["public_key"].as_str().unwrap()).unwrap();
    let witness = Arc::new(Mutex::new(TestWitness::new(
        &[4; 32],
        "witness.example/w",
        log,
    )));
    let vkey = witness.lock().unwrap().key().to_string();
    let Some(url) = serve(witness.clone()) else {
        return;
    };

    // Without a witness key, nothing is asked.
    let keyless = sb.moat_as_person(&["audit", "checkpoint", "--witness", &url]);
    assert_ne!(keyless.status.code(), Some(OK), "{}", text(&keyless));
    assert!(
        text(&keyless).contains("audit witness add"),
        "{}",
        text(&keyless)
    );
    // Adding one wants a person at a terminal.
    let refused = sb.moat(&["audit", "witness", "add", "mine", &vkey]);
    assert_ne!(refused.status.code(), Some(OK), "{}", text(&refused));
    let added = sb.moat_as_person(&["audit", "witness", "add", "mine", &vkey]);
    assert_eq!(added.status.code(), Some(OK), "{}", text(&added));
    let listed = json(&sb.moat(&["audit", "witness", "list", "--format", "json"]));
    assert_eq!(listed[0]["cosigner"], "witness.example/w", "{listed}");

    decide(&sb, 4, 2);
    let out = sb.moat_as_person(&["audit", "checkpoint", "--witness", &url]);
    assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
    assert!(
        stdout(&out).contains("✔ cosigned by witness witness.example/w"),
        "{}",
        text(&out)
    );
    assert!(
        stdout(&out).contains("no event, command, path or reason"),
        "{}",
        text(&out)
    );
    let cosigned =
        json(&sb.moat_as_person(&["audit", "checkpoint", "--witness", &url, "--format", "json"]));
    assert_eq!(cosigned["witness"]["cosignatures"][0]["result"], "verified");
    let file = cosigned["path"].as_str().unwrap().to_owned();
    let key = cosigned["public_key"].as_str().unwrap().to_owned();
    let size = witness.lock().unwrap().size();
    assert_eq!(cosigned["size"].as_u64(), Some(size));

    let verify = |file: &str| sb.moat(&["audit", "verify", "--checkpoint", file, "--pubkey", &key]);
    let ok = verify(&file);
    assert_eq!(ok.status.code(), Some(OK), "{}", text(&ok));
    assert!(
        stdout(&ok).contains("✔ cosigned by witness witness.example/w"),
        "{}",
        text(&ok)
    );
    assert!(
        stdout(&ok).contains("even by someone with this account"),
        "{}",
        text(&ok)
    );

    // A cosignature line whose signature was changed (past the key id's and
    // the time's 12 bytes, 16 base64 characters): forged.
    let note = std::fs::read_to_string(&file).unwrap();
    let line = note.lines().last().unwrap();
    assert!(line.contains("witness.example/w"), "{note}");
    let (prefix, blob) = line.rsplit_once(' ').unwrap();
    let flipped = if &blob[20..21] == "A" { "B" } else { "A" };
    let forged_blob = format!("{}{flipped}{}", &blob[..20], &blob[21..]);
    let forged_note = note.replace(line, &format!("{prefix} {forged_blob}"));
    let forged = sb.home.join("forged.txt");
    std::fs::write(&forged, forged_note).unwrap();
    let out = verify(forged.to_str().unwrap());
    assert_eq!(out.status.code(), Some(USAGE), "{}", text(&out));
    assert!(stdout(&out).contains("does not verify"), "{}", text(&out));

    // The log rewritten after the witness saw it: the check fails, naming
    // the witness, and the witness refuses the rewritten log.
    rewrite_without_key(&sb.home.join(".moat/audit.db"), 2, "deny").unwrap();
    let out = verify(&file);
    assert_eq!(out.status.code(), Some(USAGE), "{}", text(&out));
    assert!(
        stdout(&out).contains("were changed after it saw them"),
        "{}",
        text(&out)
    );
}
