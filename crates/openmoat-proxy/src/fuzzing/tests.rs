//! The fuzz harness runs the real exchange and its checks hold on the cases
//! the fuzz target starts from (`fuzz/seed_corpus.py` writes the same ones).

use openmoat_core::rule_id::{PROXY_REQUEST, PROXY_SECRET, REQUEST_RULE, SESSION_TAINT};

use super::*;

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";

fn get(path: &str, host: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {PLACEHOLDER}\r\n\r\n")
        .into_bytes()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Run `check` (the fuzz target) and return the exchange to look at.
fn run(client: &[u8], upstream: &[u8], ruled: bool, reads_only: bool) -> Exchanged {
    check(&join(client, upstream, ruled, reads_only));
    exchange(client, upstream, ruled, reads_only)
}

#[test]
fn an_allowed_request_gets_the_value_and_its_answer() {
    let out = run(&get("/repos/o/r", HOST), OK, false, false);
    assert!(out.opened && out.refused.is_empty(), "{out:?}");
    let (sent, shown) = (text(&out.sent), redacted(&out.sent));
    assert!(sent.contains(&format!("Bearer {VALUE}")), "{shown}");
    // The head closes the connection, and a head a value went into asks for
    // no content coding, so the answer can be searched for the value.
    assert!(sent.contains("\r\nConnection: close\r\n"), "{shown}");
    assert!(
        sent.contains("\r\nAccept-Encoding: identity\r\n"),
        "{shown}"
    );
    assert!(sent.ends_with("\r\n\r\n"), "{shown}");
    assert!(text(&out.answered).starts_with("HTTP/1.1 200 OK"));
}

#[test]
fn a_host_other_than_the_tunnels_is_refused_before_anything_is_opened() {
    let out = run(&get("/repos/o/r", "other.test"), OK, false, false);
    assert!(!out.opened && out.sent.is_empty(), "{out:?}");
    assert_eq!(out.refused, [PROXY_REQUEST]);
}

#[test]
fn a_second_request_in_the_tunnel_never_reaches_the_host() {
    let mut client = get("/repos/o/r", HOST);
    client.extend_from_slice(&get("/user/keys", HOST));
    let out = run(&client, OK, false, false);
    assert!(at_most_one_request(&out.sent));
    assert!(
        !text(&out.sent).contains("/user/keys"),
        "{}",
        redacted(&out.sent)
    );
}

#[test]
fn another_hosts_secret_split_across_chunks_is_cut() {
    let (a, b) = OTHER_VALUE.split_at(9);
    let client = format!(
        "POST /repos/o/r/issues HTTP/1.1\r\nHost: {HOST}\r\nTransfer-Encoding: chunked\r\n\r\n\
         {:x}\r\n{a}\r\n{:x}\r\n{b}\r\n0\r\n\r\n",
        a.len(),
        b.len()
    );
    let out = run(client.as_bytes(), OK, false, false);
    assert!(out.refused.iter().any(|r| r == PROXY_SECRET), "{out:?}");
    // `b`, a part of the value, is not one `redacted` knows: name it only.
    assert!(
        !text(&out.sent).contains(b),
        "the second part of another host's value was sent"
    );
}

#[test]
fn a_value_in_the_answer_never_reaches_the_agent() {
    let echo = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{VALUE}",
        VALUE.len()
    );
    let out = run(&get("/repos/o/r", HOST), echo.as_bytes(), false, false);
    assert!(out.refused.iter().any(|r| r == PROXY_SECRET), "{out:?}");
    assert!(
        !text(&out.answered).contains(VALUE),
        "the brokered value reached the agent"
    );
}

/// The `Debug` and messages the tests and `check` print never carry a value
/// or a placeholder, only their labels.
#[test]
fn printed_exchanges_carry_labels_not_values() {
    let out = run(&get("/repos/o/r", HOST), OK, false, false);
    let shown = format!("{out:?}");
    for secret in [VALUE, OTHER_VALUE, PLACEHOLDER, OTHER_PLACEHOLDER] {
        assert!(
            !shown.contains(secret),
            "a secret is printed in the Debug output"
        );
    }
    assert!(shown.contains("Bearer <value>"), "the label is missing");
}

#[test]
fn the_request_rule_and_the_taint_refuse_before_anything_is_opened() {
    let pulls =
        format!("POST /repos/o/r/pulls HTTP/1.1\r\nHost: {HOST}\r\nContent-Length: 2\r\n\r\n{{}}");
    let out = run(pulls.as_bytes(), OK, true, false);
    assert!(!out.opened, "{out:?}");
    assert_eq!(out.refused, [REQUEST_RULE]);
    let issues = pulls.replace("pulls", "issues");
    let out = run(issues.as_bytes(), OK, false, true);
    assert!(!out.opened, "{out:?}");
    assert_eq!(out.refused, [SESSION_TAINT]);
}

#[test]
fn inputs_too_short_to_split_do_nothing_and_join_inverts_split() {
    for short in [&b""[..], b"\x01", b"\x01\x00"] {
        assert!(split(short).is_none());
        check(short);
    }
    let data = join(b"abc", b"de", true, false);
    assert_eq!(split(&data), Some((&b"abc"[..], &b"de"[..], true, false)));
    check(b"\x03\xff\xffGET / HTTP/1.1\r\n");
}
