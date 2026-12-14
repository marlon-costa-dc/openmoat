//! The plaintext half of a decrypted tunnel, for the `tunnel_exchange` fuzz
//! target (`fuzz/fuzz_targets/tunnel_exchange.rs`). Not an API: hidden from
//! the docs, and nothing but the fuzz target and its tests call it.
//!
//! A terminated tunnel (ADR-043) is TLS on both sides around one plaintext
//! exchange: the request head inside the tunnel (`request/origin.rs`, with its
//! `Host` checked against the CONNECT host), the leak check, the host's
//! request rules, the secret's `allow` rules, the body (chunked or not, watched
//! for brokered secrets), the one-request-per-tunnel rule, and the answer,
//! searched for every brokered value (`exchange/response.rs`). The TLS on
//! either side is rustls's and is not what is fuzzed here: [`exchange`] runs
//! that same plaintext exchange, `Tunnel::exchange` itself, over byte buffers,
//! so each input costs no handshake.

use std::cell::{Cell, RefCell};
use std::io::{self, Cursor, Read, Write};
use std::rc::Rc;
use std::sync::OnceLock;
use std::time::Duration;

use openmoat_core::rule_id::REQUEST_RULE;
use openmoat_core::{Decision, Policy, Verdict};
use zeroize::Zeroizing;

use crate::body::BodyEnd;
use crate::broker::Broker;
use crate::exchange::{Plain, Stop, Tunnel};
use crate::request::origin;
use crate::requests::Requests;
use crate::server::Limits;
use crate::tls::{Roots, Tls, new_ca};

/// The tunnel's host: the CONNECT host, the secret's own.
pub const HOST: &str = "owner.test";
/// The tunnel's port.
pub const PORT: u16 = 443;
/// The secret of [`HOST`]: made up for fuzzing, never a real one.
pub const VALUE: &str = "fake-tls-brokered-3f9a8c21d7e46b05";
/// Its placeholder, which the agent holds.
pub const PLACEHOLDER: &str = "moat-secret:gh:placeholder";
/// Another host's secret, which must never reach [`HOST`].
pub const OTHER_VALUE: &str = "fake-other-brokered-91c0e2b7a4";
/// Its placeholder.
pub const OTHER_PLACEHOLDER: &str = "moat-secret:other:placeholder";

/// The secrets the fuzzed proxy holds: [`HOST`]'s, `tls: terminate`, with
/// `allow` rules, and another host's.
const SECRETS: &str = "version: 1\nsecrets:\n  - id: gh\n    host: owner.test\n    \
    header: Authorization\n    source: { env: FAKE_GH }\n    tls: terminate\n    allow:\n      \
    - GET /repos/**\n      - HEAD /repos/**\n      - POST /repos/*/*/issues\n      \
    - POST /repos/*/*/pulls\n  - id: other\n    host: other.test\n    header: X-Key\n    \
    source: { env: FAKE_OTHER }\n";

/// What one exchange did. Its `Debug` shows the bytes through [`redacted`],
/// so an assertion message that prints it carries no value or placeholder.
#[derive(Default)]
pub struct Exchanged {
    /// Whether the upstream was opened: only once the request passed every check.
    pub opened: bool,
    /// What reached the upstream.
    pub sent: Zeroizing<Vec<u8>>,
    /// What reached the agent: the answer, or the proxy's refusal.
    pub answered: Zeroizing<Vec<u8>>,
    /// The method of the request head read, if one was.
    pub method: Option<String>,
    /// The rules of the refusal or cut, empty when it ran to the end.
    pub refused: Vec<String>,
}

impl std::fmt::Debug for Exchanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Exchanged")
            .field("opened", &self.opened)
            .field("sent", &redacted(&self.sent))
            .field("answered", &redacted(&self.answered))
            .field("method", &self.method)
            .field("refused", &self.refused)
            .finish()
    }
}

/// `bytes` as text with every brokered value and placeholder replaced by its
/// label (`<value>`, `<other value>`, `<placeholder>`, `<other placeholder>`),
/// for an assertion message: none of them is ever printed.
pub fn redacted(bytes: &[u8]) -> String {
    [
        (VALUE, "<value>"),
        (OTHER_VALUE, "<other value>"),
        (PLACEHOLDER, "<placeholder>"),
        (OTHER_PLACEHOLDER, "<other placeholder>"),
    ]
    .iter()
    .fold(
        String::from_utf8_lossy(bytes).into_owned(),
        |text, (secret, label)| text.replace(secret, label),
    )
}

/// One side of the exchange: what it sends, and what it was sent, kept where
/// the caller reads it after the tunnel took the side.
struct Buffer {
    input: Cursor<Vec<u8>>,
    output: Rc<RefCell<Zeroizing<Vec<u8>>>>,
}

impl Buffer {
    fn new(input: &[u8], output: &Rc<RefCell<Zeroizing<Vec<u8>>>>) -> Self {
        Self {
            input: Cursor::new(input.to_vec()),
            output: Rc::clone(output),
        }
    }
}

impl Read for Buffer {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Buffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Plain for Buffer {
    fn timeouts(&self, _read: Duration, _write: Duration) -> io::Result<()> {
        Ok(())
    }

    fn close(&self) {}
}

fn broker() -> &'static Broker {
    static BROKER: OnceLock<Broker> = OnceLock::new();
    BROKER.get_or_init(|| {
        let policy = Policy::parse(SECRETS).expect("the fuzzing secrets lint");
        let held = policy
            .secrets
            .into_iter()
            .zip([VALUE, OTHER_VALUE])
            .map(|(s, v)| (s, Zeroizing::new(v.to_owned())))
            .collect();
        Broker::new(held).expect("the fuzzing broker")
    })
}

fn tls() -> &'static Tls {
    static TLS: OnceLock<Tls> = OnceLock::new();
    TLS.get_or_init(|| {
        let ca = new_ca(&[HOST.to_owned()]).expect("a CA");
        let roots = Roots::Pem(ca.cert_pem.clone());
        Tls::new(&ca.cert_pem, &ca.key_pem, &roots, &[HOST.to_owned()]).expect("the CA's Tls")
    })
}

/// Run one exchange: `client` is what the agent sends inside the decrypted
/// tunnel, `upstream` what the host answers. With `ruled`, [`HOST`] has a
/// request rule that denies `POST /repos/*/*/pulls` (ADR-062), which the
/// secret's `allow` names; with `reads_only`, the session's taint leaves
/// the host to reads.
pub fn exchange(client: &[u8], upstream: &[u8], ruled: bool, reads_only: bool) -> Exchanged {
    let requests = if ruled {
        Requests::default()
            .deny(HOST, &["POST /repos/*/*/pulls"])
            .expect("the fuzzing request rule")
    } else {
        Requests::default()
    };
    let limits = Limits::default();
    let allowed = Decision::new(Verdict::Allow);
    let record = |_: Option<&str>, _: &Decision| true;
    let still_allowed = || true;
    let reads = move || reads_only;
    let tunnel = Tunnel {
        host: HOST,
        port: PORT,
        broker: broker(),
        requests: &requests,
        tls: tls(),
        limits: &limits,
        allowed: &allowed,
        record: &record,
        still_allowed: &still_allowed,
        reads_only: &reads,
    };
    let answered = Rc::new(RefCell::new(Zeroizing::new(Vec::new())));
    let sent = Rc::new(RefCell::new(Zeroizing::new(Vec::new())));
    let mut agent = Buffer::new(client, &answered);
    let opened = Cell::new(false);
    let mut method = None;
    let result = tunnel.exchange(&mut agent, &mut method, &mut || {
        opened.set(true);
        Ok(Buffer::new(upstream, &sent))
    });
    let refused = match result {
        Ok(()) | Err(Stop::Quiet) => Vec::new(),
        Err(Stop::Refuse(_, decision) | Stop::Cut(decision)) => decision.rules,
    };
    drop(agent);
    Exchanged {
        opened: opened.get(),
        sent: sent.take(),
        answered: answered.take(),
        method,
        refused,
    }
}

/// One fuzz input as an exchange: its first byte holds the flags (`1`:
/// `ruled`, `2`: `reads_only`), the next two the length of the agent's bytes
/// (big-endian), which follow; the rest is the upstream's answer.
#[must_use]
pub fn split(data: &[u8]) -> Option<(&[u8], &[u8], bool, bool)> {
    let (&flags, rest) = data.split_first()?;
    let (len, rest) = rest.split_at_checked(2)?;
    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
    let (client, upstream) = rest.split_at_checked(len)?;
    Some((client, upstream, flags & 1 != 0, flags & 2 != 0))
}

/// [`split`]'s inverse, for seeds and tests.
#[must_use]
pub fn join(client: &[u8], upstream: &[u8], ruled: bool, reads_only: bool) -> Vec<u8> {
    let flags = u8::from(ruled) | (u8::from(reads_only) << 1);
    let len = u16::try_from(client.len()).unwrap_or(u16::MAX);
    let mut data = vec![flags];
    data.extend_from_slice(&len.to_be_bytes());
    data.extend_from_slice(&client[..usize::from(len)]);
    data.extend_from_slice(upstream);
    data
}

/// Run the exchange of one fuzz input and assert what must hold whatever the
/// agent and the host send; a broken one panics, which the fuzzer reports.
///
/// - Nothing reaches the host unless its upstream was opened, and nothing
///   is opened for a request a check refused.
/// - What reaches the host is at most one request, for the tunnel's host
///   (the `Host` check), with nothing past its body's end: no second request
///   rides the tunnel.
/// - Another host's secret, as its value or its placeholder, never reaches
///   the host, however the body is chunked.
/// - With the request rule, `POST /repos/*/*/pulls` never reaches the host,
///   though the secret's `allow` names it; with the taint, only reads do.
/// - No brokered value reaches the agent in the answer.
pub fn check(data: &[u8]) {
    let Some((client, upstream, ruled, reads_only)) = split(data) else {
        return;
    };
    let out = exchange(client, upstream, ruled, reads_only);
    let sent: &[u8] = &out.sent;
    assert!(out.opened || sent.is_empty(), "sent without opening");
    assert!(
        !out.opened || out.refused.iter().all(|r| r != REQUEST_RULE),
        "opened for a refused request"
    );
    assert!(at_most_one_request(sent), "{:?}", redacted(sent));
    // Named, never printed: an assertion message must not carry a value.
    for (secret, what) in [
        (OTHER_VALUE, "another host's secret"),
        (OTHER_PLACEHOLDER, "another host's placeholder"),
    ] {
        assert!(!contains(sent, secret.as_bytes()), "{what} reached {HOST}");
    }
    // Opened, a request may still be cut before its first byte is sent.
    if out.opened && !sent.is_empty() {
        let line = sent.split(|b| *b == b'\n').next().unwrap_or_default();
        let method = out.method.as_deref().unwrap_or_default();
        assert!(line.starts_with(method.as_bytes()), "{method}");
        if ruled {
            let pulls = method == "POST"
                && origin::parse(sent, HOST, PORT)
                    .ok()
                    .flatten()
                    .is_some_and(|_| ends_in_pulls(line));
            assert!(!pulls, "a request the rule denies reached {HOST}");
        }
        if reads_only {
            assert!(["GET", "HEAD", "OPTIONS"].contains(&method), "{method}");
        }
    }
    for (value, what) in [
        (VALUE, "the brokered value"),
        (OTHER_VALUE, "another host's value"),
    ] {
        assert!(
            !contains(&out.answered, value.as_bytes()),
            "{what} reached the agent"
        );
    }
}

/// Whether the request line `line` targets `/repos/<o>/<r>/pulls`, the path
/// the fuzzing request rule denies, as the rule reads a path (case and an
/// ending `?query` aside).
fn ends_in_pulls(line: &[u8]) -> bool {
    let target = line.split(|b| *b == b' ').nth(1).unwrap_or_default();
    let path = target.split(|b| *b == b'?').next().unwrap_or_default();
    let path = path.to_ascii_lowercase();
    let parts: Vec<&[u8]> = path.split(|b| *b == b'/').collect();
    matches!(parts.as_slice(), [b"", b"repos", o, r, b"pulls"] if !o.is_empty() && !r.is_empty())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Whether `sent` is at most one request for [`HOST`]: a head the tunnel's
/// own parser accepts for it, then no byte past the end of its body.
pub fn at_most_one_request(sent: &[u8]) -> bool {
    if sent.is_empty() {
        return true;
    }
    let Ok(Some(inner)) = origin::parse(sent, HOST, PORT) else {
        return false;
    };
    let rest = &sent[inner.head_len..];
    let mut body = BodyEnd::new(inner.framing);
    body.feed(rest).is_ok_and(|n| n == rest.len())
}

#[cfg(test)]
mod tests;
