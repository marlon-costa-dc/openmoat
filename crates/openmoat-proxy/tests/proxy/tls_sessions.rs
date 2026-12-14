//! The standalone proxy's sessions and `tls: terminate` secrets (ADR-141 §4,
//! `sandbox.proxy_tls_sessions`): an issued session that received the proxy
//! CA's trust files gets its tunnel to the secret's host terminated and the
//! value put in, through ADR-043's request loop. The attacks: a session
//! without the trust files, the setting off, a request the secret's `allow`
//! rules do not name, and the value or placeholder sent to another host
//! inside the terminated tunnel.

use openmoat_proxy::{Requests, Roots, Tls, Verify, new_ca};
use zeroize::Zeroizing;

use super::terminate::{https, https_upstream, launch_tls, request, upstream_tls};
use super::*;

/// Generated for the test; no real secret is used.
const VALUE: &str = "fake-tls-session-5b1e93c0d7a2";
const OTHER_VALUE: &str = "fake-other-session-0c7d2e4f91ab";
const PLACEHOLDER: &str = "moat-secret:svc:placeholder";
const OTHER_PLACEHOLDER: &str = "moat-secret:other:placeholder";
const ISSUED: &str = "issued-tls";

/// A credential the session-start hook issued (ADR-044), whose session did
/// or did not receive the trust files (the `.t` mark of ADR-062).
struct Issued {
    token: String,
    trusted: bool,
}

impl Verify for Issued {
    fn verify(&self, user: &[u8], password: &[u8]) -> Option<String> {
        (user == ISSUED.as_bytes() && password == self.token.as_bytes()).then(|| ISSUED.to_owned())
    }

    fn trusted(&self, user: &[u8]) -> bool {
        user == ISSUED.as_bytes() && self.trusted
    }
}

struct Session {
    h: Harness,
    /// The proxy's CA, which the session's trust files hold.
    agent_trusts: String,
    /// The upstream's own CA, for a client the proxy relays end to end.
    upstream_ca: String,
    auth: String,
}

/// A standalone proxy with a `tls: terminate` secret for owner.test whose
/// rules allow `GET /repos/**`, and a header secret for allowed.test,
/// serving one issued, clean session that received the trust files when
/// `trusted`; `setting` is `sandbox.proxy_tls_sessions`.
fn session(trusted: bool, setting: bool) -> Session {
    let (upstream_ca, config) = upstream_tls();
    let (addr, received) = https_upstream(config);
    let policy = Policy::parse(
        "version: 1\nsecrets:\n  - id: svc\n    host: owner.test\n    header: Authorization\n    \
         source: { env: FAKE_SVC }\n    tls: terminate\n    allow: ['GET /repos/**']\n\
         \x20 - id: other\n    host: allowed.test\n    header: X-Key\n    \
         source: { env: FAKE_OTHER }\n",
    )
    .unwrap();
    let secrets = policy
        .secrets
        .into_iter()
        .map(|s| {
            let value = if s.id == "svc" { VALUE } else { OTHER_VALUE };
            (s, Zeroizing::new(value.to_owned()))
        })
        .collect();
    let ca = new_ca(&["owner.test".to_owned()]).unwrap();
    let tls: &'static Tls = Box::leak(Box::new(
        Tls::new(
            &ca.cert_pem,
            &ca.key_pem,
            &Roots::Pem(upstream_ca.clone()),
            &[],
        )
        .unwrap(),
    ));
    let lookup: &'static super::sessions::Fixed = Box::leak(Box::new(super::sessions::Fixed(
        HashMap::from([(ISSUED, openmoat_core::Taint::default())]),
    )));
    let token = super::sessions::fresh_token();
    let issued: &'static Issued = Box::leak(Box::new(Issued {
        token: token.clone(),
        trusted,
    }));
    let mut sessions = Sessions::issued(issued, lookup);
    if setting {
        sessions = sessions.terminating_secrets();
    }
    let sessions: &'static Sessions<'static> = Box::leak(Box::new(sessions));
    let h = launch_tls(
        Broker::new(secrets).unwrap(),
        (addr, received),
        (tls, Box::leak(Box::new(Requests::default()))),
        sessions,
    );
    Session {
        h,
        agent_trusts: ca.cert_pem,
        upstream_ca,
        auth: format!(
            "Proxy-Authorization: {}\r\n",
            super::sessions::basic(ISSUED, &token)
        ),
    }
}

impl Session {
    /// `raw`, sent inside a tunnel the session trusts the proxy CA for.
    fn send(&self, raw: &str) -> String {
        https(&self.h, &self.auth, &self.agent_trusts, "owner.test", raw)
    }

    /// The tunnel relayed end to end: the client trusts the upstream's own CA.
    /// Returns what the upstream received.
    fn relayed(&self) -> String {
        let reply = https(
            &self.h,
            &self.auth,
            &self.upstream_ca,
            "owner.test",
            &request("DELETE /anything", self.h.port()),
        );
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
        let head = String::from_utf8(self.h.received.recv_timeout(WAIT).unwrap()).unwrap();
        let rows = self.h.rows();
        assert!(rows.iter().all(|r| !r.terminated), "{rows:?}");
        head
    }
}

#[test]
fn a_trusted_session_gets_the_value_put_in_and_never_back() {
    let t = session(true, true);
    let reply = t.send(&request("GET /repos/o/r", t.h.port()));
    assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
    assert!(!reply.contains(VALUE), "{reply}");
    let head = String::from_utf8(t.h.received.recv_timeout(WAIT).unwrap()).unwrap();
    assert!(
        head.contains(&format!("Authorization: Bearer {VALUE}\r\n")),
        "{head}"
    );
    let rows = t.h.rows();
    assert!(
        rows[0]
            .reasons
            .iter()
            .any(|r| r.contains("terminated for its brokered secrets")),
        "{rows:?}"
    );
    assert!(
        rows.iter()
            .any(|r| r.terminated && r.verdict == Verdict::Allow),
        "{rows:?}"
    );
    assert!(rows.iter().all(|r| !format!("{r:?}").contains(VALUE)));
}

/// A session that did not receive the trust files is relayed: its TLS
/// clients would not trust the proxy's leaf, and the value never goes in.
#[test]
fn an_untrusted_session_is_relayed_with_the_placeholder() {
    let head = session(false, true).relayed();
    assert!(
        head.contains(PLACEHOLDER) && !head.contains(VALUE),
        "{head}"
    );
}

/// Without the setting (or after it is turned off), even a session that
/// received the trust files for `requests:` hosts is relayed for a secret.
#[test]
fn without_the_setting_a_trusted_session_is_relayed_with_the_placeholder() {
    let head = session(true, false).relayed();
    assert!(
        head.contains(PLACEHOLDER) && !head.contains(VALUE),
        "{head}"
    );
}

#[test]
fn a_request_the_secrets_rules_do_not_name_never_reaches_the_upstream() {
    let t = session(true, true);
    for line in ["DELETE /repos/o/r", "GET /user/keys", "POST /repos/o/r"] {
        let reply = t.send(&request(line, t.h.port()));
        assert!(reply.starts_with("HTTP/1.1 403 "), "{line}: {reply}");
        assert!(reply.contains("proxy-secret-route"), "{reply}");
    }
    assert!(t.h.nothing_forwarded());
}

/// Inside a terminated tunnel to owner.test: the placeholder sent with
/// another host named, and another secret's placeholder or value, which
/// only allowed.test may receive. Each is refused before any upstream
/// connection.
#[test]
fn a_value_sent_to_another_host_inside_the_tunnel_is_refused() {
    let t = session(true, true);
    let port = t.h.port();
    let reply = t.send(&format!(
        "GET /repos/o HTTP/1.1\r\nHost: evil.test\r\nAuthorization: Bearer {PLACEHOLDER}\r\n\r\n"
    ));
    // Refused for the host it names (`proxy-request`), before any value.
    assert!(reply.starts_with("HTTP/1.1 400 "), "{reply}");
    assert!(reply.contains("proxy-request"), "{reply}");
    for carried in [OTHER_PLACEHOLDER, OTHER_VALUE] {
        let reply = t.send(&format!(
            "GET /repos/o HTTP/1.1\r\nHost: owner.test:{port}\r\nX-Key: {carried}\r\n\r\n"
        ));
        assert!(reply.starts_with("HTTP/1.1 403 "), "{reply}");
        assert!(reply.contains("proxy-secret"), "{reply}");
        assert!(!reply.contains(OTHER_VALUE), "{reply}");
    }
    assert!(t.h.nothing_forwarded());
    let rows = t.h.rows();
    assert!(
        rows.iter().all(|r| !format!("{r:?}").contains(OTHER_VALUE)),
        "{rows:?}"
    );
}
