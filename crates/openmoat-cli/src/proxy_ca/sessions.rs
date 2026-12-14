//! `sandbox.proxy_tls_sessions` (ADR-141 §4): the standalone `openmoat proxy`
//! decrypts HTTPS to the hosts of `tls: terminate` secrets, and puts the value
//! in there, for the Claude Code sessions its session-start hook gave the
//! proxy CA's trust files. Off, only `openmoat run` does, and the standalone
//! proxy relays those tunnels with the placeholder in them.
//!
//! What the person's own policy says is all that counts: a repository policy
//! or a pack that sets it does not load (`RepoPolicy::parse`).

use openmoat_core::Policy;
use openmoat_proxy::Tls;

use super::{pinned_tls, request_hosts};
use crate::home::Home;

/// The hosts of `policy`'s `tls: terminate` secrets, sorted, once each.
fn secret_hosts(policy: &Policy) -> Vec<String> {
    let mut hosts: Vec<String> = policy
        .secrets
        .iter()
        .filter(|s| s.terminates())
        .map(|s| s.host.clone())
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

/// The hosts a Claude Code session's trust files are for: the `requests:`
/// hosts the proxy holds (ADR-062) and, with `sandbox.proxy_tls_sessions`,
/// the hosts of `tls: terminate` secrets. Empty: the session gets no trust
/// files and an untrusted credential.
pub fn session_hosts(policy: &Policy) -> Vec<String> {
    let mut hosts = request_hosts(policy);
    if policy.proxy_tls_sessions() {
        hosts.extend(secret_hosts(policy));
        hosts.sort();
        hosts.dedup();
    }
    hosts
}

/// The standalone proxy's termination (ADR-062, ADR-141 §4): the pinned CA
/// when one is usable for the `requests:` hosts, or, with only `tls:
/// terminate` secrets and the setting on, at all; and what to say at
/// start-up about each.
pub fn load_for_sessions(home: &Home, policy: &Policy) -> (Option<Tls>, Vec<String>) {
    let (tls, note) = super::load_for_requests(home, policy);
    let mut notes: Vec<String> = note.into_iter().collect();
    let secrets = secret_hosts(policy);
    if secrets.is_empty() {
        return (tls, notes);
    }
    let named = secrets.join(", ");
    if !policy.proxy_tls_sessions() {
        notes.push(format!(
            "moat proxy: note: {named} `tls: terminate`; this proxy decrypts HTTPS there only \
             with `sandbox.proxy_tls_sessions: true` in your policy, so here HTTPS requests \
             there keep the placeholder (`openmoat run` decrypts it)"
        ));
        return (tls, notes);
    }
    // Without `requests:` hosts, nothing above loaded the CA.
    let loaded = match tls {
        Some(tls) => Ok(tls),
        None if request_hosts(policy).is_empty() => pinned_tls(home, &[]),
        None => Err(anyhow::Error::msg(
            "the proxy CA cannot be used (the warning above says why)",
        )),
    };
    match loaded {
        Ok(tls) => {
            let (covered, uncovered): (Vec<&str>, Vec<&str>) = secrets
                .iter()
                .map(String::as_str)
                .partition(|h| tls.covers(h));
            if !covered.is_empty() {
                notes.push(format!(
                    "moat proxy: note: HTTPS to {} is decrypted and the `tls: terminate` value put \
                     in for the sessions that received the proxy CA (from their agent's \
                     session-start hook, `sandbox.proxy_tls_sessions`); other sessions' tunnels there are relayed \
                     with the placeholder",
                    covered.join(", ")
                ));
            }
            if !uncovered.is_empty() {
                notes.push(format!(
                    "moat proxy: WARNING: the proxy CA does not cover {}: run `openmoat proxy ca \
                     init` in a terminal; until then HTTPS requests there keep the placeholder",
                    uncovered.join(", ")
                ));
            }
            (Some(tls), notes)
        }
        Err(why) => {
            notes.push(format!(
                "moat proxy: WARNING: `sandbox.proxy_tls_sessions` is on, but {why:#}: run \
                 `openmoat proxy ca init` in a terminal; until then HTTPS requests to {named} \
                 keep the placeholder"
            ));
            (None, notes)
        }
    }
}

/// What `openmoat doctor` and `openmoat status` say about the setting when
/// the policy has `tls: terminate` secrets or sets it (`(ok, text)`, a
/// `false` one a warning): the hosts whose HTTPS `openmoat proxy` reads for
/// Claude Code sessions, or why it reads none.
pub fn tls_session_lines(home: &Home, policy: &Policy) -> Vec<(bool, String)> {
    let secrets = secret_hosts(policy);
    let on = policy.proxy_tls_sessions();
    if !on {
        if secrets.is_empty() {
            return Vec::new();
        }
        return vec![(
            true,
            format!(
                "TLS sessions: off (`sandbox.proxy_tls_sessions`): HTTPS requests to {} through \
                 `openmoat proxy` keep the placeholder; `openmoat run` puts the value in",
                secrets.join(", ")
            ),
        )];
    }
    if secrets.is_empty() {
        return vec![(
            true,
            "TLS sessions: on (`sandbox.proxy_tls_sessions`), but no secret says `tls: \
             terminate`, so `openmoat proxy` decrypts no HTTPS for it"
                .to_owned(),
        )];
    }
    let Ok(tls) = pinned_tls(home, &[]) else {
        return vec![(
            false,
            format!(
                "TLS sessions: on (`sandbox.proxy_tls_sessions`), but there is no usable pinned \
                 proxy CA, so HTTPS requests to {} keep the placeholder; run `openmoat proxy ca \
                 init` in a terminal",
                secrets.join(", ")
            ),
        )];
    };
    let (covered, uncovered): (Vec<&str>, Vec<&str>) = secrets
        .iter()
        .map(String::as_str)
        .partition(|h| tls.covers(h));
    let mut lines = Vec::new();
    if !covered.is_empty() {
        lines.push((
            true,
            format!(
                "TLS sessions: on (`sandbox.proxy_tls_sessions`): `openmoat proxy` decrypts HTTPS \
                 to {} and puts the value in, for the agent sessions given the proxy CA",
                covered.join(", ")
            ),
        ));
    }
    if !uncovered.is_empty() {
        lines.push((
            false,
            format!(
                "TLS sessions: the proxy CA does not cover {}, so HTTPS requests there keep the \
                 placeholder; run `openmoat proxy ca init` in a terminal",
                uncovered.join(", ")
            ),
        ));
    }
    lines
}
