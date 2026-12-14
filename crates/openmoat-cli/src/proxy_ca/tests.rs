use std::fmt::Write as _;
use std::path::Path;

use openmoat_core::Policy;
use openmoat_proxy::{Roots, Tls, new_ca};

use super::*;
use crate::home::write_private;

fn policy(hosts: &[&str]) -> Policy {
    let mut yaml = String::from("version: 1\nsecrets:\n");
    for (n, host) in hosts.iter().enumerate() {
        let _ = write!(
            yaml,
            "  - id: s{n}\n    host: {host}\n    header: X-K{n}\n    source: {{ env: T{n} }}\n    \
             tls: terminate\n"
        );
    }
    yaml.push_str("  - id: plain\n    host: plain.test\n    header: X-P\n    source: { env: P }\n");
    Policy::parse(&yaml).unwrap()
}

/// A state directory holding a CA for `covers`, pinned when `pinned`.
fn home_with_ca(covers: &[&str], pinned: bool) -> (tempfile::TempDir, Home) {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("state"));
    let hosts: Vec<String> = covers.iter().map(|h| (*h).to_owned()).collect();
    let ca = new_ca(&hosts).unwrap();
    write_private(&key_path(&home), ca.key_pem.as_bytes()).unwrap();
    write_private(
        &cert_path(&home),
        cert_text(&ca, &hosts, crate::time::now_ms()).as_bytes(),
    )
    .unwrap();
    let pins = if pinned { files(&home) } else { Vec::new() };
    Lock::pin(Path::new("/usr/local/bin/openmoat"), &pins)
        .unwrap()
        .save(&home.lock_path())
        .unwrap();
    (dir, home)
}

#[test]
fn terminated_hosts_are_sorted_once_each_and_plain_secrets_left_out() {
    assert_eq!(
        terminated_hosts(&policy(&["b.test", "a.test", "b.test"])),
        ["a.test", "b.test"]
    );
    assert_eq!(terminated_hosts(&policy(&[])), Vec::<String>::new());
}

/// The hosts of `requests:` entries the proxy holds are terminated too
/// (ADR-062); a `hook_only` entry needs no CA.
#[test]
fn request_rule_hosts_are_terminated_unless_hook_only() {
    let yaml = "version: 1\nrequests:\n  - id: r\n    host: r.test\n    deny: ['POST /x']\n  \
        - id: h\n    host: h.test\n    hook_only: true\n    deny: ['POST /x']\n";
    let policy = Policy::parse(yaml).unwrap();
    assert_eq!(terminated_hosts(&policy), ["r.test"]);
    assert_eq!(request_hosts(&policy), ["r.test"]);
    let default = Policy::parse(openmoat_core::DEFAULT_POLICY).unwrap();
    assert_eq!(terminated_hosts(&default), Vec::<String>::new());
}

/// The standalone proxy terminates `requests:` hosts only with a pinned CA
/// that covers them, and says so either way.
#[test]
fn the_standalone_proxy_terminates_request_hosts_only_with_a_ca_that_covers_them() {
    let yaml = "version: 1\nrequests:\n  - id: r\n    host: r.test\n    deny: ['POST /x']\n";
    let policy = Policy::parse(yaml).unwrap();
    let (_dir, home) = home_with_ca(&["r.test"], true);
    let (tls, note) = load_for_requests(&home, &policy);
    assert!(tls.is_some());
    assert!(note.unwrap().contains("received the proxy CA"));
    let (_dir, home) = home_with_ca(&["other.test"], true);
    let (tls, note) = load_for_requests(&home, &policy);
    assert!(tls.is_none());
    assert!(note.unwrap().contains("proxy ca init"));
    let (_dir, home) = home_with_ca(&["r.test"], false);
    let (tls, note) = load_for_requests(&home, &policy);
    assert!(tls.is_none());
    assert!(note.unwrap().contains("no pinned proxy CA"));
    assert!(
        load_for_requests(&home, &Policy::parse("version: 1\n").unwrap())
            .1
            .is_none()
    );
}

#[test]
fn the_certificate_file_says_what_it_is_and_still_parses() {
    let hosts = vec!["a.test".to_owned()];
    let ca = new_ca(&hosts).unwrap();
    let text = cert_text(&ca, &hosts, 0);
    assert!(
        text.starts_with("# OpenMoat proxy CA, made by `openmoat proxy ca init` on 1970-01-01\n")
    );
    assert_eq!(valid_until(&text), Some("1971-01-01"));
    assert!(text.contains("only for: a.test"));
    let roots = Roots::Pem(ca.cert_pem.clone());
    assert!(
        Tls::new(&text, &ca.key_pem, &roots, &hosts).is_ok(),
        "PEM readers skip the comment"
    );
    assert_eq!(valid_until("no header"), None);
}

/// A CA key others may read could sign certificates for them: the run stops.
#[cfg(unix)]
#[test]
fn a_ca_key_others_may_read_stops_the_run() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_dir, home) = home_with_ca(&["a.test"], true);
    let policy = policy(&["a.test"]);
    assert!(load(&home, &policy).unwrap().is_some());
    std::fs::set_permissions(key_path(&home), std::fs::Permissions::from_mode(0o640)).unwrap();
    let Err(error) = load(&home, &policy) else {
        panic!("a key of mode 640 was used");
    };
    assert!(format!("{error:#}").contains("mode 640"), "{error:#}");
}

#[test]
fn a_run_without_terminated_secrets_needs_no_ca() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().to_path_buf());
    assert!(load(&home, &policy(&[])).unwrap().is_none());
}

#[test]
fn a_missing_or_unpinned_ca_stops_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("state"));
    Lock::pin(Path::new("/usr/local/bin/openmoat"), &[])
        .unwrap()
        .save(&home.lock_path())
        .unwrap();
    let missing = load(&home, &policy(&["a.test"])).err().unwrap();
    assert!(
        format!("{missing:#}").contains("no pinned proxy CA yet"),
        "{missing:#}"
    );
    let (_dir, unpinned) = home_with_ca(&["a.test"], false);
    let refused = load(&unpinned, &policy(&["a.test"])).err().unwrap();
    assert!(
        format!("{refused:#}").contains("openmoat proxy ca init"),
        "{refused:#}"
    );
}

#[test]
fn a_pinned_ca_is_used_only_for_the_hosts_it_covers() {
    let (_dir, home) = home_with_ca(&["a.test"], true);
    let loaded = load(&home, &policy(&["a.test"])).unwrap().unwrap();
    assert!(loaded.cert_pem.contains("BEGIN CERTIFICATE"));
    assert!(loaded.notice.is_none(), "a new CA does not expire soon");
    let other = load(&home, &policy(&["a.test", "b.test"])).err().unwrap();
    let text = format!("{other:#}");
    assert!(
        text.contains("does not cover b.test") && text.contains("ca init"),
        "{text}"
    );
}

#[test]
fn trust_files_hold_the_ca_and_go_with_the_run() {
    let hosts = vec!["a.test".to_owned()];
    let ca = new_ca(&hosts).unwrap();
    let trust = Trust::write(&ca.cert_pem).unwrap();
    let dir = trust.dir().to_path_buf();
    let vars = trust.env();
    let node = vars
        .iter()
        .find(|(v, _)| *v == "NODE_EXTRA_CA_CERTS")
        .unwrap();
    assert_eq!(std::fs::read_to_string(node.1).unwrap(), ca.cert_pem);
    if let Some((_, bundle)) = vars.iter().find(|(v, _)| *v == "SSL_CERT_FILE") {
        let text = std::fs::read_to_string(bundle).unwrap();
        assert!(text.ends_with(&ca.cert_pem) && text.len() > ca.cert_pem.len());
        assert!(trust.notice().is_none());
    }
    drop(trust);
    assert!(!dir.exists(), "removed when the run ends");
}

/// `doctor` and `status` say when a proxy-held `requests:` host is not
/// covered by the CA, and when a CA exists without the `exfil-endpoints`
/// pack; nothing without a CA.
#[test]
fn status_names_an_uncovered_request_host_and_a_missing_pack() {
    let yaml = "version: 1\nrequests:\n  - id: r\n    host: r.test\n    deny: ['POST /x']\n";
    let policy = Policy::parse(yaml).unwrap();
    let (_dir, home) = home_with_ca(&["r.test"], false);
    assert_eq!(status_lines(&home, &policy), Vec::new());

    let (_dir, home) = home_with_ca(&["other.test"], true);
    let lines = status_lines(&home, &policy);
    let uncovered = lines.iter().find(|(ok, _)| !ok).unwrap();
    assert!(
        uncovered.1.contains("does not cover r.test") && uncovered.1.contains("proxy ca init"),
        "{lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|(ok, t)| !ok && t.contains("openmoat policy install exfil-endpoints.yaml")),
        "{lines:?}"
    );

    let (_dir, home) = home_with_ca(&["r.test"], true);
    let mut packs = crate::packs::Packs::default();
    packs.packs.insert(
        EXFIL_PACK.to_owned(),
        crate::packs::Installed {
            sha256: String::new(),
            signer: "team".to_owned(),
            at_ms: 0,
        },
    );
    packs.save(&home.packs_path()).unwrap();
    assert_eq!(
        status_lines(&home, &policy),
        [(true, "request rules: the proxy CA covers r.test".to_owned())]
    );
}

/// A session's trust files cover the `tls: terminate` secrets' hosts only
/// with `sandbox.proxy_tls_sessions` (ADR-141 §4); `requests:` hosts the
/// proxy holds either way.
#[test]
fn session_hosts_add_the_terminated_secrets_only_with_the_setting() {
    let secret = "secrets:\n  - id: s\n    host: s.test\n    header: X-K\n    \
                  source: { env: T }\n    tls: terminate\n";
    let requests = "requests:\n  - id: r\n    host: r.test\n    deny: ['POST /x']\n";
    let off = Policy::parse(&format!("version: 1\n{secret}{requests}")).unwrap();
    assert_eq!(session_hosts(&off), ["r.test"]);
    let on = Policy::parse(&format!(
        "version: 1\nsandbox: {{ proxy_tls_sessions: true }}\n{secret}{requests}"
    ))
    .unwrap();
    assert_eq!(session_hosts(&on), ["r.test", "s.test"]);
    let only_secret = Policy::parse(&format!(
        "version: 1\nsandbox: {{ proxy_tls_sessions: true }}\n{secret}"
    ))
    .unwrap();
    assert_eq!(session_hosts(&only_secret), ["s.test"]);
    assert_eq!(session_hosts(&policy(&[])), Vec::<String>::new());
}

/// `doctor` and `status` say whether the setting is on and which hosts the
/// proxy decrypts for, and warn without a CA that covers them.
#[test]
fn tls_session_lines_name_the_setting_and_the_hosts() {
    let secret = "secrets:\n  - id: s\n    host: s.test\n    header: X-K\n    \
                  source: { env: T }\n    tls: terminate\n";
    let off = Policy::parse(&format!("version: 1\n{secret}")).unwrap();
    let on = Policy::parse(&format!(
        "version: 1\nsandbox: {{ proxy_tls_sessions: true }}\n{secret}"
    ))
    .unwrap();
    let (_dir, home) = home_with_ca(&["s.test"], true);
    let lines = tls_session_lines(&home, &off);
    assert!(
        matches!(lines.as_slice(), [(true, t)] if t.contains("off") && t.contains("s.test")),
        "{lines:?}"
    );
    let lines = tls_session_lines(&home, &on);
    assert!(
        matches!(lines.as_slice(), [(true, t)] if t.contains("decrypts HTTPS to s.test")),
        "{lines:?}"
    );
    let (_dir, home) = home_with_ca(&["s.test"], false);
    let lines = tls_session_lines(&home, &on);
    assert!(
        matches!(lines.as_slice(), [(false, t)] if t.contains("proxy ca init")),
        "{lines:?}"
    );
    let (_dir, home) = home_with_ca(&["other.test"], true);
    let lines = tls_session_lines(&home, &on);
    assert!(
        lines
            .iter()
            .any(|(ok, t)| !ok && t.contains("does not cover s.test")),
        "{lines:?}"
    );
    assert_eq!(
        tls_session_lines(&home, &Policy::parse("version: 1\n").unwrap()),
        Vec::new()
    );
}
