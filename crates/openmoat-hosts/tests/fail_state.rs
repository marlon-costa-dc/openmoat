//! Each host's one-word hook-failure state ([`HookFailure::state`]) against
//! the rest of its spec and the docs: the state strict mode's refusal
//! (`hook-fails-open`, ADR-149), `openmoat doctor` and the `docs/LIMITS.md`
//! table read must say what the spec's prose, its hook entries and the
//! README say.

use std::path::Path;

use openmoat_hosts::{FailState, HookFailure, HookFile, Host};

fn repo_file(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(name);
    std::fs::read_to_string(path)
        .unwrap()
        .replace("\r\n", "\n")
        // Markdown wraps lines; the checks below read the text as one line.
        .replace('\n', " ")
}

fn dotted((major, minor, patch): (u64, u64, u64)) -> String {
    format!("{major}.{minor}.{patch}")
}

/// The state agrees with the spec's own words and its hook entries:
/// - closed from a version: an entry asks for the flag and the words say
///   what happens before that version;
/// - closed: no entry needs a version, and the words open with a block, or
///   the hook file layout writes the host's fail-closed key on every entry
///   (Cursor's `failClosed`), without which the host would run the call;
/// - open: the words say the call runs, or that it is not documented.
#[test]
fn each_hosts_state_matches_its_spec() {
    for host in Host::EVERY {
        let spec = host.spec();
        let facts: &HookFailure = &spec.hook_failure;
        let words = spec.on_hook_failure;
        let install = spec.install.as_ref();
        let asks_flag = install.is_some_and(|i| i.hooks.iter().any(|h| h.block_on_failure));
        let fail_closed_key = install
            .and_then(|i| i.hook_file.entries())
            .and_then(HookFile::fail_closed_key);
        match facts.state() {
            FailState::ClosedFrom(version) => {
                assert!(asks_flag, "{host:?}: no entry asks for the flag");
                assert_eq!(facts.flag_since(), Some(version), "{host:?}");
                assert!(
                    words.contains(&format!("before {}", dotted(version))),
                    "{host:?}: {words}"
                );
            }
            FailState::Closed => {
                assert!(
                    !asks_flag,
                    "{host:?}: a version-gated flag on a closed host"
                );
                assert!(
                    words.starts_with("blocks the call") || fail_closed_key.is_some(),
                    "{host:?}: {words}"
                );
            }
            FailState::Open => {
                assert!(
                    words.contains("runs the call") || words.contains("not documented"),
                    "{host:?}: {words}"
                );
                assert!(!facts.open_cases(true).is_empty(), "{host:?}");
            }
        }
    }
}

/// The README names every agent whose hook can fail open, and with the
/// version for one that fails closed only from a version; the rows of
/// `docs/THREAT_MODEL.md` §5 and `docs/LIMITS.md` are generated from the same
/// spec (`tests/docs/`).
#[test]
fn the_readme_names_each_agent_that_can_fail_open() {
    let readme = repo_file("README.md");
    let at = readme
        .find("**Some agents run a call when the hook fails**")
        .expect("README: the hook-failure limit");
    let limit = &readme[at..];
    let limit = &limit[..limit[2..].find("- **").map_or(limit.len(), |end| end + 2)];
    for host in Host::EVERY {
        let name = host.display_name();
        match host.spec().hook_failure.state() {
            FailState::Closed => {}
            FailState::Open => assert!(limit.contains(name), "README: {name} in {limit}"),
            FailState::ClosedFrom(version) => {
                let named = format!("{name} before {}", dotted(version));
                assert!(limit.contains(&named), "README: {named} in {limit}");
            }
        }
    }
    assert!(limit.contains("sandbox.strict: true"), "{limit}");
    assert!(limit.contains("openmoat run"), "{limit}");
}

/// The generated table's strict-mode column says a refusal exactly for the
/// hosts that are not closed.
#[test]
fn limits_says_strict_mode_refuses_exactly_the_open_hosts() {
    let limits = repo_file("docs/LIMITS.md");
    let table = limits
        .split("<!-- generated:hosts-hook-failure -->")
        .nth(1)
        .and_then(|rest| rest.split("<!-- /generated -->").next())
        .expect("LIMITS.md: the hook-failure table");
    for host in Host::EVERY {
        let name = host.display_name();
        let row = table
            .split(&format!("| {name} | "))
            .nth(1)
            .and_then(|rest| rest.split(" | ").nth(5))
            .unwrap_or_else(|| panic!("LIMITS.md: no row for {name}"));
        let refused = row.starts_with("every call denied outside `openmoat run`");
        assert_eq!(
            refused,
            host.spec().hook_failure.state() != FailState::Closed,
            "{name}: {row}"
        );
    }
}
