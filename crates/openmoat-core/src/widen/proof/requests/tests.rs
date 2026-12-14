use super::*;
use crate::requests::RequestEntry;

fn entry(allow: &[&str], deny: &[&str]) -> RequestEntry {
    RequestEntry {
        id: "api".into(),
        host: "api.example.com".into(),
        allow: allow.iter().map(|s| (*s).to_owned()).collect(),
        deny: deny.iter().map(|s| (*s).to_owned()).collect(),
        hook_only: false,
    }
}

fn run(old: &[RequestEntry], new: &[RequestEntry]) -> (Outcome, Vec<Widening>) {
    let (old, new) = (
        RequestRules::for_hook(old).unwrap(),
        RequestRules::for_hook(new).unwrap(),
    );
    let mut found = Vec::new();
    let outcome = search(&old, &new, "requests (hook)", &mut found);
    (outcome, found)
}

fn cases(found: &[Widening]) -> Vec<&str> {
    found.iter().map(|w| w.case.as_str()).collect()
}

#[test]
fn the_same_rules_are_proven() {
    let rules = [entry(
        &["GET /**", "POST /repos/*/*/issues"],
        &["POST /gists", "PATCH /gists/**"],
    )];
    assert_eq!(run(&rules, &rules), (Outcome::Proven, Vec::new()));
}

/// A deny rule narrowed from `**` to `*` lets a deeper path through: the
/// search names one, which the generated samples (`/w`, `/w/w`) only reach
/// for some shapes.
#[test]
fn a_narrowed_deny_rule_is_found_with_a_request() {
    let (outcome, found) = run(
        &[entry(&[], &["PATCH /gists/**"])],
        &[entry(&[], &["PATCH /gists/*"])],
    );
    assert_eq!(outcome, Outcome::Widens);
    // the method in other letters too: a deny rule matches it as well
    assert_eq!(
        cases(&found),
        [
            "PATCH https://api.example.com/gists",
            "patch https://api.example.com/gists"
        ]
    );
    assert_eq!(
        (found[0].before, found[0].after),
        (Verdict::Deny, Verdict::Allow)
    );
}

/// A literal segment changed to another spelling: only the old one, in any
/// letters, is held; the search finds the one segment, in other letters too.
#[test]
fn a_deny_rule_moved_to_another_literal_is_found() {
    let (outcome, found) = run(
        &[entry(&[], &["POST /v2/uploads/raw"])],
        &[entry(&[], &["POST /v2/uploads/blob"])],
    );
    assert_eq!(outcome, Outcome::Widens);
    assert_eq!(
        cases(&found),
        [
            "POST https://api.example.com/v2/uploads/raw",
            "post https://api.example.com/v2/uploads/raw"
        ]
    );
}

/// An allow list that names one more path lets it through; one that names
/// one fewer, or a deny rule added, is proven.
#[test]
fn allow_lists_are_searched_both_ways() {
    let narrow = [entry(&["GET /repos/*"], &[])];
    let wide = [entry(&["GET /repos/*", "PUT /repos/*/topics"], &[])];
    let (outcome, found) = run(&narrow, &wide);
    assert_eq!(outcome, Outcome::Widens);
    // any segment where `*` stands; the first class found is a literal in
    // other letters
    assert_eq!(
        cases(&found),
        ["PUT https://api.example.com/repos/Repos/topics"]
    );
    assert_eq!(run(&wide, &narrow).0, Outcome::Proven);
    let denied = [entry(&["GET /repos/*"], &["GET /repos/secret"])];
    assert_eq!(run(&narrow, &denied).0, Outcome::Proven);
}

/// The method in other letters: a deny rule matches it, an allow rule does
/// not, so moving a method from deny to the allow list widens it.
#[test]
fn methods_in_other_letters_are_their_own_class() {
    let (outcome, found) = run(
        &[entry(&[], &["DELETE /**"])],
        &[entry(&[], &["DELETE /keys"])],
    );
    assert_eq!(outcome, Outcome::Widens);
    assert!(
        cases(&found).contains(&"DELETE https://api.example.com/"),
        "{found:#?}"
    );
}

/// A trailing `/` is matched by deny rules as the path without it.
#[test]
fn a_trailing_slash_is_read_as_the_server_reads_it() {
    let rules = [entry(&[], &["POST /gists"])];
    assert_eq!(run(&rules, &rules).0, Outcome::Proven);
    let (outcome, found) = run(&rules, &[entry(&[], &["POST /gists/"])]);
    assert_eq!(outcome, Outcome::Widens);
    assert_eq!(
        cases(&found),
        [
            "POST https://api.example.com/gists",
            "post https://api.example.com/gists"
        ]
    );
}

#[test]
fn a_host_the_new_rules_drop_widens_and_one_they_add_does_not() {
    let rules = [entry(&[], &["POST /gists"])];
    let (outcome, found) = run(&rules, &[]);
    assert_eq!(outcome, Outcome::Widens);
    assert_eq!(cases(&found), ["GET https://api.example.com/."]);
    assert_eq!(run(&[], &rules).0, Outcome::Proven);
}
