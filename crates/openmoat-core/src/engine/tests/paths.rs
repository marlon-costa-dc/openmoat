//! Path decisions: case sensitivity, `cd` tracking and root spellings.

use super::*;

#[test]
fn path_case_sensitivity_comes_from_the_context() {
    let p =
        policy("version: 1\ndefaults: allow\ndeny:\n  - id: secret\n    fs.read: ['~/.ssh/**']\n");
    let read = Action::FsRead {
        path: "/h/.SSH/id_rsa".into(),
    };
    let insensitive = EvalContext {
        case_insensitive_paths: true,
        ..ctx()
    };
    assert_eq!(
        evaluate(&p, &insensitive, &read).unwrap().verdict,
        Verdict::Deny
    );
    assert_eq!(evaluate(&p, &ctx(), &read).unwrap().verdict, Verdict::Allow);
}

/// Once `cd` is allowed, a relative read after it is checked where `cd` went,
/// and ordinary `cd … && build` lines keep the verdict they have without `cd`.
#[test]
fn reads_after_cd_are_checked_where_cd_went() {
    let p = policy(
        "version: 1\ndefaults: review\ndeny:\n  - id: secret\n    fs.read: ['~/.ssh/**', '~/.aws/**']\n\
         allow:\n  - id: proj\n    fs.read: ['${project}/**']\n  - id: dev\n    \
         shell: ['cd *', 'cat *', 'head *', 'ls*', 'cargo test*']\n",
    );
    let compiled = CompiledPolicy::compile(&p, &ctx()).unwrap();
    for command in [
        "cd /h/.config && cat ../.ssh/id_rsa",
        "cd /h && cat .ssh/id_rsa",
        "cd /tmp; cd /h && head .aws/credentials",
    ] {
        let d = compiled.decide(&shell(command));
        assert_eq!(
            (d.verdict, d.rules),
            (Verdict::Deny, vec!["secret".to_owned()]),
            "{command}"
        );
    }
    for command in [
        "cd src && cargo test",
        "cd crates/x && ls",
        "cd src && cat main.rs",
    ] {
        assert_eq!(
            compiled.decide(&shell(command)).verdict,
            Verdict::Allow,
            "{command}"
        );
    }
    // The read in an unknown directory needs review; the `$DIR` read is still decided.
    assert_eq!(
        compiled.decide(&shell("cd \"$DIR\" && cat id_rsa")).rules,
        ["default", "unparseable"]
    );
}

/// A project and home reached through links (macOS `/tmp` → `/private/tmp`)
/// are matched under both spellings, exclusions included; a link inside the
/// project is still checked where it points.
#[test]
fn roots_match_under_their_resolved_spelling_too() {
    use crate::realpath::MapPathResolver;

    let p = policy(
        "version: 1\ndefaults: review\ndeny:\n  - id: keys\n    fs.read: ['~/.ssh/**']\n\
         allow:\n  - id: proj\n    fs.read: ['${project}/**']\n\
         \x20   fs.write: ['${project}/**', '!${project}/.git/**']\n",
    );
    let linked = EvalContext {
        real_home: Some("/vol/h".into()),
        real_project: Some("/private/p".into()),
        ..ctx()
    };
    let links = MapPathResolver {
        links: [("/p", "/private/p"), ("/h", "/vol/h"), ("/p/e", "/etc")]
            .into_iter()
            .map(|(l, t)| (l.to_owned(), t.to_owned()))
            .collect(),
        ..MapPathResolver::default()
    };
    let compiled = CompiledPolicy::compile(&p, &linked).unwrap();
    let decide = |a: Action| {
        let d = compiled.decide_with(&a, &NoResolver, &links);
        (d.verdict, d.rules)
    };
    let read = |path: &str| Action::FsRead { path: path.into() };
    let write = |path: &str| Action::FsWrite { path: path.into() };
    let verdict = |v: Verdict, rule: &str| (v, vec![rule.to_owned()]);
    assert_eq!(decide(read("/p/a")), verdict(Verdict::Allow, "proj"));
    assert_eq!(
        decide(read("/private/p/a")),
        verdict(Verdict::Allow, "proj")
    );
    assert_eq!(
        decide(write("/private/p/a")),
        verdict(Verdict::Allow, "proj")
    );
    let git = verdict(Verdict::Review, "default");
    assert_eq!(decide(write("/private/p/.git/config")), git);
    assert_eq!(decide(write("/p/.git/config")), git);
    let keys = verdict(Verdict::Deny, "keys");
    assert_eq!(decide(read("/vol/h/.ssh/id_rsa")), keys);
    assert_eq!(decide(read("/h/.ssh/id_rsa")), keys);
    assert_eq!(
        decide(read("/p/e/hosts")),
        verdict(Verdict::Review, "default")
    );
    let unlinked = CompiledPolicy::compile(&p, &ctx()).unwrap();
    assert_eq!(
        unlinked.decide(&read("/private/p/a")).verdict,
        Verdict::Review,
        "the resolved spelling is a fact the caller supplies"
    );
}
