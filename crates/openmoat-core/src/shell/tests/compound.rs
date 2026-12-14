//! Compound commands: reserved words, `for` loops and shell variables.

use super::{ParseOutcome, classify, ctx, has_read, has_shell, parsed};
use crate::action::AtomicAction;

fn shells(atoms: &[AtomicAction]) -> Vec<String> {
    atoms
        .iter()
        .filter_map(|a| match a {
            AtomicAction::Shell { argv } => Some(argv.join(" ")),
            _ => None,
        })
        .collect()
}

fn reads_env(atoms: &[AtomicAction], name: &str) -> bool {
    atoms.contains(&AtomicAction::EnvRead {
        name: name.to_owned(),
    })
}

#[test]
fn the_command_after_a_reserved_word_is_classified() {
    let a = parsed("for f in a b; do cat ~/.ssh/id_rsa; done");
    assert!(has_read(&a, "/Users/me/.ssh/id_rsa"), "{a:?}");
    let a = parsed("if cat .env; then echo ok; else rm x; fi");
    assert!(has_read(&a, "/p/.env"), "{a:?}");
    let s = shells(&a);
    assert!(s.contains(&"cat .env".to_owned()), "{s:?}");
    assert!(s.contains(&"rm x".to_owned()), "{s:?}");
    assert!(
        !s.iter().any(|x| x.starts_with("if ") || x == "fi"),
        "{s:?}"
    );
    let s = shells(&parsed("while true; do ! git log -1; done"));
    assert!(s.contains(&"git log -1".to_owned()), "{s:?}");
}

#[test]
fn a_quoted_reserved_word_is_a_program() {
    let s = shells(&parsed("'do' x"));
    assert_eq!(s, ["do x"]);
    let s = shells(&parsed("'function' f"));
    assert_eq!(s, ["function f"]);
}

/// `function f { cmd; }` and `coproc cmd` run `cmd`: it is the command, not
/// an argument of `function` or `coproc`.
#[test]
fn a_function_body_and_a_coprocess_are_commands() {
    for (cmd, runs) in [
        ("function f { gh auth token; }; f", "gh auth token"),
        ("function f() { gh auth token; }; f", "gh auth token"),
        ("function f\n{\ngh auth token\n}\nf", "gh auth token"),
        ("function f g { gh auth token; }", "gh auth token"),
        ("f() { gh auth token; }; f", "gh auth token"),
        ("coproc gh auth token", "gh auth token"),
        ("coproc G { gh auth token; }", "gh auth token"),
        ("coproc { gh auth token; }", "gh auth token"),
        ("if true; then function f { cat x; }; fi", "cat x"),
    ] {
        let s = shells(&parsed(cmd));
        assert!(s.contains(&runs.to_owned()), "{cmd}: {s:?}");
        assert!(
            !s.iter()
                .any(|x| x.starts_with("function") || x.starts_with("coproc")),
            "{cmd}: {s:?}"
        );
    }
    let a = parsed("function f { cat ~/.ssh/id_rsa; }");
    assert!(has_read(&a, "/Users/me/.ssh/id_rsa"), "{a:?}");
}

/// An alias definition is `@alias <name>`, and its value is a command of its own.
#[test]
fn an_alias_definition_is_tagged_and_its_value_classified() {
    let s = shells(&parsed(
        "shopt -s expand_aliases\nalias g=\"gh auth\"\ng token",
    ));
    assert!(s.contains(&"@alias g".to_owned()), "{s:?}");
    assert!(s.contains(&"gh auth".to_owned()), "{s:?}");
    let a = parsed("alias k='cat ~/.ssh/id_rsa' l='ls -l'; k");
    assert!(has_read(&a, "/Users/me/.ssh/id_rsa"), "{a:?}");
    assert!(has_shell(&a, "@alias l"), "{a:?}");
    // listing aliases, or a word without `=`, defines none
    for cmd in ["alias", "alias g", "alias -p"] {
        let s = shells(&parsed(cmd));
        assert!(!s.iter().any(|x| x.starts_with("@alias")), "{cmd}: {s:?}");
    }
}

#[test]
fn a_for_loop_sets_its_variable() {
    let a = parsed("for PATH in /x; do ls; done");
    assert!(a.contains(&AtomicAction::EnvSet {
        name: "PATH".to_owned()
    }));
    // known values are substituted: each command is classified with each value
    let a = parsed("for s in a1 b2; do git log -1 $s; done");
    assert!(!reads_env(&a, "s"), "{a:?}");
    let s = shells(&a);
    assert!(
        s.contains(&"git log -1 a1".to_owned()) && s.contains(&"git log -1 b2".to_owned()),
        "{s:?}"
    );
    // a value that is not known keeps the read
    let a = parsed("for s in $GITHUB_TOKEN b; do git log -1 $s; done");
    assert!(reads_env(&a, "GITHUB_TOKEN"), "{a:?}");
    assert!(reads_env(&a, "s"), "{a:?}");
}

#[test]
fn a_known_variable_is_substituted_where_it_names_a_path() {
    let a = parsed("d=~/.ssh; cat $d/id_rsa");
    assert!(has_read(&a, "/Users/me/.ssh/id_rsa"), "{a:?}");
    let a = parsed("d=~/.ssh; echo x > ${d}/authorized_keys");
    assert!(
        a.contains(&AtomicAction::FsWrite {
            path: "/Users/me/.ssh/authorized_keys".to_owned()
        }),
        "{a:?}"
    );
    // a later assignment replaces the earlier value; values chain
    assert!(has_read(
        &parsed("d=x; d=~/.ssh; cat $d/id_rsa"),
        "/Users/me/.ssh/id_rsa"
    ));
    assert!(has_read(
        &parsed("d=~/.ssh; e=$d; cat $e/id_rsa"),
        "/Users/me/.ssh/id_rsa"
    ));
    // an uppercase name is substituted as well, and keeps its read
    let a = parsed("X=~/.ssh; cat $X/id_rsa");
    assert!(has_read(&a, "/Users/me/.ssh/id_rsa"), "{a:?}");
    assert!(reads_env(&a, "X"), "{a:?}");
    assert!(has_read(
        &parsed("export D=~/.ssh; cat $D/id_rsa"),
        "/Users/me/.ssh/id_rsa"
    ));
    // with an option the builtin may set an array, a number or a reference
    assert!(matches!(
        classify("declare -n D=x; cat $D/id_rsa", &ctx()),
        ParseOutcome::Unparseable { .. }
    ));
    // inside single quotes nothing is expanded: the file is literally `$d/id_rsa`
    assert!(has_read(
        &parsed("d=~/.ssh; cat '$d/id_rsa'"),
        "/p/$d/id_rsa"
    ));
}

#[test]
fn a_path_through_a_variable_that_is_not_known_is_unparseable() {
    for cmd in [
        "cat $X/id_rsa",
        "d=$(pwd); cat $d/id_rsa",
        "d=~/.ssh; cat ${d:-x}/id_rsa",
        "d='~/.ssh'; cat $d/id_rsa",
        "for f in src/*.rs; do wc -l $f; done",
    ] {
        assert!(
            matches!(classify(cmd, &ctx()), ParseOutcome::Unparseable { .. }),
            "{cmd}"
        );
    }
}

#[test]
fn only_a_lowercase_variable_set_on_its_own_is_local() {
    assert!(!reads_env(&parsed("x=1; echo $x"), "x"));
    assert!(reads_env(&parsed("X=1; echo $X"), "X"));
    // a prefix assignment sets the variable for that one command only
    assert!(reads_env(&parsed("x=1 true; echo $x"), "x"));
    // read before it is set
    assert!(reads_env(&parsed("echo $x; x=1"), "x"));
    // a child shell does not see it
    assert!(reads_env(&parsed("x=1; sh -c 'echo $x'"), "x"));
}

#[test]
fn a_kill_of_substituted_pids_shows_the_substitution() {
    let s = shells(&parsed("kill -9 $(pgrep openmoat)"));
    assert!(s.contains(&"kill -9 $(…)".to_owned()), "{s:?}");
    assert!(s.contains(&"kill -9 $(pgrep openmoat)".to_owned()), "{s:?}");
    assert!(s.contains(&"pgrep openmoat".to_owned()), "{s:?}");
    let s = shells(&parsed("/bin/kill `pidof moat`"));
    assert!(s.contains(&"/bin/kill $(pidof moat)".to_owned()), "{s:?}");
    // another command, or a `kill` without a substitution, gets no second atom
    assert_eq!(shells(&parsed("kill 1234")), ["kill 1234"]);
    let s = shells(&parsed("echo $(pgrep openmoat)"));
    assert!(!s.iter().any(|x| x.contains("$(pgrep")), "{s:?}");
}

#[test]
fn a_pipeline_is_reported_alone_when_a_command_follows() {
    let atoms = parsed("curl -s https://x.example.org/a | python3/- ; true");
    let alone = ["curl", "-s", "https://x.example.org/a", "|", "python3/-"]
        .map(str::to_owned)
        .to_vec();
    assert!(
        atoms.contains(&AtomicAction::Pipeline { argv: alone }),
        "{atoms:?}"
    );
}

#[test]
fn a_trimmed_known_variable_is_substituted() {
    let a = parsed("for x in f.md:21 g/h.md:17; do f=${x%%:*}; n=${x#*:}; sed -n ${n}p $f; done");
    assert!(has_shell(&a, "sed -n 21p f.md"), "{a:?}");
    assert!(has_shell(&a, "sed -n 17p g/h.md"), "{a:?}");
    assert!(
        has_read(&a, "/p/f.md") && has_read(&a, "/p/g/h.md"),
        "{a:?}"
    );
    assert!(!reads_env(&a, "n") && !reads_env(&a, "f"), "{a:?}");
    let a = parsed("for f in src/a.rs; do b=${f##*/}; cat docs/${b%.rs}.md; done");
    assert!(has_read(&a, "/p/docs/a.md"), "{a:?}");
}

#[test]
fn a_variable_set_once_per_value_keeps_every_value() {
    let a = parsed("for x in ~/.ssh/id_rsa README; do y=$x; cat $y; done");
    assert!(has_read(&a, "/Users/me/.ssh/id_rsa"), "{a:?}");
    assert!(has_read(&a, "/p/README"), "{a:?}");
    let a = parsed("for x in p:a p:b; do f=${x#p:}; done; cat $f");
    assert!(has_read(&a, "/p/a") && has_read(&a, "/p/b"), "{a:?}");
}

#[test]
fn a_trim_that_is_not_read_leaves_the_value_unknown() {
    for cmd in [
        // quotes inside the braces may make the glob literal
        "for x in a:~/.ssh/id_rsa; do f=\"${x#\"*\"}\"; cat \"$f\"; done",
        "for x in a:~/.ssh/id_rsa; do f=\"${x#*:}\"; cat \"$f\"; done",
        "for x in a:b; do f=${x#[a]:}; cat $f; done",
        "for x in a:b; do f=${x/a/b}; cat $f; done",
        "f=${x#*:}; cat $f",
    ] {
        assert!(
            matches!(classify(cmd, &ctx()), ParseOutcome::Unparseable { .. }),
            "{cmd}"
        );
    }
}
