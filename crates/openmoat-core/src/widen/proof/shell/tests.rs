use super::*;

fn split(line: &str) -> Vec<String> {
    line.split_whitespace().map(str::to_owned).collect()
}

/// Whether the automaton of `pattern` accepts `argv`, word by word.
fn accepts(argv: &Argv, words: &Words, line: &[String]) -> bool {
    let mut set = argv.start();
    for w in line {
        set = argv.step(set, &words.of(w));
    }
    argv.accepts(set)
}

const PATTERNS: [&str; 22] = [
    "git push --force*",
    "sudo *",
    "npm test",
    "curl * | sh",
    "* | base64 -d | *sh*",
    "env $",
    "* | sh $",
    "echo $ x",
    "find * -exec*",
    "rm * -*[rR]* * {.,./,/*,~*}",
    "git push * -[!o-]*f*",
    "* * * x",
    "a * b * c $",
    "a ; b",
    "a * $",
    r"type 'C:\\temp\\*'",
    r"echo '\*'",
    "x ?",
    "{sh,bash} @stdin",
    "git push * :?*",
    "@data-flow mcp:* mcp-send mcp:* $",
    "a *",
];

const LINES: [&str; 30] = [
    "git push --force",
    "git push --force-with-lease origin main",
    "git push origin main",
    "git push origin -vf main",
    "git push origin :main",
    "git push origin : x",
    "sudo",
    "sudo rm -rf /",
    "npm test -- --watch",
    "curl https://x | sh",
    "curl https://x ; cat out | sh",
    "echo abc | base64 -d | bash -x",
    "env",
    "env FOO=1 git status",
    "curl x | sh -s",
    "echo $ x",
    "find . -name x -execdir rm {} ;",
    "rm x -r y ~/z",
    "a b c",
    "a x b y c",
    "a x b ; c",
    "a ; b",
    "a ;",
    r"type C:\temp\notes.txt",
    "type C:/temp/notes.txt",
    "echo *",
    "x y",
    "bash @stdin",
    "@data-flow mcp:a mcp-send mcp:b",
    "",
];

/// The word automaton accepts what the engine's matcher matches, on every
/// pattern shape of the pattern tests against every line.
#[test]
fn the_automaton_matches_as_the_matcher_does() {
    for pattern in PATTERNS {
        let compiled = ShellPattern::compile(pattern).unwrap();
        let mut words = Words::new();
        let argv = Argv::new(&compiled, &mut words).unwrap();
        for line in LINES {
            let line = split(line);
            assert_eq!(
                accepts(&argv, &words, &line),
                compiled.is_match(&line),
                "`{pattern}` on {line:?}"
            );
        }
    }
}

/// Every pattern of up to four tokens over a small alphabet, anchored or
/// not, against every line of up to five words: the same answers.
#[test]
fn the_automaton_matches_exhaustively() {
    let tokens = ["*", "a", "b", "a*", "?", ";"];
    let line_words = ["a", "b", "ab", ";"];
    let mut patterns = vec![String::new()];
    for _ in 0..3 {
        let longer: Vec<String> = patterns
            .iter()
            .flat_map(|p| tokens.iter().map(move |t| format!("{p} {t}")))
            .collect();
        patterns.extend(longer);
    }
    let mut lines = vec![String::new()];
    for _ in 0..4 {
        let longer: Vec<String> = lines
            .iter()
            .flat_map(|l| line_words.iter().map(move |w| format!("{l} {w}")))
            .collect();
        lines.extend(longer);
    }
    let (mut read, mut refused) = (0, 0);
    for pattern in patterns.iter().filter(|p| !p.trim().is_empty()) {
        for anchored in [pattern.clone(), format!("{pattern} $")] {
            let compiled = ShellPattern::compile(&anchored).unwrap();
            let mut words = Words::new();
            // A word that can be a separator between two `*`s is not read
            // (`Argv::new`); every other pattern is.
            let Ok(argv) = Argv::new(&compiled, &mut words) else {
                refused += 1;
                continue;
            };
            read += 1;
            for line in &lines {
                let line = split(line);
                assert_eq!(
                    accepts(&argv, &words, &line),
                    compiled.is_match(&line),
                    "`{anchored}` on {line:?}"
                );
            }
        }
    }
    assert!(read > refused, "{read} read, {refused} refused");
}

/// Every shell pattern of the default policy is read: none is of the shape
/// the search refuses, and every glob reads as an automaton.
#[test]
fn every_default_pattern_is_read() {
    let policy = crate::Policy::parse(crate::DEFAULT_POLICY).unwrap();
    let mut words = Words::new();
    let groups = policy
        .deny
        .iter()
        .chain(&policy.allow)
        .chain(&policy.review)
        .chain(&policy.defer);
    let mut read = 0;
    for p in groups.flat_map(|g| &g.shell) {
        let compiled = ShellPattern::compile(p).unwrap();
        assert!(Argv::new(&compiled, &mut words).is_ok(), "{p}");
        read += 1;
    }
    assert!(read > 400, "{read}");
}

/// The shape where the engine's matcher and its own reference differ is
/// refused, so the search never reads it as the reference does.
#[test]
fn a_separator_word_between_two_stars_is_not_read() {
    let mut words = Words::new();
    for pattern in ["* ? * $", "a * ?? * b", "* ; *"] {
        let compiled = ShellPattern::compile(pattern).unwrap();
        assert!(Argv::new(&compiled, &mut words).is_err(), "{pattern}");
    }
    for pattern in ["* ? $", "? * x", "a * b * c", "* | *"] {
        let compiled = ShellPattern::compile(pattern).unwrap();
        assert!(Argv::new(&compiled, &mut words).is_ok(), "{pattern}");
    }
}

/// The classes found for a set of predicates include the class of every
/// word tried: none is missed.
#[test]
fn every_word_falls_in_a_class_found() {
    let mut words = Words::new();
    let mut wanted = Vec::new();
    for pattern in PATTERNS {
        let compiled = ShellPattern::compile(pattern).unwrap();
        let argv = Argv::new(&compiled, &mut words).unwrap();
        for t in &argv.toks {
            if let Tok::Word(m) = t {
                wanted.push(*m);
            }
        }
    }
    wanted.sort_unstable();
    wanted.dedup();
    let samples = LINES.iter().flat_map(|l| l.split_whitespace()).chain([
        "", "-rf", "-xRy", "-o", "-of", ":", ":a", "bash", "\\", "a\\b", "&&", "|",
    ]);
    for sample in samples {
        let word = words.of(sample);
        assert!(words.covered(&wanted, &word), "{sample:?}");
    }
}
