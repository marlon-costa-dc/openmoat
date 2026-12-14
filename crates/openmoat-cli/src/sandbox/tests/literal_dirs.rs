//! A home or project whose name holds a glob character (`* ? [ ] { } ,`) or
//! `\`, in every sandbox backend: the IR writes the character as a
//! one-character class (`/h/a[*]b`), and each backend gets a rule that names
//! exactly that directory, or, where it cannot, a reported loss that withholds
//! more. A name without those characters gives the same text as before.

use std::borrow::Cow;

use openmoat_core::ir::Enforcement;
use openmoat_core::{DEFAULT_POLICY, EvalContext, Policy};
use serde_json::Value;

use crate::sandbox::patterns::{escaped, literal, literal_start, literal_tree};
use crate::sandbox::{
    Grants, claude, codex, cursor, landlock, lower_for_hosts, seatbelt, write_token,
};

/// Each character the core writes as a class, and `\`.
const SPECIAL: [char; 8] = ['*', '?', '[', ']', '{', '}', ',', '\\'];

const POLICY: &str = "version: 1\n\
     deny:\n  - id: keys\n    fs.read: ['~/.ssh/**', '${project}/**/.env']\n    \
     fs.write: ['~/.ssh/**', '${project}/.git/hooks/**']\n\
     allow:\n  - id: tools\n    fs.read: ['~/.cargo/**']\n  \
     - id: project\n    fs.read: ['${project}/**']\n    fs.write: ['${project}/**']\n";

/// The directory as the IR names it once normalised: `\` is `/`.
fn path(dir: &str) -> String {
    dir.replace('\\', "/")
}

fn session_ir(yaml: &str, home: &str, project: &str) -> Enforcement {
    let policy = Policy::parse(yaml).expect("test policy lints");
    let ctx = EvalContext {
        home: home.into(),
        project: Some(project.into()),
        real_home: None,
        real_project: None,
        moved_dirs: Vec::new(),
        cwd: project.into(),
        case_insensitive_paths: false,
    };
    openmoat_core::ir::lower(&policy, &ctx).expect("lowers")
}

fn host_ir(yaml: &str, home: &str) -> Enforcement {
    let policy = Policy::parse(yaml).expect("test policy lints");
    lower_for_hosts(&policy, home, None, Vec::new(), false).expect("lowers")
}

/// The IR text of a spliced directory reads back as the directory, and
/// globset, whether `\` escapes (Unix) or separates (Windows), matches the
/// directory's own paths with it and not a look-alike's.
#[test]
fn a_spliced_directory_reads_back_as_itself() {
    for c in SPECIAL {
        let dir = format!("/h/a{c}b");
        let text = escaped(&dir);
        assert_eq!(literal(&text).as_deref(), Some(path(&dir).as_str()), "{c}");
        assert_eq!(
            literal_start(&format!("{text}/**/.env")),
            format!("{text}/")
        );
        let tree = format!("{text}/**");
        assert_eq!(literal_tree(&tree).as_deref(), Some(path(&dir).as_str()));
        for backslash_escape in [true, false] {
            let glob = globset::GlobBuilder::new(&format!("{text}/.ssh/**"))
                .literal_separator(true)
                .backslash_escape(backslash_escape)
                .build()
                .unwrap()
                .compile_matcher();
            let own = format!("{}/.ssh/id_rsa", path(&dir));
            assert!(glob.is_match(&own), "{c} {backslash_escape}");
            assert!(
                !glob.is_match("/h/aXb/.ssh/id_rsa"),
                "{c} {backslash_escape}"
            );
        }
    }
    // a glob is still a glob; a class the policy wrote is not unescaped
    assert_eq!(literal("/h/[*]x*"), None);
    assert_eq!(literal("/h/[ab]"), None);
    assert!(matches!(literal("/h/plain"), Some(Cow::Borrowed(_))));
}

/// Seatbelt compares `literal` and `subpath` strings as written: the
/// directory is written as itself there, and escaped in a regex.
#[test]
fn seatbelt_names_the_directory_itself() {
    for c in SPECIAL {
        let (home, project) = (format!("/h/a{c}b"), format!("/w/p{c}q"));
        let ir = session_ir(POLICY, &home, &project);
        let profile = seatbelt::generate(&ir, &Grants::default()).profile;
        let (home, project) = (path(&home), path(&project));
        for filter in [
            format!("(subpath \"{home}/.ssh\")"),
            format!("(subpath \"{home}/.cargo\")"),
            format!("(subpath \"{project}\")"),
            format!("(subpath \"{project}/.git/hooks\")"),
        ] {
            assert!(profile.contains(&filter), "{c}: {filter}\n{profile}");
        }
        let one = match c {
            '\\' => "/".to_owned(),
            ',' => ",".to_owned(),
            c => format!("\\\\{c}"),
        };
        let env = format!("(regex \"^/w/p{one}q/(.*/)?\\\\.env$\")");
        assert!(profile.contains(&env), "{c}: {env}\n{profile}");
        assert!(
            !profile.contains(&format!("[{c}]")) || c == '\\',
            "{c}\n{profile}"
        );
    }
}

/// Seatbelt's regex for such a name matches the directory's files only.
#[test]
fn seatbelt_regex_matches_only_the_directory() {
    for c in SPECIAL.into_iter().filter(|c| *c != '\\') {
        let glob = format!("{}/**/.env", escaped(&format!("/w/p{c}q")));
        let re = seatbelt::regex_of(&glob);
        let re = regex::Regex::new(&re).unwrap();
        assert!(re.is_match(&format!("/w/p{c}q/a/.env")), "{c} {re}");
        assert!(
            !re.is_match("/w/pXq/a/.env") && !re.is_match("/w/pq/a/.env"),
            "{c} {re}"
        );
    }
}

/// Landlock opens each granted path: the project and the read grant are the
/// directories themselves, and a deny inside the project is listed as open.
#[test]
fn landlock_grants_the_directory_itself() {
    for c in SPECIAL {
        let (home, project) = (format!("/h/a{c}b"), format!("/w/p{c}q"));
        let ir = session_ir(POLICY, &home, &project);
        let out = landlock::generate(&ir, &Grants::default()).unwrap();
        let (home, project) = (path(&home), path(&project));
        assert!(out.rules.write.contains(&project), "{c}: {:?}", out.rules);
        assert!(out.rules.read.contains(&format!("{home}/.cargo")), "{c}");
        let open = out
            .report
            .allowances
            .iter()
            .find(|a| a.rule == landlock::INSIDE_GRANTS_ALLOWANCE && a.kind.as_str() == "fs.read")
            .unwrap_or_else(|| panic!("{c}: {:?}", out.report.allowances));
        assert!(open.patterns.iter().any(|p| p.ends_with("/**/.env")), "{c}");
    }
}

fn filesystem(sandbox: &serde_json::Map<String, Value>, key: &str) -> Vec<String> {
    serde_json::from_value(sandbox["filesystem"][key].clone()).unwrap()
}

/// Claude Code's runtime reads `*`, `?` and sets, and nothing else: `]`,
/// `{`, `}` and `,` are written as themselves, the rest stay sets. A grant it
/// would read as a glob is not made.
#[test]
fn claude_code_gets_the_runtime_spelling() {
    for c in SPECIAL {
        let home = format!("/h/a{c}b");
        let out = claude::generate(&host_ir(POLICY, &home), None, true).unwrap();
        let spelled = match c {
            '*' | '?' | '[' => format!("/h/a[{c}]b"),
            '\\' => "/h/a/b".to_owned(),
            c => format!("/h/a{c}b"),
        };
        let glob = matches!(c, '*' | '?' | '[' | ']');
        let deny = filesystem(&out.sandbox, "denyRead");
        assert!(deny.contains(&format!("{spelled}/.ssh")), "{c}: {deny:?}");
        assert!(
            out.deny_rules.contains(&format!("Read(/{spelled}/.ssh)")),
            "{c}"
        );
        let allow = filesystem(&out.sandbox, "allowRead");
        assert_eq!(
            allow.contains(&format!("{}/.cargo", path(&home))),
            !glob,
            "{c}: {allow:?}"
        );
        let listed = out
            .report
            .allowances
            .iter()
            .any(|a| a.rule == "claude-code.linux-glob-names");
        assert_eq!(listed, glob, "{c}");
        if glob {
            let lost = out
                .report
                .losses
                .iter()
                .any(|l| l.message.contains(".cargo"));
            assert!(lost, "{c}: {:?}", out.report.losses);
        }
    }
}

/// Codex reads a key with `*`, `?`, `[` or `]` as a globset glob and any
/// other as a path: the directory is a path where it can be, a glob that
/// globset reads as the directory otherwise, and never a read grant by glob.
#[test]
fn codex_gets_a_path_or_a_globset_glob() {
    for c in SPECIAL {
        let home = format!("/h/a{c}b");
        let out = codex::generate(&host_ir(POLICY, &home), &[path(&home)], None).unwrap();
        let fs = out.profile["filesystem"].as_table().unwrap();
        let glob = matches!(c, '*' | '?' | '[' | ']');
        let (deny, grant) = if glob {
            (format!("{}/.ssh/**", escaped(&home)), None)
        } else {
            let grant = format!("{}/.cargo", path(&home));
            (format!("{}/.ssh", path(&home)), Some(grant))
        };
        assert_eq!(
            fs.get(&deny).and_then(|v| v.as_str()),
            Some("deny"),
            "{c}: {fs}"
        );
        match grant {
            Some(grant) => assert_eq!(fs.get(&grant).and_then(|v| v.as_str()), Some("read")),
            None => assert!(
                fs.iter()
                    .all(|(k, v)| v.as_str() != Some("read") || !k.contains(".cargo")),
                "{c}: {fs}"
            ),
        }
    }
}

/// Cursor takes "paths and globs" with no documented syntax: a home whose
/// name holds any of these characters gets no grant, reported.
#[test]
fn cursor_grants_no_such_directory() {
    for c in SPECIAL.into_iter().filter(|c| *c != '\\') {
        let home = format!("/h/a{c}b");
        let out =
            cursor::generate(&host_ir(POLICY, &home), std::slice::from_ref(&home), None).unwrap();
        let reads: Vec<String> =
            serde_json::from_value(out.settings["additionalReadPaths"].clone()).unwrap();
        assert!(
            reads.iter().all(|r| !r.contains(".cargo")),
            "{c}: {reads:?}"
        );
        assert!(
            out.report
                .losses
                .iter()
                .any(|l| l.message.contains(".cargo")),
            "{c}"
        );
    }
}

/// The Windows token sets entries on paths: the project is the root, and a
/// deny inside it is found although the root's name holds `[` or `{`.
#[test]
fn windows_entries_name_the_directory_itself() {
    // `*`, `?` and `\` cannot be in a Windows name
    for c in ['[', ']', '{', '}', ','] {
        let (home, project) = (format!("C:/Users/a{c}b"), format!("C:/Users/a{c}b/proj"));
        let ir = session_ir(POLICY, &home, &project);
        let out = write_token::generate(&ir, &Grants::default(), &|_| true).unwrap();
        assert!(out.plan.roots.iter().any(|(r, _)| *r == project), "{c}");
        let hooks = format!("{project}/.git/hooks");
        assert!(
            out.plan
                .entries
                .iter()
                .any(|e| e.path == hooks && !e.allows),
            "{c}: {:?}",
            out.plan.entries
        );
    }
}

/// Every pattern of the default policy for ordinary homes and a project
/// comes back as written: every backend gets the text it got before.
#[test]
fn ordinary_names_are_unchanged() {
    for home in ["/Users/me", "/home/me", "C:/Users/me"] {
        let ir = session_ir(DEFAULT_POLICY, home, &format!("{home}/proj"));
        let hosts = host_ir(DEFAULT_POLICY, home);
        for access in [&ir.fs.read, &ir.fs.write, &hosts.fs.read, &hosts.fs.write] {
            for pattern in access
                .deny
                .iter()
                .chain(&access.allow)
                .flat_map(|r| &r.patterns)
            {
                assert!(
                    !matches!(literal_tree(pattern), Some(Cow::Owned(_))),
                    "{pattern}"
                );
                assert!(
                    matches!(claude::runtime_spelling(pattern), Cow::Borrowed(_)),
                    "{pattern}"
                );
            }
        }
        assert!(matches!(escaped(home), Cow::Borrowed(_)), "{home}");
    }
}
