use std::path::Path;

use openmoat_core::{DEFAULT_POLICY, EvalContext, Policy};

use super::*;
use crate::sandbox::Grants;
use crate::sandbox::bwrap::{Generated, generate};

/// The Isolated tier's mounts for a project under `home` with the default
/// policy, as the host computes them for the guest.
fn isolated_mounts(home: &Path, writes: &[String]) -> Generated {
    let home = home.to_string_lossy().into_owned();
    let project = format!("{home}/proj");
    let ctx = EvalContext {
        home: home.clone(),
        project: Some(project.clone()),
        real_home: None,
        real_project: None,
        moved_dirs: Vec::new(),
        cwd: project.clone(),
        case_insensitive_paths: false,
    };
    let grants = Grants {
        proxy_port: Some(18080),
        tmpdir: None,
        program: Some("/usr/bin/agent".into()),
        writes: writes.to_vec(),
        terminals: Vec::new(),
        trust: None,
        tool_shell: None,
        helpers: None,
        listen: None,
    };
    let mut policy = Policy::parse(DEFAULT_POLICY).unwrap();
    policy.sandbox = None;
    let ir = openmoat_core::ir::lower(&policy, &ctx).unwrap();
    generate(&ir, &grants, &[project]).unwrap()
}

fn spec_for(home: &Path, writes: &[String]) -> RunSpec {
    let generated = isolated_mounts(home, writes);
    let project = format!("{}/proj", home.display());
    let roots: Vec<(String, bool)> = std::iter::once((project.clone(), false))
        .chain(writes.iter().map(|w| (w.clone(), false)))
        .collect();
    let shares = shares(&roots);
    RunSpec {
        version: SPEC_VERSION,
        argv: vec!["agent".into()],
        env: Vec::new(),
        cwd: project,
        uid: 501,
        gid: 20,
        home: home.to_string_lossy().into_owned(),
        binaries: Vec::new(),
        covers: covers(&generated.mounts, &shares),
        placeholders: placeholders(&generated.placeholders, &shares),
        shares,
        proxy_port: 18080,
        terminal: None,
    }
}

/// Attack: the guest sees no path the policy denies inside the project. A
/// `.env` file, a folder of them, a `.env` deeper down and `.git` (writes
/// denied) are covered; a file next to them is shared as is; the home folder
/// and the state folder are not shared at all.
#[test]
fn a_denied_path_is_not_visible_in_the_share_view() {
    let dir = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(dir.path()).unwrap();
    // The state folder need not exist: nothing outside the shares is in the
    // guest at all.
    for sub in ["proj/src", "proj/.env.d", "proj/.git"] {
        std::fs::create_dir_all(home.join(sub)).unwrap();
    }
    for file in ["proj/.env", "proj/src/.env.local", "proj/src/main.rs"] {
        std::fs::write(home.join(file), "x").unwrap();
    }
    let spec = spec_for(&home, &[]);
    let p = |rel: &str| format!("{}/{rel}", home.display());
    assert_eq!(spec.view(&p("proj/.env")), View::Hidden);
    assert_eq!(spec.view(&p("proj/.env.d/inner")), View::Hidden);
    assert_eq!(spec.view(&p("proj/src/.env.local")), View::Hidden);
    assert_eq!(spec.view(&p("proj/.git/hooks/pre-commit")), View::ReadOnly);
    assert_eq!(spec.view(&p("proj/src/main.rs")), View::ReadWrite);
    assert_eq!(spec.view(&p(".moat/policy.lock")), View::NotShared);
    assert_eq!(spec.view(&p("other/file")), View::NotShared);
    assert_eq!(spec.shares.len(), 1);
    // `.envrc` does not exist: a placeholder is made for it, then covered.
    assert!(
        spec.placeholders
            .iter()
            .any(|ph| ph.path == p("proj/.envrc")),
        "{:#?}",
        spec.placeholders
    );
    assert_eq!(spec.view(&p("proj/.envrc")), View::Hidden);
}

#[test]
fn shares_drop_what_another_share_already_gives_and_keep_tags_short() {
    let roots = vec![
        ("/p".to_owned(), false),
        ("/p/sub".to_owned(), false),
        ("/p/sub2".to_owned(), true),
        ("/ca".to_owned(), true),
        ("/ca/x".to_owned(), false),
        ("/pp".to_owned(), false),
    ];
    let got = shares(&roots);
    let paths: Vec<(&str, bool, &str)> = got
        .iter()
        .map(|s| (s.path.as_str(), s.read_only, s.tag.as_str()))
        .collect();
    assert_eq!(
        paths,
        [
            ("/p", false, "om0"),
            ("/ca", true, "om1"),
            // read-write inside a read-only share needs a share of its own
            ("/ca/x", false, "om2"),
            ("/pp", false, "om3"),
        ]
    );
    assert!(within("/a/b", "/a/") && within("/a", "/a") && !within("/ab", "/a"));
}

#[test]
fn the_guest_gets_the_runs_environment_with_its_own_paths() {
    let inherited = [
        ("PATH".into(), "/opt/homebrew/bin".into()),
        ("WITHHELD".into(), "x".into()),
        ("KEPT".into(), "k".into()),
    ];
    let set = [
        ("WITHHELD".into(), None),
        ("HTTPS_PROXY".into(), Some("http://run@127.0.0.1:1".into())),
    ];
    let env = guest_env(inherited, set);
    let get = |name: &str| env.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str());
    assert_eq!(get("PATH"), Some(GUEST_OWN[0].1));
    assert_eq!(get("TMPDIR"), Some("/tmp"));
    assert_eq!(get("WITHHELD"), None);
    assert_eq!(get("KEPT"), Some("k"));
    assert_eq!(get("HTTPS_PROXY"), Some("http://run@127.0.0.1:1"));
}

#[test]
fn the_spec_round_trips_and_refuses_unknown_fields() {
    let spec = RunSpec {
        version: SPEC_VERSION,
        argv: vec!["agent".into(), "--flag".into()],
        env: vec![("A".into(), "b".into())],
        cwd: "/p".into(),
        uid: 1,
        gid: 2,
        home: "/h".into(),
        binaries: vec!["/h/bin/openmoat".into()],
        shares: shares(&[("/p".to_owned(), false)]),
        covers: vec![Cover::Hide {
            path: "/p/.env".into(),
            dir: false,
        }],
        placeholders: Vec::new(),
        proxy_port: 1,
        terminal: Some((24, 80)),
    };
    let json = serde_json::to_string(&spec).unwrap();
    assert_eq!(serde_json::from_str::<RunSpec>(&json).unwrap(), spec);
    let extra = json.replacen('{', "{\"shell\":\"/bin/sh\",", 1);
    assert!(serde_json::from_str::<RunSpec>(&extra).is_err());
}
