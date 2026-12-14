use std::path::{Path, PathBuf};

use openmoat_core::{DEFAULT_POLICY, EvalContext, Policy};

use super::*;
use crate::sandbox::{Grants, landlock_rules, seatbelt_profile};

#[test]
fn a_root_that_holds_the_home_or_the_state_is_never_granted() {
    let user = Path::new("/home/me");
    let state = Path::new("/home/me/.moat");
    for refused in [
        "/",
        "/home",
        "/home/me",
        "/home/me/.moat",
        "/home/me/.moat/audit",
        "relative/dir",
    ] {
        assert!(!grantable(Path::new(refused), user, state), "{refused}");
    }
    for granted in [
        "/home/me/.config/made-up",
        "/Applications/Xcode_16.4.app",
        "/opt/tools",
    ] {
        assert!(grantable(Path::new(granted), user, state), "{granted}");
    }
}

/// A made-up home in a temporary directory, resolved as the sandboxes see it.
struct Fixture {
    _dir: tempfile::TempDir,
    user: PathBuf,
    home: Home,
    tools: PathBuf,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let base = std::fs::canonicalize(dir.path()).unwrap();
    let user = base.join("home");
    let tools = base.join("tools");
    // The state directory under a name of its own: only its place matters.
    let state = user.join("state");
    for made in [state.clone(), user.join(".ssh"), tools.clone()] {
        std::fs::create_dir_all(made).unwrap();
    }
    std::fs::write(user.join(".ssh/id_rsa"), "decoy").unwrap();
    let home = Home::at(state);
    Fixture {
        _dir: dir,
        user,
        home,
        tools,
    }
}

fn context(user: &Path) -> EvalContext {
    let user = path_string(user);
    EvalContext {
        home: user.clone(),
        project: Some(format!("{user}/proj")),
        real_home: None,
        real_project: None,
        moved_dirs: Vec::new(),
        cwd: format!("{user}/proj"),
        case_insensitive_paths: false,
    }
}

/// Only the tools directory is added: the home, the state directory and a
/// path that does not exist never are, whatever asks for them.
#[test]
fn only_a_narrow_existing_root_is_added() {
    let f = fixture();
    let mut policy = Policy::parse(DEFAULT_POLICY).unwrap();
    for asked in [
        f.user.clone(),
        f.home.root().to_owned(),
        f.user.join("missing"),
    ] {
        let added = for_run(&mut policy, &f.home, (None, Some(asked.clone())), &f.user).unwrap();
        assert!(added.is_empty(), "{}", asked.display());
    }
    let added = for_run(&mut policy, &f.home, (None, Some(f.tools.clone())), &f.user).unwrap();
    assert_eq!(added, [path_string(&f.tools)]);
    let roots = &policy.sandbox.unwrap().read_roots;
    assert!(roots.contains(&path_string(&f.tools)), "{roots:?}");
}

/// The attack: with the added root, the Seatbelt profile still denies the
/// decoy key's contents after every allow (the last matching rule wins), and
/// Landlock grants nothing that holds the home or `~/.ssh`, nor any write.
#[test]
fn an_added_root_leaves_the_keys_and_the_home_closed() {
    let f = fixture();
    let mut policy = Policy::parse(DEFAULT_POLICY).unwrap();
    // As `openmoat run` lowers it: the shared temp directories, which hold
    // this made-up home, are no read roots of a run.
    crate::sandbox::shared_temp::for_run(&mut policy, cfg!(target_os = "macos"));
    let ctx = context(&f.user);
    let before = landlock_rules(&policy, &ctx, Grants::default())
        .unwrap()
        .rules;
    for_run(&mut policy, &f.home, (None, Some(f.tools.clone())), &f.user).unwrap();
    let tools = path_string(&f.tools);
    let profile = seatbelt_profile(&policy, &ctx, Grants::default())
        .unwrap()
        .profile;
    let allow = profile
        .find(&format!("(subpath \"{tools}\")"))
        .unwrap_or_else(|| panic!("{profile}"));
    let ssh = format!("{}/.ssh", path_string(&f.user));
    let deny = profile
        .rfind("deny file-read-data")
        .unwrap_or_else(|| panic!("{profile}"));
    assert!(deny > allow, "the denies come after the root\n{profile}");
    assert!(profile[deny..].contains(&ssh), "{profile}");
    let rules = landlock_rules(&policy, &ctx, Grants::default())
        .unwrap()
        .rules;
    // The root is the one new grant, a read, and holds neither the home nor `~/.ssh`.
    let new: Vec<&String> = rules
        .read
        .iter()
        .filter(|r| !before.read.contains(r))
        .collect();
    assert_eq!(new, [&tools]);
    assert_eq!(rules.write, before.write);
    let user = path_string(&f.user);
    assert!(
        !user.starts_with(&tools) && !tools.starts_with(&ssh),
        "{tools}"
    );
}
