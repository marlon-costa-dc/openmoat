use std::path::PathBuf;

use super::*;
use crate::commands::run::vm::spec::{GUEST_OPENMOAT, shares};

/// Records each call; the spec is a file in a temporary folder.
struct Recorded {
    spec_dir: PathBuf,
    tops: Vec<String>,
    calls: Vec<String>,
}

impl GuestSys for Recorded {
    fn new_root(&mut self) -> Result<(Vec<String>, PathBuf)> {
        self.calls.push("new_root".into());
        Ok((self.tops.clone(), self.spec_dir.clone()))
    }
    fn drop_spec(&mut self) -> Result<()> {
        self.calls.push("drop_spec".into());
        Ok(())
    }
    fn mount_share(&mut self, share: &Share) -> Result<()> {
        self.calls
            .push(format!("share {} {}", share.tag, share.path));
        Ok(())
    }
    fn enter_root(&mut self) -> Result<()> {
        self.calls.push("enter_root".into());
        Ok(())
    }
    fn cover(&mut self, cover: &Cover) -> Result<()> {
        self.calls.push(format!("cover {cover:?}"));
        Ok(())
    }
}

fn spec(project: &str) -> RunSpec {
    RunSpec {
        version: SPEC_VERSION,
        argv: vec!["agent".into()],
        env: Vec::new(),
        cwd: project.to_owned(),
        uid: rustix::process::getuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
        home: format!("{project}/home"),
        // A made-up name: the development machine's own OpenMoat keeps
        // processes from writing a file named after it.
        binaries: vec![format!("{project}/home/bin/guard-binary")],
        shares: shares(&[(project.to_owned(), false)]),
        covers: vec![
            Cover::Hide {
                path: format!("{project}/.env"),
                dir: false,
            },
            Cover::ReadOnly {
                path: format!("{project}/.git"),
            },
        ],
        placeholders: vec![GuestPlaceholder {
            // A made-up denied name: the development machine's own OpenMoat
            // keeps processes from writing `.envrc`.
            path: format!("{project}/denied-name"),
            dir: false,
            contents: String::new(),
        }],
        proxy_port: 18080,
        terminal: None,
    }
}

fn recorded(spec: &RunSpec) -> (tempfile::TempDir, Recorded) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join(SPEC_FILE),
        serde_json::to_string(spec).unwrap(),
    )
    .unwrap();
    let sys = Recorded {
        spec_dir: dir.path().to_path_buf(),
        tops: vec!["usr".into(), "etc".into(), "tmp".into()],
        calls: Vec::new(),
    };
    (dir, sys)
}

/// The spec's share is gone before any share mounts, and every cover and
/// placeholder is in place before `prepare` returns, which is when the
/// agent may start.
#[test]
fn the_spec_goes_and_every_cover_applies_before_the_agent_starts() {
    let project_dir = tempfile::tempdir().unwrap();
    let project = std::fs::canonicalize(project_dir.path()).unwrap();
    let project = project.to_string_lossy().into_owned();
    let wanted = spec(&project);
    let (_dir, mut sys) = recorded(&wanted);
    let (read, made) = prepare(&mut sys).unwrap();
    assert_eq!(read, wanted);
    assert_eq!(
        sys.calls,
        [
            "new_root".to_owned(),
            "drop_spec".to_owned(),
            format!("share om0 {project}"),
            "enter_root".to_owned(),
            format!("cover Hide {{ path: \"{project}/.env\", dir: false }}"),
            format!("cover ReadOnly {{ path: \"{project}/.git\" }}"),
        ]
    );
    assert_eq!(made.len(), 1);
    assert!(Path::new(&format!("{project}/denied-name")).is_file());
    // The home exists, and the hook's binary path leads to the guest's guard.
    assert!(Path::new(&format!("{project}/home")).is_dir());
    let link = std::fs::read_link(format!("{project}/home/bin/guard-binary")).unwrap();
    assert_eq!(link, Path::new(GUEST_OPENMOAT));
    // Removed afterwards while still as made; a changed one stays.
    remove_placeholders(&made);
    assert!(!Path::new(&format!("{project}/denied-name")).exists());
    let made = make_placeholders(&wanted.placeholders).unwrap();
    std::fs::write(format!("{project}/denied-name"), "written by the agent").unwrap();
    remove_placeholders(&made);
    assert!(Path::new(&format!("{project}/denied-name")).exists());
}

/// Attack: a spec that would cover the guest's own image, or a share under
/// a folder the image holds read-only, stops the init, and the spec's share
/// is dropped all the same.
#[test]
fn a_spec_not_made_by_the_run_stops_the_init() {
    let mut outside = spec("/Users/someone/proj");
    outside.covers.push(Cover::Tmpfs {
        path: "/usr/bin".into(),
    });
    let (_dir, mut sys) = recorded(&outside);
    let error = prepare(&mut sys).unwrap_err().to_string();
    assert!(error.contains("outside every share"), "{error}");
    assert_eq!(sys.calls, ["new_root", "drop_spec"]);

    let mut other_version = spec("/Users/someone/proj");
    other_version.version = SPEC_VERSION + 1;
    let (_dir, mut sys) = recorded(&other_version);
    assert!(format!("{:#}", prepare(&mut sys).unwrap_err()).contains("same release"));

    let under_usr = spec("/usr/src/proj");
    let (_dir, mut sys) = recorded(&under_usr);
    let error = prepare(&mut sys).unwrap_err().to_string();
    assert!(error.contains("stays read-only"), "{error}");
    assert!(!sys.calls.iter().any(|c| c.starts_with("share")));
}

/// A binary path that already exists in the guest (inside a share) is left
/// as it is: the link is made only where nothing stands.
#[test]
fn an_existing_binary_path_is_not_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let there = dir.path().join("guard-binary");
    std::fs::write(&there, "shared").unwrap();
    let mut wanted = spec(&dir.path().to_string_lossy());
    wanted.binaries = vec![there.to_string_lossy().into_owned()];
    link_binaries(&wanted).unwrap();
    assert_eq!(std::fs::read_to_string(&there).unwrap(), "shared");
}

#[test]
fn shares_under_tmp_are_allowed_and_the_root_is_not() {
    let tops = vec!["usr".to_owned(), "tmp".to_owned()];
    let share = |path: &str| Share {
        tag: "om0".into(),
        path: path.into(),
        read_only: false,
    };
    assert!(mount_problem(&share("/tmp/run-1"), &tops).is_none());
    assert!(mount_problem(&share("/Users/a/p"), &tops).is_none());
    assert!(mount_problem(&share("/"), &tops).is_some());
    assert!(mount_problem(&share("relative"), &tops).is_some());
}

#[test]
fn a_signal_is_128_and_its_number() {
    use std::os::unix::process::ExitStatusExt as _;
    assert_eq!(exit_code(std::process::ExitStatus::from_raw(3 << 8)), 3);
    assert_eq!(exit_code(std::process::ExitStatus::from_raw(9)), 137);
}
