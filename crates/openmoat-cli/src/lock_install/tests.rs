//! The lockfile check against the attacks it is for and the installs of
//! daily work (ADR-139), on real files in a scratch project, with git.

use std::fmt::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use openmoat_audit::Store;
use openmoat_core::rule_id::LOCKFILE_INSTALL;
use openmoat_core::{
    Action, CompiledPolicy, DEFAULT_POLICY, Decision, EvalContext, Policy, Verdict,
};
use openmoat_hosts::Host;

use super::{Cache, Installs, Outcome, digest};
use crate::push::testrepo::{git, git_program};

struct Project {
    _dir: tempfile::TempDir,
    root: String,
    store: Store,
    policy: Policy,
}

fn project() -> Project {
    let dir = tempfile::tempdir().unwrap();
    let root = crate::context::path_string(&dir.path().canonicalize().unwrap());
    std::fs::create_dir_all(dir.path().join("p")).unwrap();
    let store = Store::open(&dir.path().join("audit.db")).unwrap();
    Project {
        root: format!("{root}/p"),
        _dir: dir,
        store,
        policy: Policy::parse(DEFAULT_POLICY).unwrap(),
    }
}

impl Project {
    fn write(&self, file: &str, text: &str) {
        let path = Path::new(&self.root).join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn git(&self, args: &[&str]) {
        git(Path::new(&self.root), args);
    }

    fn commit(&self) {
        // the repository's own files beside the project, which `.git` points at
        let data = format!("--separate-git-dir={}.git-data", self.root);
        self.git(&["init", "-q", "--template=", &data]);
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", "c"]);
    }

    fn ctx(&self) -> EvalContext {
        EvalContext {
            home: "/home/u".to_owned(),
            project: Some(self.root.clone()),
            real_home: None,
            real_project: None,
            moved_dirs: Vec::new(),
            cwd: self.root.clone(),
            case_insensitive_paths: false,
        }
    }

    /// The decision for `command` after the check, starting from `defer`.
    fn decide(&self, command: &str) -> Decision {
        self.decide_under(&self.policy, command)
    }

    fn decide_under(&self, policy: &Policy, command: &str) -> Decision {
        let ctx = self.ctx();
        let compiled = CompiledPolicy::compile(policy, &ctx).unwrap();
        let installs = installs_of(&compiled, &ctx, command);
        installs.checked(
            &self.store,
            (Host::ClaudeCode, "s"),
            Decision::new(Verdict::Defer),
        )
    }
}

/// The installs of `command`, with the test's git.
fn installs_of<'a>(
    compiled: &'a CompiledPolicy<'_>,
    ctx: &'a EvalContext,
    command: &str,
) -> Installs<'a> {
    let action = Action::Shell {
        command: command.to_owned(),
    };
    let mut installs = Installs::of(compiled, &action, ctx, &no_git());
    installs.git = Some(git_program());
    installs
}

fn no_git() -> crate::environment::Snapshot {
    serde_json::from_value(serde_json::json!({
        "version": 1, "captured_at_ms": 0, "path": [], "programs": {}
    }))
    .unwrap()
}

/// A `package-lock.json` shaped as npm writes it, with `entries` packages and
/// `extra` entries before the last.
fn npm_lock(entries: usize, extra: &str) -> String {
    let mut text = String::from(
        "{\n  \"name\": \"app\",\n  \"lockfileVersion\": 3,\n  \"requires\": true,\n  \"packages\": {\n",
    );
    for n in 0..entries {
        let _ = write!(
            text,
            "    \"node_modules/pkg-{n}\": {{\n      \"version\": \"1.{n}.0\",\n      \
             \"resolved\": \"https://registry.npmjs.org/pkg-{n}/-/pkg-{n}-1.{n}.0.tgz\",\n      \
             \"integrity\": \"sha512-{n:0>64}\",\n      \"dev\": true\n    }},\n"
        );
    }
    text.push_str(extra);
    text.push_str("    \"node_modules/last\": {\n      \"version\": \"1.0.0\"\n    }\n  }\n}\n");
    text
}

fn held(decision: &Decision, verdict: Verdict, needle: &str) {
    assert_eq!(decision.verdict, verdict, "{decision:?}");
    assert_eq!(decision.rules, [LOCKFILE_INSTALL], "{decision:?}");
    assert!(
        decision.reasons.iter().any(|r| r.contains(needle)),
        "{needle}: {decision:?}"
    );
}

#[test]
fn a_look_alike_in_the_lockfile_holds_every_install_that_reads_it() {
    let lodahs =
        "    \"node_modules/a/node_modules/lodahs\": {\n      \"version\": \"4.17.21\"\n    },\n";
    for (file, text, command) in [
        ("package-lock.json", npm_lock(5, lodahs), "npm ci"),
        ("package-lock.json", npm_lock(5, lodahs), "npm install"),
        (
            "pnpm-lock.yaml",
            "lockfileVersion: '9.0'\npackages:\n  lodahs@4.17.21:\n    resolution: {integrity: sha512-x}\n"
                .to_owned(),
            "pnpm i --frozen-lockfile",
        ),
        (
            "yarn.lock",
            "lodahs@^4.17.21:\n  version \"4.17.21\"\n".to_owned(),
            "yarn install",
        ),
        ("requirements.txt", "flask==3.0\nreqeusts==2.31\n".to_owned(), "pip install -r requirements.txt"),
        ("uv.lock", "version = 1\n[[package]]\nname = \"reqeusts\"\nversion = \"2.31.0\"\n".to_owned(), "uv sync"),
        (
            "poetry.lock",
            "[[package]]\nname = \"reqeusts\"\nversion = \"2.31.0\"\n".to_owned(),
            "poetry install",
        ),
        (
            "Cargo.lock",
            "version = 4\n[[package]]\nname = \"serde_jsno\"\nversion = \"1.0.0\"\n".to_owned(),
            "cargo fetch",
        ),
        (
            "go.sum",
            "github.com/sirupsen/logruss v1.9.3 h1:dueUQJ1C2q9oE3F7wvmSGAaVtTmUizReu6fjN8uqzbQ=\n"
                .to_owned(),
            "go mod download",
        ),
    ] {
        let p = project();
        p.write(file, &text);
        let decision = p.decide(command);
        held(&decision, Verdict::Review, "diff-package-near-miss");
        let program = command.split(' ').next().unwrap();
        assert!(decision.reasons[0].starts_with(&format!("`{program} ")), "{decision:?}");
        assert!(decision.reasons[0].contains(&format!("`{file}`")), "{decision:?}");
        // committed, it is installed all the same
        p.commit();
        held(&p.decide(command), Verdict::Review, "diff-package-near-miss");
    }
}

#[test]
fn a_workspace_root_lockfile_and_an_included_requirements_file_are_read() {
    let p = project();
    p.write(
        "package-lock.json",
        &npm_lock(
            3,
            "    \"node_modules/lodahs\": {\n      \"version\": \"1.0.0\"\n    },\n",
        ),
    );
    p.write("packages/web/package.json", "{}\n");
    let decision = p.decide("cd packages/web && npm ci");
    held(&decision, Verdict::Review, "`lodahs`");
    let p = project();
    p.write("reqs/base.txt", "reqeusts==2.31\n");
    p.write("reqs/prod.txt", "-r base.txt\nflask\n");
    held(
        &p.decide("pip install -r reqs/prod.txt"),
        Verdict::Review,
        "`reqs/base.txt`",
    );
}

#[test]
fn a_new_install_script_holds_the_install_and_a_committed_one_does_not() {
    let script = "    \"node_modules/esbuild-x\": {\n      \"version\": \"0.1.0\",\n      \
                  \"hasInstallScript\": true\n    },\n";
    let p = project();
    p.write("package-lock.json", &npm_lock(10, script));
    held(
        &p.decide("npm ci"),
        Verdict::Review,
        "install script for `esbuild-x`",
    );
    p.commit();
    assert_eq!(p.decide("npm ci").verdict, Verdict::Defer);
    // a second script added after the commit
    p.write(
        "package-lock.json",
        &npm_lock(
            10,
            &format!("{script}{}", script.replace("esbuild-x", "native-y")),
        ),
    );
    held(&p.decide("npm ci"), Verdict::Review, "`native-y`");
}

#[test]
fn a_hash_changed_since_the_commit_under_the_same_version_is_refused() {
    let p = project();
    let lock = npm_lock(40, "");
    p.write("package-lock.json", &lock);
    p.commit();
    let swapped = lock.replacen(
        &format!("sha512-{:0>64}", 7),
        &format!("sha512-{:f>64}", 7),
        1,
    );
    p.write("package-lock.json", &swapped);
    // `check-diff`'s level for a changed hash
    held(&p.decide("npm ci"), Verdict::Deny, "diff-lock-integrity");
    // the policy's `check_diff.levels` sets it, as for the merge check
    let yaml =
        format!("{DEFAULT_POLICY}\ncheck_diff:\n  levels:\n    diff-lock-integrity: review\n");
    let review = Policy::parse(&yaml).unwrap();
    held(
        &p.decide_under(&review, "npm ci"),
        Verdict::Review,
        "diff-lock-integrity",
    );
    let yaml = format!("{DEFAULT_POLICY}\ncheck_diff:\n  levels:\n    diff-lock-integrity: off\n");
    let off = Policy::parse(&yaml).unwrap();
    assert_eq!(p.decide_under(&off, "npm ci").verdict, Verdict::Defer);
}

#[test]
fn clean_lockfiles_and_absent_ones_install_without_a_question() {
    let p = project();
    p.write("package-lock.json", &npm_lock(200, ""));
    p.write("Cargo.lock", include_str!("../../../../Cargo.lock"));
    p.write("requirements.txt", "flask==3.0\nrequests>=2\n");
    for command in [
        "npm ci",
        "cargo build",
        "pip install -r requirements.txt",
        "uv sync",
        "go mod download",
        "pip install -r missing.txt",
        "npm test",
    ] {
        assert_eq!(
            p.decide(command),
            Decision::new(Verdict::Defer),
            "{command}"
        );
    }
    p.commit();
    assert_eq!(p.decide("npm ci"), Decision::new(Verdict::Defer));
    // a deny stays as it was, nothing read
    let ctx = p.ctx();
    let compiled = CompiledPolicy::compile(&p.policy, &ctx).unwrap();
    let deny = Decision::new(Verdict::Deny);
    let installs = installs_of(&compiled, &ctx, "npm ci");
    assert_eq!(
        installs.checked(&p.store, (Host::ClaudeCode, "s"), deny.clone()),
        deny
    );
}

#[test]
fn what_cannot_be_checked_needs_review() {
    let p = project();
    let big = std::fs::File::create(Path::new(&p.root).join("package-lock.json")).unwrap();
    big.set_len(super::MAX_FILE_BYTES + 1).unwrap();
    held(&p.decide("npm ci"), Verdict::Review, "more than the 16 MiB");
    let p = project();
    p.write("package-lock.json", &npm_lock(3, ""));
    let ctx = p.ctx();
    let compiled = CompiledPolicy::compile(&p.policy, &ctx).unwrap();
    let installs = installs_of(&compiled, &ctx, "npm ci");
    let cache = Cache {
        store: &p.store,
        host: "t".to_owned(),
        session: "s",
    };
    let past = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap();
    let late = installs.check(&cache, past);
    assert_eq!(late.found.len(), 0, "{late:?}");
    assert!(
        late.unchecked[0].contains("was not checked within"),
        "{late:?}"
    );
    let in_time = installs.check(&cache, Instant::now() + Duration::from_secs(60));
    assert_eq!(in_time, Outcome::default());
    held(
        &p.decide("cd \"$X\" && npm ci"),
        Verdict::Review,
        "directory that is not known",
    );
}

#[test]
fn an_unchanged_file_is_checked_once_and_then_read_from_the_cache() {
    let p = project();
    let lock = npm_lock(3000, "");
    p.write("package-lock.json", &lock);
    p.commit();
    let started = Instant::now();
    assert_eq!(p.decide("npm ci").verdict, Verdict::Defer);
    let first = started.elapsed();
    let path = format!("{}/package-lock.json", p.root);
    let blob = git(
        Path::new(&p.root),
        &["rev-parse", "HEAD:./package-lock.json"],
    );
    let key = digest(&path, Some(blob.trim()), &lock);
    let row = p
        .store
        .session_cache("s", "claude-code+lockfiles", &key)
        .unwrap();
    assert_eq!(row.map(|r| r.state).as_deref(), Some("[]"));
    let started = Instant::now();
    assert_eq!(p.decide("npm ci").verdict, Verdict::Defer);
    let cached = started.elapsed();
    eprintln!(
        "lockfile check, {} bytes, 3000 entries: first {first:?}, cached {cached:?}",
        lock.len()
    );
    // a debug build on a loaded machine; the guard's own budget is for a release build
    assert!(first < Duration::from_secs(30), "{first:?}");
}
