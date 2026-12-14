use super::{LockInstall, Reads, lock_installs};
use crate::shell::ShellContext;

fn found(command: &str) -> Vec<LockInstall> {
    let cwd = [Some("/w/app".to_owned())];
    let ctx = ShellContext {
        home: "/h",
        cwd: &cwd,
    };
    lock_installs(command, &ctx)
}

fn one(command: &str) -> (String, Reads, Option<String>, Vec<Option<String>>) {
    let mut all = found(command);
    assert_eq!(all.len(), 1, "{command}: {all:?}");
    let i = all.remove(0);
    (i.command, i.reads, i.dir, i.files)
}

#[test]
fn every_install_that_reads_a_lockfile_is_found_with_its_directory() {
    let at = |dir: &str| Some(dir.to_owned());
    for (command, shown, reads, dir) in [
        ("npm ci", "npm ci", Reads::Npm, at("/w/app")),
        ("npm install", "npm install", Reads::Npm, at("/w/app")),
        ("npm i --prefix web", "npm i", Reads::Npm, at("/w/app/web")),
        (
            "npm --prefix=/x clean-install",
            "npm clean-install",
            Reads::Npm,
            at("/x"),
        ),
        (
            "pnpm i --frozen-lockfile",
            "pnpm i",
            Reads::Pnpm,
            at("/w/app"),
        ),
        (
            "pnpm -C pkg install",
            "pnpm install",
            Reads::Pnpm,
            at("/w/app/pkg"),
        ),
        ("yarn", "yarn", Reads::Yarn, at("/w/app")),
        (
            "yarn install --frozen-lockfile",
            "yarn install",
            Reads::Yarn,
            at("/w/app"),
        ),
        (
            "yarn --cwd ui install",
            "yarn install",
            Reads::Yarn,
            at("/w/app/ui"),
        ),
        ("uv sync --frozen", "uv sync", Reads::Uv, at("/w/app")),
        (
            "uv run --project svc pytest -k x",
            "uv run",
            Reads::Uv,
            at("/w/app/svc"),
        ),
        (
            "poetry install --no-root",
            "poetry install",
            Reads::Poetry,
            at("/w/app"),
        ),
        (
            "poetry -C py sync",
            "poetry sync",
            Reads::Poetry,
            at("/w/app/py"),
        ),
        (
            "cargo build --release",
            "cargo build",
            Reads::Cargo,
            at("/w/app"),
        ),
        (
            "cargo +nightly fetch",
            "cargo fetch",
            Reads::Cargo,
            at("/w/app"),
        ),
        (
            "cargo test --manifest-path crates/x/Cargo.toml",
            "cargo test",
            Reads::Cargo,
            at("/w/app/crates/x"),
        ),
        (
            "go mod download",
            "go mod download",
            Reads::Go,
            at("/w/app"),
        ),
        (
            "go -C mod build ./...",
            "go build",
            Reads::Go,
            at("/w/app/mod"),
        ),
        ("sh -c 'npm ci'", "npm ci", Reads::Npm, at("/w/app")),
    ] {
        let (c, r, d, _) = one(command);
        assert_eq!((c.as_str(), r, d), (shown, reads, dir), "{command}");
    }
}

#[test]
fn requirements_files_are_found_where_the_command_names_them() {
    let at = |p: &str| vec![Some(p.to_owned())];
    for (command, files) in [
        (
            "pip install -r requirements.txt",
            at("/w/app/requirements.txt"),
        ),
        ("pip3 install -rdev.txt", at("/w/app/dev.txt")),
        (
            "python3 -m pip install --requirement=/r/base.txt",
            at("/r/base.txt"),
        ),
        ("uv pip install -r reqs/prod.in", at("/w/app/reqs/prod.in")),
        (
            "uv pip sync requirements.lock",
            at("/w/app/requirements.lock"),
        ),
    ] {
        let (_, reads, _, found) = one(command);
        assert_eq!((reads, found), (Reads::Requirements, files), "{command}");
    }
    let (_, _, _, two) = one("pip install -r a.txt -r b.txt");
    assert_eq!(two.len(), 2);
}

#[test]
fn installs_that_read_no_project_file_are_not_listed() {
    for command in [
        "pip install requests",
        "pip install -e .",
        "npm test",
        "npm run build",
        "yarn test",
        "cargo fmt --all",
        "cargo add serde",
        "go fmt ./...",
        "uv tool install ruff",
        "poetry show",
        "gem install -r rails",
        "bun install",
        "ls package-lock.json",
    ] {
        assert!(found(command).is_empty(), "{command}");
    }
}

#[test]
fn a_directory_that_is_not_known_is_listed_as_unknown() {
    let cwd = [Some("/w".to_owned()), None];
    let ctx = ShellContext {
        home: "/h",
        cwd: &cwd,
    };
    let dirs: Vec<_> = lock_installs("npm ci", &ctx)
        .into_iter()
        .map(|i| i.dir)
        .collect();
    assert_eq!(dirs, [Some("/w".to_owned()), None]);
    // `cd` may fail, so the install may still run where the line started
    let dirs: Vec<_> = found("cd sub && npm ci")
        .into_iter()
        .map(|i| i.dir)
        .collect();
    assert_eq!(
        dirs,
        [Some("/w/app".to_owned()), Some("/w/app/sub".to_owned())]
    );
}
