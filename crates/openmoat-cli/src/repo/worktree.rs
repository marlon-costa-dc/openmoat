//! Linked-worktree identity from Git's reciprocal administrative files.
//!
//! These files are untrusted. Broken links are errors, and only a validated
//! main checkout can supply another worktree's repository policy.
//
// Copyright 2026 Marlon Costa <marlon.costa@datacosmos.com.br>
// SPDX-License-Identifier: MIT OR Apache-2.0

#[cfg(not(unix))]
mod other;
#[cfg(unix)]
mod unix;

#[cfg(not(unix))]
use other::open;
#[cfg(unix)]
use unix::open;

use std::fs::{self, Metadata};
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context as _, Result, bail};

use crate::environment::Snapshot;
use crate::home::Home;
use crate::push::git::Git;

// Git's read_gitfile_gently uses this same bound.
const MAX_BYTES: u64 = 1024 * 1024;

pub(super) fn main(home: &Home, root: &Path) -> Result<Option<PathBuf>> {
    let dot_git = root.join(".git");
    let Some(meta) = metadata(&dot_git)? else {
        return Ok(None);
    };
    if meta.is_dir() {
        return Ok(None);
    }
    let text = read(&dot_git)?;
    let named = text
        .strip_prefix("gitdir: ")
        .with_context(|| format!("invalid gitfile {}: expected `gitdir: `", dot_git.display()))?;
    let gitdir = directory(root, named)?;
    let common_path = gitdir.join("commondir");
    if metadata(&common_path)?.is_none() {
        // Submodules and --separate-git-dir have no commondir. An admin
        // record with a back-pointer, or without a standalone object store,
        // is instead an incomplete linked-worktree record.
        if metadata(&gitdir.join("gitdir"))?.is_some()
            || !gitdir.join("HEAD").is_file()
            || !gitdir.join("refs").is_dir()
            || !gitdir.join("objects").is_dir()
        {
            bail!(
                "incomplete repository worktree metadata at {}",
                gitdir.display()
            );
        }
        return Ok(None);
    }
    let common = directory(&gitdir, &read(&common_path)?)?;
    let registered = fs::canonicalize(common.join("worktrees"))?;
    if gitdir.parent() != Some(registered.as_path()) {
        bail!(
            "repository worktree metadata {} is outside its common repository",
            gitdir.display()
        );
    }
    let back = gitdir.join(read(&gitdir.join("gitdir"))?);
    let root = fs::canonicalize(root)?;
    if back.file_name() != Some(std::ffi::OsStr::new(".git"))
        || back.parent().map(fs::canonicalize).transpose()?.as_deref() != Some(root.as_path())
        || fs::canonicalize(&back)? != fs::canonicalize(&dot_git)?
    {
        bail!(
            "worktree back-pointer {} does not name {}",
            back.display(),
            dot_git.display()
        );
    }
    // A bare or separately stored common directory does not identify a
    // checkout at its parent. Git itself cannot infer that separate root.
    if common.file_name() != Some(std::ffi::OsStr::new(".git")) {
        return Ok(None);
    }
    let main = common
        .parent()
        .context("repository common directory has no parent")?;
    if is_bare(home, &common)? {
        return Ok(None);
    }
    Ok(Some(main.to_path_buf()))
}

/// Missing metadata is distinct from unreadable or dangling metadata.
fn metadata(path: &Path) -> Result<Option<Metadata>> {
    match fs::metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(error)
            if error.kind() == ErrorKind::NotFound
                && fs::symlink_metadata(path).is_err_and(|e| e.kind() == ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => {
            Err(error).with_context(|| format!("reading Git metadata {}", path.display()))
        }
    }
}

fn directory(base: &Path, named: &str) -> Result<PathBuf> {
    if named.is_empty() {
        bail!(
            "empty path in repository worktree metadata at {}",
            base.display()
        );
    }
    let path = base.join(named);
    let real = fs::canonicalize(&path)
        .with_context(|| format!("resolving repository worktree metadata {}", path.display()))?;
    if !real.is_dir() {
        bail!(
            "repository worktree metadata {} is not a directory",
            real.display()
        );
    }
    Ok(real)
}

fn read(path: &Path) -> Result<String> {
    let meta =
        metadata(path)?.with_context(|| format!("missing Git metadata {}", path.display()))?;
    if !meta.is_file() || meta.len() > MAX_BYTES {
        bail!(
            "Git metadata {} must be a regular file of at most {MAX_BYTES} bytes",
            path.display()
        );
    }
    let file = open(path).with_context(|| format!("opening Git metadata {}", path.display()))?;
    if !file.metadata()?.is_file() {
        bail!("Git metadata {} is not a regular file", path.display());
    }
    let mut text = String::new();
    file.take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .with_context(|| format!("reading Git metadata {}", path.display()))?;
    if text.len() as u64 > MAX_BYTES {
        bail!("Git metadata {} exceeds {MAX_BYTES} bytes", path.display());
    }
    // Spaces belong to a Git path; only its line ending is removed.
    Ok(text.trim_end_matches(['\r', '\n']).to_owned())
}

/// Ask Git's parser about exactly the common repository's configuration,
/// including includes and, when enabled, its main-worktree configuration.
fn is_bare(home: &Home, common: &Path) -> Result<bool> {
    let program = Snapshot::load_in(home)?
        .program("git")
        .context("checking a main worktree needs git from the recorded environment snapshot")?;
    let budget = crate::push::BUDGET;
    let git = Git::new(program, common, Instant::now() + budget, budget);
    let config = common.join("config");
    let bare = config_bool(&git, common, &config, "core.bare")?;
    let worktree_config = common.join("config.worktree");
    if bare
        || !config_bool(&git, common, &config, "extensions.worktreeConfig")?
        || metadata(&worktree_config)?.is_none()
    {
        return Ok(bare);
    }
    config_bool(&git, common, &worktree_config, "core.bare")
}

fn config_bool(git: &Git, common: &Path, config: &Path, key: &str) -> Result<bool> {
    // Reject a special or oversized file before Git opens it; its native
    // runner also bounds output and kills the child on the shared deadline.
    read(config)?;
    common
        .to_str()
        .context("Git common directory is not UTF-8")?;
    config
        .to_str()
        .context("Git configuration path is not UTF-8")?;
    let common = crate::context::path_string(common);
    let config = crate::context::path_string(config);
    let out = git
        .run(
            &[
                "--git-dir",
                &common,
                "config",
                "--file",
                &config,
                "--includes",
                "--type=bool",
                "--default=false",
                "--get",
                key,
            ],
            16,
        )
        .map_err(|error| anyhow::Error::msg(error.0))?;
    if !out.ok || out.cut {
        bail!("Git could not read {key} from {config}");
    }
    match std::str::from_utf8(&out.bytes)?.trim_end_matches(['\r', '\n']) {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => bail!("Git returned an invalid boolean for {key} from {config}"),
    }
}
