//! Which files an install reads, as the tool finds them, and reading them.
//!
//! A lockfile is looked for where the tool starts and in each parent up to
//! the project root: npm, pnpm, yarn, Cargo, uv and Go use a workspace's
//! root lockfile from inside any of its members, so every lockfile on that
//! way is checked rather than guessing which one is the root. A tool started
//! outside the project is checked in its own directory only. Requirements
//! files are the ones the command line names and the ones they include
//! (`-r other.txt`), relative to the file that includes them.

use std::collections::VecDeque;
use std::path::Path;

use openmoat_core::{LockInstall, LockReads};

use super::MAX_FILE_BYTES;
use crate::push::git::Git;

/// One file to check and the install that reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ToRead {
    /// Absolute, `/`-separated.
    pub path: String,
    /// The install, for reasons (`npm ci`).
    pub command: String,
    /// A requirements file, whose includes are read too.
    pub requirements: bool,
}

/// The files `installs` read that exist, in order; why a directory that is
/// not known could not be looked in goes to `unchecked`.
pub(super) fn to_read(
    installs: &[LockInstall],
    project: Option<&str>,
    unchecked: &mut Vec<String>,
) -> VecDeque<ToRead> {
    let mut out = VecDeque::new();
    for install in installs {
        let Some(dir) = &install.dir else {
            unchecked.push(format!(
                "`{}` may run in a directory that is not known, so its lockfile was not found",
                install.command
            ));
            continue;
        };
        if install.reads == LockReads::Requirements {
            for file in &install.files {
                match file {
                    Some(path) => out.push_back(ToRead {
                        path: path.clone(),
                        command: install.command.clone(),
                        requirements: true,
                    }),
                    None => unchecked.push(format!(
                        "a requirements file `{}` names is in a directory that is not known",
                        install.command
                    )),
                }
            }
            continue;
        }
        for dir in upward(dir, project) {
            for name in install.reads.file_names() {
                let path = format!("{}/{name}", dir.trim_end_matches('/'));
                if Path::new(&path).is_file() {
                    out.push_back(ToRead {
                        path,
                        command: install.command.clone(),
                        requirements: false,
                    });
                }
            }
        }
    }
    out
}

/// `dir`, then each parent up to `project` when `dir` is inside it.
pub(super) fn upward(dir: &str, project: Option<&str>) -> Vec<String> {
    let mut out = vec![dir.to_owned()];
    let Some(project) = project.map(|p| p.trim_end_matches('/')) else {
        return out;
    };
    if !dir.starts_with(&format!("{project}/")) {
        return out;
    }
    let mut here = dir;
    while here != project {
        let Some((parent, _)) = here.rsplit_once('/') else {
            break;
        };
        here = parent;
        out.push(here.to_owned());
    }
    out
}

/// The text of `path`: `None` when it is absent or no file, an error saying
/// why when it is too large or cannot be read as text.
pub(super) fn read(path: &str) -> Result<Option<String>, String> {
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(None);
    };
    if !meta.is_file() {
        return Ok(None);
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!(
            "is {} MiB, more than the {} MiB OpenMoat reads",
            meta.len() / (1024 * 1024),
            MAX_FILE_BYTES / (1024 * 1024)
        ));
    }
    std::fs::read_to_string(path)
        .map(Some)
        .map_err(|e| format!("could not be read as text: {e}"))
}

/// The requirements files `text`, read from `file`, includes.
pub(super) fn included(file: &ToRead, text: &str) -> Vec<ToRead> {
    let dir = file.path.rsplit_once('/').map_or("/", |(d, _)| d);
    openmoat_core::diffscan::requirement_includes(text)
        .into_iter()
        .filter_map(|raw| openmoat_core::resolve_path(&raw, "/", None, Some(dir)))
        .map(|path| ToRead {
            path,
            command: file.command.clone(),
            requirements: true,
        })
        .collect()
}

/// The text of the git blob `id`, when it is text and not too large.
pub(super) fn blob(git: &Git, id: &str) -> Option<String> {
    let limit = usize::try_from(MAX_FILE_BYTES).unwrap_or(usize::MAX);
    let out = git.run(&["cat-file", "blob", id], limit).ok()?;
    (out.ok && !out.cut).then(|| String::from_utf8(out.bytes).ok())?
}
