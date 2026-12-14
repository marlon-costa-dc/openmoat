//! Read roots `openmoat run` adds to one session's sandbox (ADR-147).
//!
//! - The directories the agent it starts reads, never writes, to start: its
//!   spec's `run_reads` (goose's configuration and the plugins directory that
//!   holds OpenMoat's hook), which the Isolated tier's mounts hide otherwise.
//! - On macOS, the active developer directory, which the command-line tools'
//!   shims in `/usr/bin` (`make`, `git`, `clang`) load `libxcrun.dylib` from.
//!
//! Only the sandbox's copy of the policy gets them; the hook goes on deciding
//! with the whole policy. They are read roots: nothing is written there, deny
//! rules still win over them in Seatbelt, and Landlock grants none inside a
//! denied path. A root that is not absolute, is the filesystem's root, holds
//! the home directory or OpenMoat's state directory, or lies inside the state
//! directory, is never added: it would open what the run exists to keep from
//! the agent (`~/.ssh`, the audit log, the policy).

use std::path::{Path, PathBuf};

use openmoat_core::{Policy, SandboxSettings};
use openmoat_hosts::Host;

use crate::context::path_string;
use crate::home::Home;

/// The roots added to `policy`'s sandbox for a session that starts `host`
/// (none for a program OpenMoat does not know), with `developer` the active
/// developer directory where the platform has one. `user` is the home
/// directory. Each added root is returned, as `openmoat run --verbose` and
/// the boundary record show it among the read roots.
pub fn for_run(
    policy: &mut Policy,
    home: &Home,
    (host, developer): (Option<Host>, Option<PathBuf>),
    user: &Path,
) -> anyhow::Result<Vec<String>> {
    let var = |name: &str| std::env::var(name).ok();
    let mut wanted = Vec::new();
    if let Some(host) = host {
        for read in host.spec().run_reads {
            let path_of = crate::protection::os_sandbox::path_of;
            wanted.push(path_of(home, host, *read, user, &var)?);
        }
    }
    wanted.extend(developer);
    // Resolved, as the sandboxes compare paths: a link is granted where it
    // points, and checked there. A root that does not exist is left out.
    let state = std::fs::canonicalize(home.root()).unwrap_or_else(|_| home.root().to_owned());
    let user = std::fs::canonicalize(user).unwrap_or_else(|_| user.to_owned());
    let added: Vec<String> = wanted
        .into_iter()
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .filter(|path| grantable(path, &user, &state))
        .map(|path| path_string(&path))
        .collect();
    if !added.is_empty() {
        let settings = policy.sandbox.get_or_insert_with(SandboxSettings::default);
        for root in &added {
            if !settings.read_roots.contains(root) {
                settings.read_roots.push(root.clone());
            }
        }
    }
    Ok(added)
}

/// Whether `path` may be a read root of a session: absolute, not the root,
/// and neither holding nor inside `state`, and not holding `user`.
pub fn grantable(path: &Path, user: &Path, state: &Path) -> bool {
    path.is_absolute()
        && path.parent().is_some()
        && !user.starts_with(path)
        && !state.starts_with(path)
        && !path.starts_with(state)
}

#[cfg(all(test, unix))]
mod tests;
