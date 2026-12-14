//! What the host tells the guest's init (ADR-146 §6, §7): the agent's
//! command, environment and user, the folders shared in, and the paths the
//! policy denies inside them, which the init covers before the agent starts.
//!
//! The host writes it as `run.json` in a private folder shared read-only
//! under [`SPEC_TAG`]; the init reads it and unmounts the share before the
//! agent starts.

use serde::{Deserialize, Serialize};

use crate::sandbox::bwrap::{Mount, Placeholder};

/// The virtiofs tag of the spec's share.
pub const SPEC_TAG: &str = "openmoat-spec";
/// The spec's file name in that share.
pub const SPEC_FILE: &str = "run.json";
/// The form of the spec; the init refuses another.
pub const SPEC_VERSION: u32 = 1;
/// Where the guest's root image keeps OpenMoat's Linux build, the guest's
/// first process and the `openmoat guard` its hooks run.
pub const GUEST_OPENMOAT: &str = "/usr/lib/openmoat/openmoat";

/// The run, as the guest's init reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunSpec {
    /// [`SPEC_VERSION`].
    pub version: u32,
    /// The agent and its arguments; a bare name is looked up in the guest.
    pub argv: Vec<String>,
    /// The agent's whole environment.
    pub env: Vec<(String, String)>,
    /// Where the agent starts: the project's path, the same in the guest.
    pub cwd: String,
    /// The person's user and group ids, so files the agent writes in the
    /// shares are theirs.
    pub uid: u32,
    pub gid: u32,
    /// The person's home folder path, the agent's `HOME` in the guest too:
    /// made empty there, with only the `--write` paths below it shared, so
    /// an agent's settings shared with `--write` are where it looks.
    pub home: String,
    /// Where the host's `openmoat` and `moat` binaries are, which the
    /// agent's hook settings name: in the guest each is a link to
    /// [`GUEST_OPENMOAT`], so the hook runs the guest's guard.
    pub binaries: Vec<String>,
    /// The folders shared in, each at its host path.
    pub shares: Vec<Share>,
    /// What the init covers inside the shares, in order.
    pub covers: Vec<Cover>,
    /// Names the policy denies that do not exist yet: made, then covered,
    /// and removed after the run while still as made.
    pub placeholders: Vec<GuestPlaceholder>,
    /// The proxy's port, served on the guest's loopback.
    pub proxy_port: u16,
    /// The host terminal's rows and columns, if standard input is one.
    pub terminal: Option<(u16, u16)>,
}

/// One shared folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Share {
    /// Its virtiofs tag.
    pub tag: String,
    /// The host path, and where the init mounts it.
    pub path: String,
    pub read_only: bool,
}

/// One covering mount, as the Isolated tier on Linux makes it (ADR-080).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Cover {
    /// A mode-000 blank over a denied file, or folder when `dir`.
    Hide { path: String, dir: bool },
    /// The path bound read-only over itself: a denied write.
    ReadOnly { path: String },
    /// An empty in-memory folder.
    Tmpfs { path: String },
}

/// A placeholder for a denied name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestPlaceholder {
    pub path: String,
    pub dir: bool,
    pub contents: String,
}

/// Whether `path` is `root` or below it.
pub fn within(path: &str, root: &str) -> bool {
    let root = root.trim_end_matches('/');
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The shares for `roots` (path, read-only), in order: a path inside one
/// already shared with at least its access is left out, and tags are
/// `om0`, `om1`, … (Virtualization.framework allows 36 bytes).
#[cfg_attr(
    all(target_os = "linux", not(test)),
    expect(dead_code, reason = "the host builds it")
)]
pub fn shares(roots: &[(String, bool)]) -> Vec<Share> {
    let mut out: Vec<Share> = Vec::new();
    for (path, read_only) in roots {
        let covered = out
            .iter()
            .any(|s| within(path, &s.path) && (!s.read_only || *read_only));
        if covered {
            continue;
        }
        out.push(Share {
            tag: format!("om{}", out.len()),
            path: path.trim_end_matches('/').to_owned(),
            read_only: *read_only,
        });
    }
    out
}

/// The covers of the Isolated tier's `mounts` that fall inside `shares`;
/// the rest of the guest is its own read-only root image, so nothing outside
/// them needs covering. A read-write bind is the share's own access already.
#[cfg_attr(
    all(target_os = "linux", not(test)),
    expect(dead_code, reason = "the host builds it")
)]
pub fn covers(mounts: &[Mount], shares: &[Share]) -> Vec<Cover> {
    let inside = |path: &str| shares.iter().any(|s| within(path, &s.path));
    mounts
        .iter()
        .filter_map(|mount| match mount {
            Mount::Hide { path, dir } if inside(path) => Some(Cover::Hide {
                path: path.clone(),
                dir: *dir,
            }),
            Mount::ReadOnly(path) if inside(path) => Some(Cover::ReadOnly { path: path.clone() }),
            Mount::Tmpfs(path) if inside(path) => Some(Cover::Tmpfs { path: path.clone() }),
            _ => None,
        })
        .collect()
}

/// The placeholders of `generated` inside `shares`.
#[cfg_attr(
    all(target_os = "linux", not(test)),
    expect(dead_code, reason = "the host builds it")
)]
pub fn placeholders(made: &[Placeholder], shares: &[Share]) -> Vec<GuestPlaceholder> {
    made.iter()
        .filter(|p| {
            shares
                .iter()
                .any(|s| !s.read_only && within(&p.path, &s.path))
        })
        .map(|p| GuestPlaceholder {
            path: p.path.clone(),
            dir: p.dir,
            contents: p.contents.to_owned(),
        })
        .collect()
}

/// The variables the guest's own system sets in place of the host's, whose
/// values name macOS paths the guest does not have.
#[cfg_attr(
    all(target_os = "linux", not(test)),
    expect(dead_code, reason = "the host builds it")
)]
pub const GUEST_OWN: [(&str, &str); 3] = [
    (
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ),
    ("TMPDIR", "/tmp"),
    ("SHELL", "/bin/sh"),
];

/// The agent's environment in the guest: what the run would pass on any
/// other tier (`inherited`, then `set` applied: `Some` sets, `None`
/// removes), with [`GUEST_OWN`] in place of the host's values. A name or
/// value that is not UTF-8 is left out.
#[cfg_attr(
    all(target_os = "linux", not(test)),
    expect(dead_code, reason = "the host builds it")
)]
pub fn guest_env(
    inherited: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
    set: impl IntoIterator<Item = (std::ffi::OsString, Option<std::ffi::OsString>)>,
) -> Vec<(String, String)> {
    let mut env: std::collections::BTreeMap<std::ffi::OsString, std::ffi::OsString> =
        inherited.into_iter().collect();
    for (name, value) in set {
        match value {
            Some(value) => env.insert(name, value),
            None => env.remove(&name),
        };
    }
    for (name, value) in GUEST_OWN {
        env.insert(name.into(), value.into());
    }
    env.into_iter()
        .filter_map(|(n, v)| Some((n.into_string().ok()?, v.into_string().ok()?)))
        .collect()
}

/// What the guest sees at a host path, for the tests' view of a spec.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// Not shared: the guest has its own root image there, or nothing.
    NotShared,
    /// Covered by a blank no one may open.
    Hidden,
    /// Shared, read-only.
    ReadOnly,
    /// Shared, read-write.
    ReadWrite,
    /// Under an empty in-memory folder.
    Empty,
}

#[cfg(test)]
impl RunSpec {
    /// What the agent sees at `path` once the init applied the spec: the
    /// share's access, then each cover over it or above it, in order.
    pub fn view(&self, path: &str) -> View {
        let Some(share) = self.shares.iter().rev().find(|s| within(path, &s.path)) else {
            return View::NotShared;
        };
        let mut view = if share.read_only {
            View::ReadOnly
        } else {
            View::ReadWrite
        };
        for cover in &self.covers {
            view = match cover {
                Cover::Hide { path: covered, .. } if within(path, covered) => View::Hidden,
                Cover::ReadOnly { path: covered }
                    if within(path, covered) && view != View::Hidden =>
                {
                    View::ReadOnly
                }
                Cover::Tmpfs { path: covered } if within(path, covered) => View::Empty,
                _ => view,
            };
        }
        view
    }
}

#[cfg(test)]
mod tests;
