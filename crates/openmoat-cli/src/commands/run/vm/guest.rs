//! The guest's init, in the order it acts (ADR-146 §6), over the system
//! calls of [`GuestSys`]: Linux's are in `commands/run/linux/guest.rs`; the
//! tests here record them. The order is the security claim: the spec's share
//! is gone and every denied path inside the shares is covered before the
//! agent starts.

use std::io;
use std::path::Path;

use anyhow::{Context as _, Result, bail, ensure};

use super::spec::{
    Cover, GUEST_OPENMOAT, GuestPlaceholder, RunSpec, SPEC_FILE, SPEC_VERSION, Share, within,
};

/// What the init asks of the guest's kernel.
pub trait GuestSys {
    /// A new root in memory holding the root image's top folders read-only,
    /// an empty `/tmp` and `/run`, and the spec's share mounted read-only;
    /// returns the root image's top-level names and the spec's folder.
    fn new_root(&mut self) -> Result<(Vec<String>, std::path::PathBuf)>;
    /// Unmount the spec's share.
    fn drop_spec(&mut self) -> Result<()>;
    /// Mount `share` at its path in the new root.
    fn mount_share(&mut self, share: &Share) -> Result<()>;
    /// Make the new root `/`, mount `/proc`, `/sys` and `/dev` in it and
    /// bring up loopback.
    fn enter_root(&mut self) -> Result<()>;
    /// Apply one cover inside the shares.
    fn cover(&mut self, cover: &Cover) -> Result<()>;
}

/// The top-level names under which a share may be mounted although the
/// root image has them: the new root makes them empty and writable.
const OWN_TOPS: [&str; 2] = ["tmp", "run"];

/// Why `share` cannot be mounted in a root image whose top-level names are
/// `tops`, if it cannot: its top folder would be the image's, read-only, or
/// it is the root itself.
pub fn mount_problem(share: &Share, tops: &[String]) -> Option<String> {
    let top = share
        .path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("");
    if top.is_empty() || !share.path.starts_with('/') {
        return Some(format!("{}: not an absolute folder below `/`", share.path));
    }
    (tops.iter().any(|t| t == top) && !OWN_TOPS.contains(&top)).then(|| {
        format!(
            "{}: the guest's root image has `/{top}`, which stays read-only; move the folder or \
             leave it out of the run",
            share.path
        )
    })
}

/// Read and check the spec in `dir`.
pub fn read_spec(dir: &Path) -> Result<RunSpec> {
    let text = std::fs::read_to_string(dir.join(SPEC_FILE)).context("reading the run's spec")?;
    let spec: RunSpec = serde_json::from_str(&text).context("reading the run's spec")?;
    ensure!(
        spec.version == SPEC_VERSION,
        "the run's spec is version {}, this init reads {SPEC_VERSION}: the guest's OpenMoat \
         and the host's must be the same release",
        spec.version
    );
    ensure!(!spec.argv.is_empty(), "the run's spec names no agent");
    // A cover outside every share would cover the guest's own image: a spec
    // that asks for one was not made by `openmoat run`.
    for cover in &spec.covers {
        let (Cover::Hide { path, .. } | Cover::ReadOnly { path } | Cover::Tmpfs { path }) = cover;
        ensure!(
            spec.shares.iter().any(|s| within(path, &s.path)),
            "the run's spec covers {path}, outside every share"
        );
    }
    Ok(spec)
}

/// Everything before the agent starts: the spec read and its share gone,
/// the shares mounted, the root entered, placeholders made and every cover
/// applied. Returns the spec and the placeholders this run made.
pub fn prepare(sys: &mut impl GuestSys) -> Result<(RunSpec, Vec<GuestPlaceholder>)> {
    let (tops, spec_dir) = sys.new_root()?;
    let spec = read_spec(&spec_dir);
    // Gone whether or not it read: the agent never sees it.
    sys.drop_spec()?;
    let spec = spec?;
    for share in &spec.shares {
        if let Some(problem) = mount_problem(share, &tops) {
            bail!("cannot share a folder into the guest: {problem}");
        }
        sys.mount_share(share)?;
    }
    sys.enter_root()?;
    make_home(&spec)?;
    link_binaries(&spec)?;
    let made = make_placeholders(&spec.placeholders)?;
    for cover in &spec.covers {
        sys.cover(cover)?;
    }
    Ok((spec, made))
}

/// The person's home path in the guest, empty but for what is shared below
/// it, and the agent's: its user owns it.
pub fn make_home(spec: &RunSpec) -> Result<()> {
    std::fs::create_dir_all(&spec.home)
        .with_context(|| format!("making the home folder {}", spec.home))?;
    std::os::unix::fs::chown(&spec.home, Some(spec.uid), Some(spec.gid))
        .with_context(|| format!("giving {} to the agent's user", spec.home))
}

/// At each path where the host keeps `openmoat` (which the agent's hook
/// settings name), a link to the guest's build, unless something is there
/// already (a share).
pub fn link_binaries(spec: &RunSpec) -> Result<()> {
    for binary in &spec.binaries {
        let path = Path::new(binary);
        if std::fs::symlink_metadata(path).is_ok() {
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("making the folder {}", parent.display()))?;
        }
        std::os::unix::fs::symlink(GUEST_OPENMOAT, path)
            .with_context(|| format!("linking {binary} to the guest's OpenMoat"))?;
    }
    Ok(())
}

/// Make each placeholder that does not exist yet, outermost first; returns
/// the ones made here.
pub fn make_placeholders(wanted: &[GuestPlaceholder]) -> Result<Vec<GuestPlaceholder>> {
    let mut made = Vec::new();
    for placeholder in wanted {
        let result = if placeholder.dir {
            std::fs::create_dir(&placeholder.path)
        } else {
            std::fs::File::create_new(&placeholder.path).and_then(|mut file| {
                io::Write::write_all(&mut file, placeholder.contents.as_bytes())
            })
        };
        match result {
            Ok(()) => made.push(placeholder.clone()),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("creating a placeholder at {}", placeholder.path));
            }
        }
    }
    Ok(made)
}

/// Remove what [`make_placeholders`] made, innermost first, each only while
/// it is still as made: a folder while empty, a file while it holds what was
/// written.
pub fn remove_placeholders(made: &[GuestPlaceholder]) {
    for placeholder in made.iter().rev() {
        let path = Path::new(&placeholder.path);
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            continue;
        };
        if placeholder.dir && meta.is_dir() {
            let _ = std::fs::remove_dir(path);
        } else if !placeholder.dir
            && meta.is_file()
            && std::fs::read(path).is_ok_and(|held| held == placeholder.contents.as_bytes())
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// The agent's exit code from its wait status: its code, or 128 and the
/// signal that ended it.
pub fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt as _;
    status
        .code()
        .or_else(|| status.signal().map(|s| 128 + s))
        .unwrap_or(1)
}

#[cfg(test)]
mod tests;
