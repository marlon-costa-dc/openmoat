//! The kernel's own state directory (`~/.moat`, or `$MOAT_HOME`; for the
//! guard, the `--home` its hook command names, [`pinned`]).

mod pinned;

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use openmoat_core::{DEFAULT_POLICY, Policy};

use crate::context;
use crate::integrity::Kept;

pub use pinned::{arg_form, pin};

/// Whether the hook command's `--home` was pinned already ([`pin`]): until it
/// is, [`Home::locate`] would follow the environment the host gave the hook.
pub fn is_pinned() -> bool {
    pinned::pinned().is_some()
}

/// The state directory's name under the home directory, and under a project
/// for its repository policy (`repo.rs`).
pub const DIR_NAME: &str = ".moat";

/// The environment variable that moves the state directory.
pub const ENV: &str = "MOAT_HOME";

#[derive(Debug, Clone)]
pub struct Home {
    root: PathBuf,
    /// The bytes the lock check matched for pinned state files, which the
    /// loaders here and of each state file use instead of reading it again
    /// ([`Home::keeping`]); empty otherwise.
    kept: Arc<Kept>,
}

impl Home {
    /// Locate the state directory without creating it. Only command entry
    /// points call this; everything below them takes a `&Home`. In the guard,
    /// the directory its hook command names ([`pin`]) wins over everything.
    pub fn locate() -> Result<Self> {
        #[cfg(test)]
        refuse_in_unit_tests();
        if let Some(root) = pinned::pinned() {
            return Ok(Self::rooted(root.to_path_buf()));
        }
        match std::env::var_os(ENV).filter(|v| !v.is_empty()) {
            Some(custom) => Ok(Self::rooted(PathBuf::from(custom))),
            None => Ok(Self::under(&user_home()?)),
        }
    }

    /// The default state directory of a person whose home directory is `home`.
    pub fn under(home: &Path) -> Self {
        Self::rooted(home.join(DIR_NAME))
    }

    /// A state directory at `root`, for unit tests.
    #[cfg(test)]
    pub fn at(root: PathBuf) -> Self {
        Self::rooted(root)
    }

    fn rooted(root: PathBuf) -> Self {
        Self {
            root,
            kept: Arc::default(),
        }
    }

    /// This state directory, reading each pinned file `kept` holds from the
    /// bytes the lock check matched (`integrity::verify_state`), so what was
    /// checked is what is used even when the file changes after the check.
    /// Only `moat guard` and `moat policy check` use one, and neither writes
    /// these files.
    pub fn keeping(&self, kept: Kept) -> Self {
        Self {
            root: self.root.clone(),
            kept: Arc::new(kept),
        }
    }

    /// The bytes the lock check kept ([`Home::keeping`]).
    pub fn kept(&self) -> &Kept {
        &self.kept
    }

    /// The state file at `path`: `parse`d from the bytes the lock check kept
    /// for it, else as `load` reads it from disk (a file the lock does not pin,
    /// or a home that keeps nothing).
    pub fn load_state<T>(
        &self,
        path: &Path,
        parse: impl FnOnce(&str, &Path) -> Result<T>,
        load: impl FnOnce(&Path) -> Result<T>,
    ) -> Result<T> {
        match self.kept.get(path) {
            Some(bytes) => {
                let text = std::str::from_utf8(bytes)
                    .with_context(|| format!("reading {} (must be UTF-8)", path.display()))?;
                parse(text, path)
            }
            None => load(path),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The configuration directory of each agent `moat init` set up.
    pub fn hosts_path(&self) -> PathBuf {
        self.root.join("hosts.json")
    }

    pub fn policy_path(&self) -> PathBuf {
        self.root.join("policy.yaml")
    }

    /// The shipped default the policy was created from or last upgraded to,
    /// which `moat policy upgrade` compares with this release's.
    pub fn policy_base_path(&self) -> PathBuf {
        self.root.join("policy.base.yaml")
    }

    pub fn audit_path(&self) -> PathBuf {
        self.root.join("audit.db")
    }

    pub fn lock_path(&self) -> PathBuf {
        self.root.join("policy.lock")
    }

    pub fn environment_path(&self) -> PathBuf {
        self.root.join("environment.json")
    }

    pub fn grants_path(&self) -> PathBuf {
        self.root.join("approvals.json")
    }

    pub fn overlay_path(&self) -> PathBuf {
        self.root.join("policy.d").join("approved.yaml")
    }

    pub fn trust_path(&self) -> PathBuf {
        self.root.join("trust.json")
    }

    /// Where the audit log is delivered live, when it is (ADR-081).
    pub fn delivery_config_path(&self) -> PathBuf {
        self.root.join("delivery.yaml")
    }

    /// Each delivery sink's progress, and the lock one delivery run holds.
    pub fn delivery_dir(&self) -> PathBuf {
        self.root.join("delivery")
    }

    /// The OpenSSH allowed-signers file of the keys `moat policy trust-key`
    /// trusted to sign policy (`signing.rs`); pinned by the lock.
    pub fn signers_path(&self) -> PathBuf {
        self.root.join("allowed_signers")
    }

    /// The installed policy packs and their digests (`packs.rs`); pinned by the lock.
    pub fn packs_path(&self) -> PathBuf {
        self.root.join("packs.json")
    }

    /// Where installed packs and their signatures are kept.
    pub fn packs_dir(&self) -> PathBuf {
        self.root.join("policy.d").join("packs")
    }

    /// The team bundle `openmoat team join` installed (`team.rs`, ADR-119):
    /// its name, serial, signer and manifest digest; pinned by the lock.
    pub fn team_path(&self) -> PathBuf {
        self.root.join("team.json")
    }

    /// Where the joined team's manifest, signature, rule files and signing
    /// key are kept; every file in it is pinned by the lock.
    pub fn team_dir(&self) -> PathBuf {
        self.root.join("team")
    }

    /// When and where `moat audit anchor` last recorded the log's head; for
    /// `moat doctor` only, so not pinned.
    pub fn anchor_path(&self) -> PathBuf {
        self.root.join("anchor.json")
    }

    /// Calls the guard denied because no decision came in time (`hangs.rs`).
    pub fn hangs_path(&self) -> PathBuf {
        self.root.join("guard-hangs.log")
    }

    pub fn exists(&self) -> bool {
        self.root.is_dir()
    }

    /// An error pointing at `openmoat init` when the directory is missing.
    pub fn require_exists(&self) -> Result<()> {
        if !self.exists() {
            bail!(
                "{} does not exist; run `openmoat init`",
                self.root.display()
            );
        }
        Ok(())
    }

    /// Create the directory with owner-only permissions, tightening an
    /// existing one: mode `0700` on Unix, an access list of the person's
    /// account and `SYSTEM` only on Windows (ADR-083), where one another
    /// account owns is refused.
    pub fn ensure(&self) -> Result<()> {
        #[cfg(windows)]
        let created = create_dir_here(&self.root)?;
        create_private_dir(&self.root)?;
        #[cfg(unix)]
        restrict(&self.root, PRIVATE_DIR)?;
        #[cfg(windows)]
        crate::state_acl::protect(&self.root, !created)?;
        Ok(())
    }

    /// Write the default policy unless one is already present. Returns `true` if written.
    pub fn ensure_policy(&self) -> Result<bool> {
        let path = self.policy_path();
        if path.exists() {
            return Ok(false);
        }
        write_private(&path, DEFAULT_POLICY.as_bytes())?;
        write_private(&self.policy_base_path(), DEFAULT_POLICY.as_bytes())?;
        Ok(true)
    }

    /// Install a validated policy as the person's policy, keeping the prior
    /// bytes beside it. Returns whether the file changed; the base a
    /// `policy upgrade` merges from is left untouched, so the edits installed
    /// here stay "ours" in the three-way merge (ADR-104).
    pub fn install_policy(&self, bytes: &[u8]) -> Result<bool> {
        let path = self.policy_path();
        if let Ok(current) = fs::read(&path) {
            if current == bytes {
                return Ok(false);
            }
            let digest = crate::integrity::sha256_hex(&current);
            let backup = path.with_file_name(format!("policy.yaml.aihub-prior-{}", &digest[..16]));
            write_private(&backup, &current)?;
        }
        write_private(&path, bytes)?;
        Ok(true)
    }

    /// Load and lint the installed user policy, with `moat allow` rules merged
    /// in; from the bytes the lock check kept when it kept them.
    pub fn load_policy(&self) -> Result<Policy> {
        self.load_policy_with_team(crate::team::Layer::Joined)
    }

    /// [`Self::load_policy`] with `team` as its team layer: the joined one,
    /// none, or a bundle `openmoat team update` compares with (ADR-119).
    pub fn load_policy_with_team(&self, team: crate::team::Layer<'_>) -> Result<Policy> {
        let path = self.policy_path();
        let policy = match self.kept.get(&path) {
            Some(bytes) => context::parse_policy(bytes.to_vec(), &path)?,
            None if !path.is_file() => {
                bail!("no policy at {}; run `openmoat init`", path.display())
            }
            None => context::load_policy(&path)?,
        };
        self.with_layers(policy, team)
    }

    /// Load and lint the policy file at `path` as if it were installed, with
    /// `moat allow` rules merged in (`openmoat policy edit` checks its draft this way).
    pub fn load_policy_at(&self, path: &Path) -> Result<Policy> {
        self.with_layers(context::load_policy(path)?, crate::team::Layer::Joined)
    }

    /// `policy` with the `moat allow` rules in force now, installed packs and
    /// the `team` layer merged in. A rule or directory grant whose `--for`
    /// ended, or whose window cannot be read, is left out (ADR-007, amendment
    /// of 2026-11-08); the clock is the only thing this adds to a load, no file.
    fn with_layers(&self, mut policy: Policy, team: crate::team::Layer<'_>) -> Result<Policy> {
        let mut overlay = crate::approvals::Overlay::load_in(self)?.in_force(crate::time::now_ms());
        let merging = || format!("merging {}", self.overlay_path().display());
        merge_allow(&mut policy, std::mem::take(&mut overlay.allow)).with_context(merging)?;
        crate::packs::merge_installed(self, &mut policy)?;
        // The team's managed layer (ADR-119): deny and review rules and the
        // settings it requires, which only narrow; merged before the
        // directory grants, so a grant leaves out what the team holds.
        crate::team::merge(self, &mut policy, team)?;
        // A directory grant leaves out what this policy, packs included, holds
        // for review in it (ADR-007, amendment of 2026-11-07).
        let dirs = overlay.dir_rules(&policy, self).with_context(merging)?;
        merge_allow(&mut policy, dirs).with_context(merging)?;
        // The core cannot tell an agent id from a typo; the CLI knows the hosts.
        crate::protection::required::check_policy(&policy)?;
        Ok(policy)
    }

    /// The audit log, read-only; an error naming `moat init` when it is missing, and
    /// one naming the sandbox when it exists but cannot be read (an agent's sandbox
    /// denies `~/.moat`, so `moat show` run by the agent lands here).
    pub fn open_audit(&self) -> Result<openmoat_audit::Store> {
        let path = self.audit_path();
        match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() => {}
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => bail!(
                "cannot read the audit log at {}: permission denied; an agent's sandbox \
                 blocks it, so run this from your own terminal",
                path.display()
            ),
            _ => bail!("no audit log at {}; run `openmoat init`", path.display()),
        }
        let store = openmoat_audit::Store::open_read_only(&path)
            .with_context(|| format!("opening {}", path.display()))?;
        // With the audit key when it can be used (ADR-101). Without it the log
        // still reads, and `verify_chain` stops at its first keyed event, so
        // nothing vouches for what the key would have checked;
        // `openmoat doctor` says why the key could not be used.
        Ok(match crate::audit_key::read(self) {
            Ok(Some(key)) => store.with_chain_key(key),
            Ok(None) | Err(_) => store,
        })
    }

    /// Create empty approval files so the lock covers them from the first run.
    pub fn ensure_approval_files(&self) -> Result<()> {
        if !self.grants_path().exists() {
            crate::approvals::Grants::default().save(&self.grants_path(), crate::time::now_ms())?;
        }
        if !self.overlay_path().exists() {
            crate::approvals::Overlay::default().save(&self.overlay_path())?;
        }
        Ok(())
    }
}

/// Append `rules` from the overlay to `policy`'s allow list. The policy's own
/// patterns were parsed with it: parse only these, and check the merge as a
/// whole for duplicate ids.
fn merge_allow(policy: &mut Policy, rules: Vec<openmoat_core::RuleGroup>) -> Result<()> {
    if rules.is_empty() {
        return Ok(());
    }
    rules
        .iter()
        .try_for_each(openmoat_core::RuleGroup::check_patterns)?;
    policy.allow.extend(rules);
    Ok(policy.lint_structure()?)
}

/// Write a file atomically with owner-only permissions.
///
/// The temporary file is created owner-only before any byte is written, so the
/// contents are never readable by others, not even between write and rename.
/// Missing parent directories are created owner-only too.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("path has no parent")?;
    create_private_dir(parent)?;
    // The time keeps a temporary file left by a crashed run with the same
    // process id from making this one fail.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = parent.join(format!(
        ".{}.tmp-{}-{nanos}",
        path.file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default(),
        std::process::id()
    ));
    let written = (|| {
        let mut file = private_file_options()
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .with_context(|| format!("writing {}", tmp.display()))?;
        fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// [`write_private`] for a program only its owner runs (a sandboxed-start
/// shim, ADR-106): owner read, write and execute (Unix).
pub fn write_private_program(path: &Path, bytes: &[u8]) -> Result<()> {
    write_private(path, bytes)?;
    #[cfg(unix)]
    restrict(path, 0o700)?;
    Ok(())
}

/// Which permission bits of a file [`write_like`] carries over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepMode {
    /// All of them: a file given back from its backup is as it was.
    All,
    /// All but the group's and others' write bits: a host file OpenMoat puts
    /// its hook into keeps what the person gave it (an executable bit, others'
    /// read), but no one else may change the hook.
    NotWritableByOthers,
}

/// [`write_private`], then `path` given the permission bits `like` had before
/// (Unix), as `keep` says, so a host file keeps the mode the person gave it.
/// Owner-only when `like` does not exist.
pub fn write_like(path: &Path, bytes: &[u8], like: &Path, keep: KeepMode) -> Result<()> {
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        let mask = match keep {
            KeepMode::All => 0o7777,
            KeepMode::NotWritableByOthers => 0o7755,
        };
        fs::metadata(like)
            .ok()
            .map(|meta| meta.permissions().mode() & mask)
    };
    #[cfg(not(unix))]
    let _ = (like, keep);
    write_private(path, bytes)?;
    #[cfg(unix)]
    if let Some(mode) = mode {
        restrict(path, mode)?;
    }
    Ok(())
}

/// Write `bytes` to `path`, owner-only, unless `path` exists already: the file
/// appears whole or not at all, and when two processes race the first one's
/// stays. Whether this call wrote it. The bytes are written first to
/// `<name>.<pid>.<nanos>.tmp` beside `path`, so a deny of `<name>*` covers the
/// temporary file too (the audit key, ADR-101).
pub fn write_private_new(path: &Path, bytes: &[u8]) -> Result<bool> {
    let parent = path.parent().context("path has no parent")?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("path has no file name")?;
    create_private_dir(parent)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp = parent.join(format!("{name}.{}.{nanos}.tmp", std::process::id()));
    let written = (|| {
        let mut file = private_file_options()
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .with_context(|| format!("writing {}", tmp.display()))?;
        // A hard link, unlike a rename, never replaces a file already there.
        match fs::hard_link(&tmp, path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e).with_context(|| format!("creating {}", path.display())),
        }
    })();
    let _ = fs::remove_file(&tmp);
    written
}

/// Append `bytes` to the regular file `path`, made owner-only when missing,
/// and leave it readable by its owner only (Unix). A symbolic link or anything
/// but a regular file there is refused rather than followed.
pub fn append_owner_only(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut options = private_file_options();
            options.write(false).append(true);
            options
                .open(path)
                .with_context(|| format!("creating {}", path.display()))?
        }
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        Ok(meta) if !meta.file_type().is_file() => {
            bail!("{} is not a regular file", path.display())
        }
        Ok(_) => {
            #[cfg(unix)]
            restrict(path, 0o600)?;
            fs::OpenOptions::new()
                .append(true)
                .open(path)
                .with_context(|| format!("opening {}", path.display()))?
        }
    };
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("writing {}", path.display()))
}

/// Unit tests run in-process with the developer's or CI runner's real
/// environment, so a `Home::locate` there would read and write the real
/// `~/.moat`. They pass a [`Home::at`] a temporary directory instead.
#[cfg(test)]
fn refuse_in_unit_tests() {
    let in_temp = std::env::var_os(ENV)
        .is_some_and(|dir| PathBuf::from(dir).starts_with(std::env::temp_dir()));
    assert!(
        in_temp,
        "unit tests must pass a Home; Home::locate reads the real home"
    );
}

pub fn user_home() -> Result<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    match std::env::var_os(var).filter(|v| !v.is_empty()) {
        Some(home) => Ok(PathBuf::from(home)),
        None => bail!("{var} is not set"),
    }
}

#[cfg(unix)]
const PRIVATE_DIR: u32 = 0o700;

/// `create_dir_all` whose new directories are owner-only (Unix).
pub fn create_private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, PRIVATE_DIR);
    builder
        .create(path)
        .with_context(|| format!("creating {}", path.display()))
}

/// Options for a new file that is owner-only from the moment it exists (Unix).
pub fn private_file_options() -> fs::OpenOptions {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

/// Options that append to a file, creating it owner-only (Unix).
pub fn private_append_options() -> fs::OpenOptions {
    let mut options = fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

/// Open options for a lock file (`File::try_lock`): created owner-only, never
/// truncated, opened for reading and writing. Not append-only: Windows locks
/// a range only on a handle with read or write access, and an append-only
/// handle has neither ("Access is denied").
pub fn private_lock_options() -> fs::OpenOptions {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

/// Create `path` (its parents as needed) and say whether this call made it:
/// `create_dir` fails when anything is already there, so a folder another
/// account made a moment before is never taken for one of ours, and its
/// owner is checked (ADR-083).
#[cfg(windows)]
fn create_dir_here(path: &Path) -> Result<bool> {
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    match fs::create_dir(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e).with_context(|| format!("creating {}", path.display())),
    }
}

/// Move `from` to `to` in the state directory and leave it owner-only: a key
/// kept rather than removed (the audit key a new log replaces, ADR-101).
pub fn keep_private(from: &Path, to: &Path) -> Result<()> {
    fs::rename(from, to)
        .with_context(|| format!("moving {} to {}", from.display(), to.display()))?;
    #[cfg(unix)]
    restrict(to, 0o600)?;
    Ok(())
}

/// Set Unix permission bits. Unix only: on Windows `ensure` gives the state
/// directory its own access list (`crate::state_acl`).
#[cfg(unix)]
fn restrict(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("restricting permissions of {}", path.display()))
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn private_files_and_their_new_parents_are_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("policy.d/approved.yaml");
        write_private(&file, b"x").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"x");
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(file.parent().unwrap()), 0o700);
        write_private(&file, b"y").unwrap();
        assert_eq!(
            (fs::read(&file).unwrap(), mode(&file)),
            (b"y".to_vec(), 0o600)
        );
        let leftovers = fs::read_dir(file.parent().unwrap()).unwrap().count();
        assert_eq!(leftovers, 1, "no temporary file is left behind");
    }

    /// A host file keeps the mode the person gave it; others never get to
    /// write OpenMoat's hook, and a file given back is as it was.
    #[test]
    fn host_files_keep_their_mode() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("PreToolUse");
        fs::write(&file, b"mine").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o775)).unwrap();
        write_like(&file, b"ours", &file, KeepMode::NotWritableByOthers).unwrap();
        assert_eq!(
            (fs::read(&file).unwrap(), mode(&file)),
            (b"ours".to_vec(), 0o755)
        );
        let backup = dir.path().join("PreToolUse.moat-backup");
        fs::write(&backup, b"mine").unwrap();
        fs::set_permissions(&backup, fs::Permissions::from_mode(0o664)).unwrap();
        write_like(&file, b"mine", &backup, KeepMode::All).unwrap();
        assert_eq!(mode(&file), 0o664);
        let new = dir.path().join("new.json");
        write_like(&new, b"{}", &new, KeepMode::NotWritableByOthers).unwrap();
        assert_eq!(mode(&new), 0o600, "a new file is owner-only");
    }

    #[test]
    fn a_temporary_file_left_by_a_crash_does_not_block_a_write() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("hosts.json");
        let stale = dir
            .path()
            .join(format!(".hosts.json.tmp-{}", std::process::id()));
        fs::write(&stale, b"old").unwrap();
        write_private(&file, b"new").unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"new");
    }

    #[test]
    fn ensure_tightens_an_existing_state_directory() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join(".moat");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        Home::at(root.clone()).ensure().unwrap();
        assert_eq!(mode(&root), 0o700);
    }

    #[test]
    fn an_unreadable_audit_log_is_not_reported_as_missing() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("state"));
        let missing = home.open_audit().err().unwrap().to_string();
        assert!(missing.contains("run `openmoat init`"), "{missing}");

        fs::create_dir(home.root()).unwrap();
        fs::write(home.audit_path(), b"").unwrap();
        fs::set_permissions(home.root(), fs::Permissions::from_mode(0o000)).unwrap();
        let blocked = fs::metadata(home.audit_path()).is_err();
        let message = home.open_audit().err().map(|e| e.to_string());
        fs::set_permissions(home.root(), fs::Permissions::from_mode(0o700)).unwrap();
        if blocked {
            // Root reads through mode 000, so only an ordinary user reaches this.
            let message = message.unwrap();
            assert!(message.contains("permission denied"), "{message}");
            assert!(!message.contains("openmoat init"), "{message}");
        }
    }
}
