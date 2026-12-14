//! The policy as a person last accepted it, kept beside the lock.
//!
//! The lock pins the policy by its digest, which says that the file changed but
//! not how. Re-pinning over a changed policy (`openmoat doctor --accept`, `init`
//! over drift) shows what changed and runs the never-widen check (ADR-111)
//! against this copy, so a loosening another process wrote is never accepted
//! unseen.
//!
//! Every re-pin writes it ([`record`]), from the very bytes the new lock pins.
//! It lives in the state directory, which `kernel-self` keeps agents from
//! writing, and is trusted only while its digest is the one the lock pins for
//! the policy ([`previous`]): a copy changed by anyone else, or one an older
//! release left without, reads as no copy, and the person is told the previous
//! version is unknown. The copy is never what the guard reads.

use std::fs;
use std::path::PathBuf;

use super::digest::ReadOnce;
use super::{Lock, sha256_hex};
use crate::home::{Home, write_private};

/// The copy's file name in the state directory.
const FILE: &str = "policy.accepted.yaml";

/// Where the copy of `home`'s last accepted policy is.
pub fn path(home: &Home) -> PathBuf {
    home.root().join(FILE)
}

/// Keep the policy `lock` pins as the last accepted one: written when the
/// policy on disk is a regular file whose digest is the pinned one, removed
/// otherwise (a policy that changed since the lock read it, a link), so a
/// stale copy never stands for the pinned policy. Best effort: a copy that
/// cannot be written reads as none, and the next re-pin over a changed policy
/// says the previous version is unknown and asks for more.
pub fn record(home: &Home, lock: &Lock) {
    let policy = home.policy_path();
    let copy = path(home);
    let pinned = ReadOnce::from(&policy).ok().filter(|file| {
        file.regular
            && lock
                .pinned_digest(&policy)
                .is_some_and(|digest| sha256_hex(&file.contents) == digest)
    });
    match pinned {
        Some(file) => {
            if write_private(&copy, &file.contents).is_err() {
                let _ = fs::remove_file(&copy);
            }
        }
        None => {
            let _ = fs::remove_file(&copy);
        }
    }
}

/// The policy as last accepted under `lock`: the copy, when its digest is the
/// one `lock` pins for the policy; `None` when there is no copy, it does not
/// match, or it is not text.
pub fn previous(home: &Home, lock: &Lock) -> Option<String> {
    let pinned = lock.pinned_digest(&home.policy_path())?;
    let bytes = fs::read(path(home)).ok()?;
    if sha256_hex(&bytes) != pinned {
        return None;
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn home_with(policy: &str) -> (tempfile::TempDir, Home) {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("state"));
        fs::create_dir_all(home.root()).unwrap();
        fs::write(home.policy_path(), policy).unwrap();
        (dir, home)
    }

    fn pinned(home: &Home) -> Lock {
        Lock::pin(Path::new("/x/openmoat"), &[home.policy_path()]).unwrap()
    }

    #[test]
    fn the_pinned_policy_is_kept_and_read_back() {
        let (_dir, home) = home_with("version: 1\n");
        let lock = pinned(&home);
        record(&home, &lock);
        fs::write(home.policy_path(), "version: 2\n").unwrap();
        assert_eq!(previous(&home, &lock).as_deref(), Some("version: 1\n"));
    }

    #[test]
    fn a_copy_changed_by_anyone_else_reads_as_none() {
        let (_dir, home) = home_with("version: 1\n");
        let lock = pinned(&home);
        record(&home, &lock);
        fs::write(path(&home), "version: 9\n").unwrap();
        assert_eq!(previous(&home, &lock), None);
    }

    #[test]
    fn no_copy_reads_as_none() {
        let (_dir, home) = home_with("version: 1\n");
        assert_eq!(previous(&home, &pinned(&home)), None);
    }

    #[test]
    fn a_policy_changed_after_the_pin_removes_the_copy() {
        let (_dir, home) = home_with("version: 1\n");
        let lock = pinned(&home);
        record(&home, &lock);
        fs::write(home.policy_path(), "version: 2\n").unwrap();
        record(&home, &lock);
        assert!(!path(&home).exists());
    }
}
