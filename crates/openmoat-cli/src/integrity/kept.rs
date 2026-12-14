//! The bytes the lock check read, kept so the guard uses exactly what matched
//! each pin, and sorts settings drift by exactly what was found to differ,
//! even when a file changes after the check.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::digest::ReadOnce;
use super::{Drift, Lock, key, keys, keys_of};
use crate::home::Home;

/// The pin of a state file that was missing when a person re-pinned: one
/// that appears there later is drift, never a file read unpinned from disk.
/// No SHA-256 digest is this word.
pub(super) const ABSENT: &str = "absent";

/// Pinned files' bytes as [`Lock::verify_keeping`] read them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Kept {
    /// Each requested file that is pinned and intact, under the path it was
    /// requested by, with the bytes that matched its pin.
    intact: BTreeMap<PathBuf, Vec<u8>>,
    /// Each hook file whose host lists relaxed keys (`owner.rs`), whose
    /// top-level keys drifted and that is a regular
    /// file, under the path its drift names, with the bytes read.
    drifted: BTreeMap<PathBuf, Vec<u8>>,
}

impl Kept {
    /// The bytes of the pinned file requested as `path` that matched its pin;
    /// `None` when it was not requested, is not pinned or drifted.
    pub fn get(&self, path: &Path) -> Option<&[u8]> {
        self.intact.get(path).map(Vec::as_slice)
    }

    /// The bytes of the drifted settings file `path` names in its drift.
    pub(super) fn drifted(&self, path: &Path) -> Option<&[u8]> {
        self.drifted.get(path).map(Vec::as_slice)
    }

    /// A digest of `drift` (drift the guard decides through) as the lock check
    /// read it: each drifted file's path and bytes, so two states of a relaxed
    /// setting never share a digest while the lock stays the same. Empty for no
    /// drift; `None` when a drifted file's bytes were not kept.
    pub fn drift_digest(&self, drift: &[Drift]) -> Option<String> {
        let mut text = Vec::new();
        for d in drift {
            let path = d.path();
            text.extend_from_slice(path.to_string_lossy().as_bytes());
            text.push(0);
            text.extend_from_slice(self.drifted(path)?);
            text.push(0);
        }
        Some(if drift.is_empty() {
            String::new()
        } else {
            super::sha256_hex(&text)
        })
    }
}

/// [`Lock::verify_keeping`] of OpenMoat's own state files and installed packs
/// (what `moat guard` decides by), with `home` reading each one that matched
/// its pin from the bytes that matched instead of from disk.
pub fn verify_state(home: &Home, lock: &Lock) -> (Vec<Drift>, Home) {
    let mut files = super::state_files(home);
    files.extend([home.packs_path(), home.team_path()]);
    let dirs = [
        home.packs_dir(),
        home.team_dir(),
        crate::team::rules_dir(home),
    ];
    let (drift, kept) = lock.verify_keeping(&files, &dirs);
    (drift, home.keeping(kept))
}

impl Lock {
    /// [`Lock::verify`], also returning the bytes checked: of each pinned and
    /// intact file in `files` or directly in one of `dirs` (kept under the path
    /// requested: the file itself, or the directory joined with its name), and
    /// of each settings file whose keys drifted (`drifted`). Each file is read
    /// once, so a caller that parses these bytes uses exactly what was checked,
    /// even when the file changes after the check.
    pub fn verify_keeping(&self, files: &[PathBuf], dirs: &[PathBuf]) -> (Vec<Drift>, Kept) {
        // A directory's key is its canonical form, as the key of a file in it has.
        let probes: Vec<PathBuf> = dirs.iter().map(|d| d.join("x")).collect();
        let mut keys = keys_of(files.iter().chain(&probes).map(PathBuf::as_path)).into_iter();
        let wanted: BTreeMap<String, &PathBuf> = files
            .iter()
            .zip(keys.by_ref())
            .map(|(p, k)| (k, p))
            .collect();
        let dirs: Vec<(PathBuf, &PathBuf)> = dirs
            .iter()
            .zip(keys)
            .filter_map(|(d, k)| Some((PathBuf::from(k).parent()?.to_owned(), d)))
            .collect();
        let requested = |stored: &str| -> Option<PathBuf> {
            if let Some(path) = wanted.get(stored) {
                return Some((*path).clone());
            }
            let stored = Path::new(stored);
            let (parent, name) = (stored.parent()?, stored.file_name()?);
            let (_, dir) = dirs.iter().find(|(canonical, _)| canonical == parent)?;
            Some(dir.join(name))
        };
        let mut kept = Kept::default();
        let mut drift = Vec::new();
        for (stored, expected) in &self.entries {
            // A stored key is canonical as of pinning. If it no longer maps to
            // itself, a directory on the way was moved or replaced by a link:
            // the file the kernel will read is not the one that was pinned.
            if key(Path::new(stored)) != *stored {
                drift.push(Drift::Modified(PathBuf::from(stored)));
                continue;
            }
            match self.check_one(stored, expected) {
                Ok(read) => {
                    if let (Some(path), Some(read)) = (requested(stored), read) {
                        kept.intact.insert(path, read.contents);
                    }
                }
                Err((found, read)) => {
                    if let (Drift::KeysChanged(path, _), Some(read)) = (&found, read)
                        && read.regular
                        && self.relaxing(stored).is_some()
                    {
                        kept.drifted.insert(path.clone(), read.contents);
                    }
                    drift.push(found);
                }
            }
        }
        drift.extend(self.part_drift());
        (drift, kept)
    }

    /// Drift of the files the lock pins by the part OpenMoat owns.
    fn part_drift(&self) -> impl Iterator<Item = Drift> + '_ {
        self.codex_profiles.iter().filter_map(|(stored, expected)| {
            let path = PathBuf::from(stored);
            if key(&path) != *stored {
                return Some(Drift::Modified(path));
            }
            if fs::symlink_metadata(&path).is_err() {
                return Some(Drift::Missing(path));
            }
            match crate::sandbox::install::part_digest(&path) {
                Ok(actual) if &actual == expected => None,
                Ok(_) => Some(Drift::Modified(path)),
                Err(e) => Some(Drift::Unreadable(path, format!("{e:#}"))),
            }
        })
    }

    /// The file pinned under `stored`, read once and matching `expected`
    /// (`None` for a file pinned as [`ABSENT`] that is still missing), or how
    /// it differs with what was read, if it could be.
    ///
    /// `stored` is the file's key in [`Lock::entries`], which the caller
    /// checked still names it ([`key`]); the file's owner and form are looked
    /// up under that key, not under one worked out again. Its metadata is
    /// read once, and its digests are computed only until one matches.
    pub(super) fn check_one(
        &self,
        stored: &str,
        expected: &str,
    ) -> Result<Option<ReadOnce>, (Drift, Option<ReadOnce>)> {
        let path = Path::new(stored);
        let Ok(meta) = fs::symlink_metadata(path) else {
            if expected == ABSENT {
                return Ok(None);
            }
            return Err((Drift::Missing(path.to_path_buf()), None));
        };
        let read = ReadOnce::with(path, &meta).map_err(|e| {
            (
                Drift::Unreadable(path.to_path_buf(), format!("{e:#}")),
                None,
            )
        })?;
        if read.matches(self.unpinned(stored), self.form(stored), expected) {
            Ok(Some(read))
        } else {
            Err((self.modified(stored, &read.contents), Some(read)))
        }
    }

    /// [`Drift::KeysChanged`] when the pin recorded the top-level keys of the
    /// file pinned under `stored` and some differ in `contents`, else
    /// [`Drift::Modified`].
    fn modified(&self, stored: &str, contents: &[u8]) -> Drift {
        let path = PathBuf::from(stored);
        let now = keys::key_digests_of(&path, contents, self.unpinned(stored));
        let pinned = self.keys.get(stored);
        match pinned.zip(now).and_then(|(p, n)| keys::describe(p, &n)) {
            Some(keys) => Drift::KeysChanged(path, keys),
            None => Drift::Modified(path),
        }
    }
}

#[cfg(test)]
mod tests;
