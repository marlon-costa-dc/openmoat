//! Undo log for a declared installation on Linux. Only the installer supplies
//! paths. A dead writer releases the directory lock but leaves the log, so a
//! reader never treats an interrupted install as a complete generation.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use serde::{Deserialize, Serialize};

use super::sha256_hex;
use crate::home::{Home, write_private};

const LOG: &str = "publication.pending";

/// Hold this descriptor through the last read of the protected generation.
pub fn read(home: &Home) -> Result<Option<File>> {
    let root = match File::open(home.root()) {
        Ok(root) => root,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    root.try_lock_shared().context("installation in progress")?;
    ensure!(
        matches!(fs::symlink_metadata(home.root().join(LOG)), Err(e) if e.kind() == ErrorKind::NotFound),
        "interrupted installation; recover with the declared installer"
    );
    Ok(Some(root))
}

#[derive(Serialize, Deserialize)]
struct Entry {
    index: usize,
    parent: (u64, u64),
    before: Option<Vec<u8>>,
    mode: u32,
    after: String,
}

#[derive(Serialize, Deserialize)]
struct Journal {
    scope: String,
    entries: Vec<Entry>,
}

pub struct Publication<'a> {
    root: File,
    log: PathBuf,
    paths: &'a [PathBuf],
    journal: Journal,
    baseline: Vec<Option<String>>,
}

pub(crate) fn existing(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                meta.is_file() && meta.nlink() == 1,
                "expected a regular file with a single link at {}",
                path.display()
            );
            Ok(Some(fs::read(path)?))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn check_ancestors(path: &Path) -> Result<()> {
    ensure!(path.is_absolute(), "relative publication path");
    for dir in path.ancestors().skip(1) {
        match fs::symlink_metadata(dir) {
            Ok(meta) => ensure!(
                meta.is_dir() && dir.canonicalize()? == dir,
                "unsafe publication directory {}",
                dir.display()
            ),
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        }
        break;
    }
    Ok(())
}

fn parent(path: &Path) -> Result<(u64, u64)> {
    let dir = path.parent().context("missing parent")?;
    ensure!(
        dir.is_absolute() && dir.canonicalize()? == dir,
        "non-canonical publication directory"
    );
    let meta = dir.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

fn sync_parent(path: &Path) -> Result<()> {
    File::open(path.parent().context("missing parent")?)?.sync_all()?;
    Ok(())
}

impl<'a> Publication<'a> {
    fn exclusive(home: &Home, paths: &'a [PathBuf]) -> Result<Self> {
        let root = File::open(home.root())?;
        root.try_lock()
            .context("installation or integrity check in progress")?;
        let log = home.root().join(LOG);
        let scope = sha256_hex(&serde_json::to_vec(paths)?);
        Ok(Self {
            root,
            log,
            paths,
            baseline: paths
                .iter()
                .map(|path| Ok(existing(path)?.map(|b| sha256_hex(&b))))
                .collect::<Result<_>>()?,
            journal: Journal {
                scope,
                entries: Vec::new(),
            },
        })
    }

    pub fn begin(home: &Home, paths: &'a [PathBuf]) -> Result<Self> {
        let tx = Self::exclusive(home, paths)?;
        ensure!(
            existing(&tx.log)?.is_none(),
            "recover the unfinished installation first"
        );
        Ok(tx)
    }

    pub fn write(&mut self, path: &Path, bytes: &[u8]) -> Result<()> {
        let index = self
            .paths
            .iter()
            .position(|p| p == path)
            .context("outside installation scope")?;
        ensure!(
            !self.journal.entries.iter().any(|e| e.index == index),
            "duplicate publication target"
        );
        let directory = parent(path)?;
        let before = existing(path)?;
        ensure!(
            before.as_deref().map(sha256_hex) == self.baseline[index],
            "publication target changed since admission"
        );
        if before.as_deref() == Some(bytes) {
            return Ok(());
        }
        let mode = if before.is_some() {
            path.metadata()?.mode() & 0o777
        } else {
            0o600
        };
        self.journal.entries.push(Entry {
            index,
            parent: directory,
            before,
            mode,
            after: sha256_hex(bytes),
        });
        write_private(&self.log, &serde_json::to_vec(&self.journal)?)?;
        self.root.sync_all()?;
        let entry = self
            .journal
            .entries
            .last()
            .context("missing installation entry")?;
        ensure!(
            parent(path)? == directory && existing(path)? == entry.before,
            "publication target changed before write"
        );
        write_private(path, bytes)?;
        sync_parent(path)
    }

    fn verify(&self, rollback: bool) -> Result<()> {
        for e in &self.journal.entries {
            let path = self.paths.get(e.index).context("invalid recovery target")?;
            ensure!(parent(path)? == e.parent, "publication directory changed");
            let current = existing(path)?;
            ensure!(
                (rollback && current == e.before)
                    || current.is_some_and(|v| sha256_hex(&v) == e.after),
                "concurrent change at {}",
                path.display()
            );
        }
        Ok(())
    }

    pub fn recover(home: &Home, paths: &'a [PathBuf]) -> Result<()> {
        let mut tx = Self::exclusive(home, paths)?;
        let Some(bytes) = existing(&tx.log)? else {
            return Ok(());
        };
        let saved: Journal = serde_json::from_slice(&bytes)?;
        ensure!(
            saved.scope == tx.journal.scope,
            "installation scope changed"
        );
        tx.journal = saved;
        tx.verify(true)?;
        for e in tx.journal.entries.iter().rev() {
            let path = &paths[e.index];
            let now = existing(path)?;
            ensure!(parent(path)? == e.parent, "recovery directory changed");
            if now != e.before {
                ensure!(
                    now.is_some_and(|bytes| sha256_hex(&bytes) == e.after),
                    "concurrent change during recovery"
                );
                match &e.before {
                    Some(old) => write_private(path, old)?,
                    None => fs::remove_file(path)?,
                }
            }
            if e.before.is_some() {
                let file = File::open(path)?;
                file.set_permissions(fs::Permissions::from_mode(e.mode & 0o777))?;
                file.sync_all()?;
            }
            sync_parent(path)?;
        }
        tx.finish()
    }

    fn finish(self) -> Result<()> {
        if !self.journal.entries.is_empty() {
            fs::remove_file(&self.log)?;
            self.root.sync_all()?;
        }
        Ok(())
    }

    pub fn commit(self) -> Result<()> {
        self.verify(false)?;
        for (i, path) in self.paths.iter().enumerate() {
            if !self.journal.entries.iter().any(|entry| entry.index == i) {
                ensure!(
                    existing(path)?.as_deref().map(sha256_hex) == self.baseline[i],
                    "unchanged file drifted during installation"
                );
            }
        }
        self.finish()
    }
}

#[cfg(test)]
mod tests;
