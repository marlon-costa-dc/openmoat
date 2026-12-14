//! The plugin and extension folders an agent loads code from at start
//! (ADR-138, [`openmoat_hosts::CodeDir`]): Gemini CLI's and Qwen Code's
//! `extensions/`, GitHub Copilot CLI's `installed-plugins/`, Codex's plugin
//! cache, OpenClaw's npm and git plugins, Hermes Agent's `plugins/`, pi's
//! `extensions/` and OpenCode's `plugins/`. Each entry there (a folder, or a
//! single file of code) is one plugin, pinned by what its files are: their
//! names, kinds, sizes and change times, a few levels deep, never their
//! bytes. A plugin is often thousands of files (its `node_modules`), and the
//! guard reads this on every call of the agent.
//!
//! An installer that adds, removes or updates a plugin makes or replaces its
//! files, which changes their times; on Unix the change time (`ctime`) is
//! one no program can set back. An edit in place deeper than [`DEPTH`] is
//! not seen; the default policy holds or denies an agent's write anywhere in
//! these folders (`kernel-self`, `persistence`).

use std::fs;
use std::path::{Path, PathBuf};

use openmoat_hosts::{Activity, CodeDir, Host};

use super::{Collect, MAX_DIRS};
use crate::hook_ledger::Found;
use crate::integrity::sha256_hex;

/// The scope of a host's plugin folders: `code:<host id>`.
pub const CODE_SCOPE: &str = "code:";

/// How many levels below a plugin's own folder its stamp covers: its
/// manifest, its hook file (`hooks/hooks.json`) and its folders' listings.
const DEPTH: usize = 2;
/// How many files and folders one plugin's stamp covers, shallowest first.
const MAX_STAMPS: usize = 64;

/// Every entry of `host`'s plugin folders under `config_dir`, but OpenMoat's
/// own: its packages ([`CodeDir::own`]) and its hook file (`own_file`), which
/// the lock pins.
pub(super) fn plugins(scan: &mut Collect, host: Host, config_dir: &Path, own_file: &Path) {
    let dirs = host.spec().ledger.code_dirs;
    if dirs.is_empty() {
        return;
    }
    scan.scopes.insert(format!("{CODE_SCOPE}{}", host.id()));
    for dir in dirs {
        for folder in folders(config_dir, dir) {
            for entry in entries(&folder) {
                let name = entry.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if dir.own.contains(&name) || entry == own_file {
                    continue;
                }
                // A file beside the plugin folders is the host's own record
                // (an enablement list), unless the host loads files there.
                if !dir.files && !fs::metadata(&entry).is_ok_and(|m| m.is_dir()) {
                    continue;
                }
                let Some(digest) = stamp(&entry) else {
                    continue;
                };
                scan.add(Found {
                    id: entry.display().to_string(),
                    host: Some(host),
                    file: entry,
                    what: dir.what.to_owned(),
                    commands: Vec::new(),
                    digest,
                    scope: Some(format!("{CODE_SCOPE}{}", host.id())),
                });
            }
        }
    }
}

/// The folders `dir` names under `config_dir`, each [`Activity::ANY`] every
/// folder at its level.
fn folders(config_dir: &Path, dir: &CodeDir) -> Vec<PathBuf> {
    let mut found = vec![config_dir.to_path_buf()];
    for part in dir.dir {
        found = if *part == Activity::ANY {
            found
                .iter()
                .flat_map(|d| subfolders(d))
                .take(MAX_DIRS)
                .collect()
        } else {
            found.iter().map(|d| d.join(part)).collect()
        };
    }
    found
}

/// The entries of `dir` but hidden ones, sorted, at most [`MAX_DIRS`].
fn entries(dir: &Path) -> Vec<PathBuf> {
    let Ok(read) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = read
        .filter_map(Result::ok)
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .map(|e| e.path())
        .collect();
    paths.sort();
    paths.truncate(MAX_DIRS);
    paths
}

fn subfolders(dir: &Path) -> Vec<PathBuf> {
    entries(dir)
        .into_iter()
        .filter(|p| fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()))
        .collect()
}

/// The SHA-256 of what `entry`'s files are: for it and what lies below it,
/// [`DEPTH`] levels down and breadth first, the relative path, kind, size,
/// modification and change time, at most [`MAX_STAMPS`] of them. A link is
/// stamped by where it points and what is there. `None` when it is gone.
pub(super) fn stamp(entry: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(entry).ok()?;
    let mut text = String::new();
    let root = if meta.file_type().is_symlink() {
        let target = fs::read_link(entry).ok()?;
        text.push_str("link ");
        text.push_str(&target.to_string_lossy());
        text.push('\n');
        entry.canonicalize().ok()?
    } else {
        entry.to_path_buf()
    };
    let mut level = vec![(String::new(), root)];
    let mut count = 0;
    for depth in 0..=DEPTH {
        let mut next = Vec::new();
        for (rel, path) in level {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if count >= MAX_STAMPS {
                break;
            }
            count += 1;
            text.push_str(&line(&rel, &meta));
            if meta.is_dir() && depth < DEPTH {
                for child in entries_all(&path) {
                    let name = child
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    next.push((format!("{rel}/{name}"), child));
                }
            }
        }
        level = next;
    }
    Some(sha256_hex(text.as_bytes()))
}

/// Every entry of `dir`, hidden ones too (a plugin's `.mcp.json`), sorted.
fn entries_all(dir: &Path) -> Vec<PathBuf> {
    let Ok(read) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = read.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();
    paths
}

/// One file's line of a stamp.
fn line(rel: &str, meta: &fs::Metadata) -> String {
    let kind = if meta.is_dir() {
        'd'
    } else if meta.file_type().is_symlink() {
        'l'
    } else {
        'f'
    };
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    format!(
        "{rel}\0{kind}\0{}\0{modified}\0{}\n",
        meta.len(),
        changed(meta)
    )
}

/// When the file's data or metadata last changed (`ctime`), which no program
/// can set back, on Unix; Windows offers no such time, and its modification
/// time and size stand alone.
#[cfg(unix)]
fn changed(meta: &fs::Metadata) -> i128 {
    use std::os::unix::fs::MetadataExt as _;
    i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec())
}

#[cfg(not(unix))]
fn changed(_meta: &fs::Metadata) -> i128 {
    0
}
