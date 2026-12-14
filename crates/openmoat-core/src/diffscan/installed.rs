//! A lockfile or requirements file an install is about to read (ADR-139):
//! `policy check-diff`'s supply-chain checks run on the file itself, before
//! `npm ci`, `uv sync` or `pip install -r` installs what it names.
//!
//! - Every entry's name gets the near-miss test, whatever the base: a
//!   look-alike that was committed, or fetched with the repository, is
//!   installed as surely as one just written.
//! - An install script, a source outside the registry and a changed hash are
//!   what `check-diff` reports for a change; here the change is from `base`,
//!   the file as the last commit holds it, to the file as it is. With no
//!   base (a file git does not track, or no repository) every entry is new,
//!   as in a first lockfile, and no hash has an older value to compare.
//!
//! The diff pairs the lines that occur once in each file, in the longest
//! order both keep (the patience diff's anchors), and treats each stretch
//! between two anchors as one block of removed and added lines. Lockfiles
//! are made of such lines (each entry's name, URL and hash), so a change
//! stays in a block of its own, at a cost that grows with the file's size
//! and not with the size of the change.

use std::collections::HashMap;

use super::files::{self, Manifest};
use super::{
    Block, Change, Hit, INSTALL_SCRIPT, LOCK_INTEGRITY, PACKAGE_NEAR_MISS, PACKAGE_SOURCE,
};
use super::{lockfile, manifest};

/// The rules an install's file is checked for.
const SUPPLY_RULES: &[&str] = &[
    PACKAGE_NEAR_MISS,
    INSTALL_SCRIPT,
    PACKAGE_SOURCE,
    LOCK_INTEGRITY,
];

/// The supply-chain findings of the file at `path` with content `text`,
/// compared with `base` where one is known. A path that is no lockfile
/// `check-diff` reads is read as a requirements file (`pip install -r`
/// names any file).
#[must_use]
pub fn installed(path: &str, text: &str, base: Option<&str>) -> Vec<Hit> {
    let lock = files::classify(path).lock;
    let scan = |change: &Change<'_>, hits: &mut Vec<Hit>| match lock {
        Some(lock) => lockfile::scan(lock, change, hits),
        None => manifest::scan(Manifest::Requirements, change, hits),
    };
    let whole: Vec<(usize, String)> = text
        .lines()
        .enumerate()
        .map(|(i, line)| (i + 1, line.to_owned()))
        .collect();
    let all = Change {
        path,
        added: &whole,
        blocks: &[],
    };
    let mut hits = Vec::new();
    scan(&all, &mut hits);
    if let Some(base) = base {
        // names from the whole file, the rest from the change since the base
        hits.retain(|h| h.rule == PACKAGE_NEAR_MISS);
        let (added, blocks) = diff(base, text);
        let change = Change {
            path,
            added: &added,
            blocks: &blocks,
        };
        let mut changed = Vec::new();
        scan(&change, &mut changed);
        hits.extend(changed.into_iter().filter(|h| h.rule != PACKAGE_NEAR_MISS));
    }
    hits.retain(|h| SUPPLY_RULES.contains(&h.rule));
    hits.sort_by_key(|h| h.line);
    hits
}

/// The files a requirements file includes (`-r other.txt`,
/// `--requirement=other.txt`), as written: pip installs what they name too.
#[must_use]
pub fn requirement_includes(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let t = line.split(" #").next().unwrap_or(line).trim();
            let rest = t
                .strip_prefix("--requirement")
                .or_else(|| t.strip_prefix("-r"))?;
            let file = rest.trim_start_matches('=').trim();
            (!file.is_empty()).then(|| file.to_owned())
        })
        .collect()
}

/// The lines `text` adds to `base`, numbered in `text`, and the blocks of
/// removed and added lines between the lines both hold once.
fn diff(base: &str, text: &str) -> (Vec<(usize, String)>, Vec<Block>) {
    let a: Vec<&str> = base.lines().collect();
    let b: Vec<&str> = text.lines().collect();
    let mut anchors = anchors(&a, &b);
    anchors.push((a.len(), b.len()));
    let mut added: Vec<(usize, String)> = Vec::new();
    let mut blocks = Vec::new();
    let (mut ai, mut bj) = (0, 0);
    for (x, y) in anchors {
        let (mut start_a, mut start_b, mut end_a, mut end_b) = (ai, bj, x, y);
        while start_a < end_a && start_b < end_b && a[start_a] == b[start_b] {
            start_a += 1;
            start_b += 1;
        }
        while end_a > start_a && end_b > start_b && a[end_a - 1] == b[end_b - 1] {
            end_a -= 1;
            end_b -= 1;
        }
        if start_a < end_a || start_b < end_b {
            let first = added.len();
            added.extend((start_b..end_b).map(|j| (j + 1, b[j].to_owned())));
            blocks.push(Block {
                at: start_b + 1,
                removed: a[start_a..end_a].iter().map(|l| (*l).to_owned()).collect(),
                added: first..added.len(),
            });
        }
        (ai, bj) = (x + 1, y + 1);
    }
    (added, blocks)
}

/// The pairs of line indices `(in a, in b)` of lines that occur once in each
/// file, the longest run of them in the same order in both.
fn anchors(a: &[&str], b: &[&str]) -> Vec<(usize, usize)> {
    // line -> (count in a, count in b, index in a)
    let mut seen: HashMap<&str, (u32, u32, usize)> = HashMap::new();
    for (i, line) in a.iter().enumerate() {
        let e = seen.entry(line).or_insert((0, 0, i));
        e.0 += 1;
    }
    for line in b {
        if let Some(e) = seen.get_mut(line) {
            e.1 += 1;
        }
    }
    let pairs: Vec<(usize, usize)> = b
        .iter()
        .enumerate()
        .filter_map(|(j, line)| {
            let (in_a, in_b, i) = *seen.get(line)?;
            (in_a == 1 && in_b == 1).then_some((i, j))
        })
        .collect();
    // the longest increasing run of `i` (patience sorting)
    let mut tails: Vec<usize> = Vec::new();
    let mut prev: Vec<Option<usize>> = vec![None; pairs.len()];
    for (k, &(i, _)) in pairs.iter().enumerate() {
        let at = tails.partition_point(|&t| pairs[t].0 < i);
        if at > 0 {
            prev[k] = Some(tails[at - 1]);
        }
        if at == tails.len() {
            tails.push(k);
        } else {
            tails[at] = k;
        }
    }
    let mut run = Vec::with_capacity(tails.len());
    let mut next = tails.last().copied();
    while let Some(k) = next {
        run.push(pairs[k]);
        next = prev[k];
    }
    run.reverse();
    run
}
