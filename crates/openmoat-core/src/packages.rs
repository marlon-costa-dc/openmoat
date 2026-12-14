//! Package names, and whether one is a near miss of a popular package (ADR-030).
//!
//! Each registry has a bundled list of its most-installed names
//! (`data/top-packages/<ecosystem>.txt`), and `npm` and `PyPI` one of the tools
//! people run with a package runner (`<ecosystem>-tools.txt`, ADR-102).
//! Nothing is looked up online. A name that is not on its lists but is one
//! typo or a common trick away from a name that is (`reqeusts` for
//! `requests`, `lodahs` for `lodash`, `python-redis` for `redis`) is a near
//! miss: what a typo-squat or a package name an agent made up looks like. For
//! an install every other name, unknown ones included, is normal; a runner
//! that fetches and runs a name not on the lists needs review
//! (`package-run-unknown`), so for runners the lists are an allowlist.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// A package registry whose installs the shell classifier recognises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ecosystem {
    /// The npm registry (`npm`, `pnpm`, `yarn`, `bun`).
    Npm,
    /// The Python Package Index (`pip`, `uv`, `poetry`, `pipx`).
    Pypi,
    /// crates.io (`cargo add`, `cargo install`).
    Crates,
    /// rubygems.org (`gem install`).
    Rubygems,
    /// Go modules (`go get`, `go install`).
    Go,
}

/// Names shorter than this (after normalising) are never near misses: among
/// short names one letter is the whole difference between two real packages.
const MIN_LEN: usize = 5;

impl Ecosystem {
    /// The id used in atoms and reasons.
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pypi => "pypi",
            Self::Crates => "crates",
            Self::Rubygems => "rubygems",
            Self::Go => "go",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Npm => 0,
            Self::Pypi => 1,
            Self::Crates => 2,
            Self::Rubygems => 3,
            Self::Go => 4,
        }
    }

    /// The ecosystem whose [`Self::id`] is `id`.
    #[must_use]
    pub fn from_id(id: &str) -> Option<Self> {
        [
            Self::Npm,
            Self::Pypi,
            Self::Crates,
            Self::Rubygems,
            Self::Go,
        ]
        .into_iter()
        .find(|e| e.id() == id)
    }

    /// The bundled lists: the most-installed names, then the tools commonly
    /// run with a package runner (`*-tools.txt`, kept by hand, ADR-102).
    fn lists(self) -> [&'static str; 2] {
        match self {
            Self::Npm => [
                include_str!("../data/top-packages/npm.txt"),
                include_str!("../data/top-packages/npm-tools.txt"),
            ],
            Self::Pypi => [
                include_str!("../data/top-packages/pypi.txt"),
                include_str!("../data/top-packages/pypi-tools.txt"),
            ],
            Self::Crates => [include_str!("../data/top-packages/crates.txt"), ""],
            Self::Rubygems => [include_str!("../data/top-packages/rubygems.txt"), ""],
            Self::Go => [include_str!("../data/top-packages/go.txt"), ""],
        }
    }

    /// Words squatters put before and after a popular name (`node-`, `-js`,
    /// `python-`, `-rs`), in normalised form.
    fn affixes(self) -> (&'static [&'static str], &'static [&'static str]) {
        match self {
            Self::Npm => (
                &["node-", "nodejs-", "js-"],
                &["-js", ".js", "js", "-node", "-nodejs"],
            ),
            Self::Pypi => (&["python-", "python3-", "py-", "py"], &["-python", "-py"]),
            Self::Crates => (&["rust-", "rs-"], &["-rs", "-rust"]),
            Self::Rubygems => (&["ruby-"], &["-ruby", "-rb", ".rb"]),
            Self::Go => (&[], &[]),
        }
    }

    /// The name as the registry compares names: the Python index folds case and treats
    /// runs of `-`, `_` and `.` as one `-` (PEP 503); crates.io folds case and
    /// `_` into `-`; a Go module's major version suffix (`/v2`) is dropped.
    #[must_use]
    pub fn normalise(self, name: &str) -> String {
        let lower = name.to_ascii_lowercase();
        match self {
            Self::Pypi => {
                let mut out = String::with_capacity(lower.len());
                for c in lower.chars() {
                    if matches!(c, '-' | '_' | '.') {
                        if !out.ends_with('-') {
                            out.push('-');
                        }
                    } else {
                        out.push(c);
                    }
                }
                out
            }
            Self::Crates => lower.replace('_', "-"),
            Self::Go => match lower.rsplit_once("/v") {
                Some((module, major))
                    if !major.is_empty() && major.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    module.to_owned()
                }
                _ => lower,
            },
            Self::Npm | Self::Rubygems => lower,
        }
    }
}

/// One ecosystem's list: names in popularity order, normalised and as
/// written, and indexes into it by what [`near_miss`] compares, made once
/// rather than on every call: a lockfile of thousands of entries asks for
/// each of them (ADR-139).
struct Top {
    names: Vec<(String, &'static str)>,
    known: HashSet<String>,
    /// For each form, the most popular listed name of [`MIN_LEN`] or more
    /// characters that has it: the key itself, without separators, with runs collapsed.
    by_key: HashMap<String, usize>,
    by_stripped: HashMap<String, usize>,
    by_collapsed: HashMap<String, usize>,
    /// The listed names of [`MIN_LEN`] or more characters by length, most popular first.
    by_len: HashMap<usize, Vec<usize>>,
}

impl Top {
    fn load(ecosystem: Ecosystem) -> Self {
        let names: Vec<(String, &'static str)> = ecosystem
            .lists()
            .into_iter()
            .flat_map(str::lines)
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| (ecosystem.normalise(l), l))
            .collect();
        let known = names.iter().map(|(n, _)| n.clone()).collect();
        let mut top = Self {
            names: Vec::new(),
            known,
            by_key: HashMap::new(),
            by_stripped: HashMap::new(),
            by_collapsed: HashMap::new(),
            by_len: HashMap::new(),
        };
        for (i, (key, _)) in names.iter().enumerate() {
            if key.len() < MIN_LEN {
                continue;
            }
            top.by_key.entry(key.clone()).or_insert(i);
            top.by_stripped.entry(without_separators(key)).or_insert(i);
            top.by_collapsed.entry(collapse_runs(key)).or_insert(i);
            top.by_len.entry(key.len()).or_default().push(i);
        }
        top.names = names;
        top
    }
}

static TOP: LazyLock<[Top; 5]> = LazyLock::new(|| {
    [
        Ecosystem::Npm,
        Ecosystem::Pypi,
        Ecosystem::Crates,
        Ecosystem::Rubygems,
        Ecosystem::Go,
    ]
    .map(Top::load)
});

/// How many names the bundled list of `ecosystem` holds.
#[cfg(test)]
fn list_len(ecosystem: Ecosystem) -> usize {
    TOP[ecosystem.index()].names.len()
}

/// The popular package `name` is a near miss of, if it is one: `name` is not
/// on the list, and a listed name of at least five characters is one edit
/// away (a letter added, dropped, changed or two swapped), differs only in
/// `-`, `_` and `.` or in doubled letters, or is `name` with a squatter's
/// prefix or suffix added or removed. The most popular such name is returned.
#[must_use]
pub fn near_miss(ecosystem: Ecosystem, name: &str) -> Option<&'static str> {
    let top = &TOP[ecosystem.index()];
    let key = ecosystem.normalise(name);
    if !key.is_ascii() || top.known.contains(&key) {
        return None;
    }
    let (prefixes, suffixes) = ecosystem.affixes();
    let stripped = without_separators(&key);
    let collapsed = collapse_runs(&key);
    let mut found: Vec<usize> = Vec::new();
    if stripped.len() >= MIN_LEN {
        found.extend(top.by_stripped.get(&stripped));
    }
    if collapsed.len() >= MIN_LEN {
        found.extend(top.by_collapsed.get(&collapsed));
    }
    // one edit changes the length by at most one
    for len in key.len().saturating_sub(1)..=key.len() + 1 {
        let bucket = top.by_len.get(&len).into_iter().flatten();
        found.extend(bucket.copied().find(|&i| one_edit(&key, &top.names[i].0)));
    }
    // `key` is a listed name with an affix added
    let shorter = prefixes
        .iter()
        .filter_map(|p| key.strip_prefix(p))
        .chain(suffixes.iter().filter_map(|s| key.strip_suffix(s)));
    found.extend(shorter.filter_map(|base| top.by_key.get(base)));
    // a listed name is `key` with an affix added
    if key.len() >= MIN_LEN {
        let longer = prefixes
            .iter()
            .map(|p| format!("{p}{key}"))
            .chain(suffixes.iter().map(|s| format!("{key}{s}")));
        found.extend(longer.filter_map(|long| top.by_key.get(&long)));
    }
    // the most popular of them, as a search of the list in order finds it
    found.into_iter().min().map(|i| top.names[i].1)
}

/// Whether `name` is on the bundled list of `ecosystem`'s popular packages,
/// compared as the registry compares names.
#[must_use]
pub fn is_popular(ecosystem: Ecosystem, name: &str) -> bool {
    TOP[ecosystem.index()]
        .known
        .contains(&ecosystem.normalise(name))
}

fn without_separators(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '-' | '_' | '.'))
        .collect()
}

/// `name` with each run of one character kept once (`expresss` → `expres`).
fn collapse_runs(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if !out.ends_with(c) {
            out.push(c);
        }
    }
    out
}

/// Whether `a` and `b` differ by exactly one insertion, deletion, substitution
/// or swap of two neighbouring characters (optimal string alignment distance 1).
fn one_edit(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a == b || a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[prefix..], &b[prefix..]);
    match (a.len(), b.len()) {
        (n, m) if n == m => {
            // one substitution, or one swap of neighbours
            a[1..] == b[1..] || (n >= 2 && a[0] == b[1] && a[1] == b[0] && a[2..] == b[2..])
        }
        (n, m) if n > m => a[1..] == *b,
        _ => *a == b[1..],
    }
}

#[cfg(test)]
mod tests;
