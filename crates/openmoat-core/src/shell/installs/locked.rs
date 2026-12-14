//! Installs that read a lockfile or a requirements file from the project
//! (ADR-139): `npm ci`, `npm install`, `pnpm install`, `yarn`, `uv sync`,
//! `poetry install`, `pip install -r FILE`, `cargo build`, `go mod download`
//! and their kind. `openmoat guard` reads each file such a command would
//! read and runs `policy check-diff`'s lockfile checks on it before the
//! install runs. Finding the commands is the classifier's work, so every
//! spelling it reads (`cd app && npm ci`, `sh -c 'npm ci'`, `sudo pip install
//! -r r.txt`, `python3 -m pip install -r r.txt`) is found the same way.
//!
//! Only where the tool starts is found here: the directory, as `--prefix`,
//! `-C`, `--dir`, `--cwd`, `--project`, `--directory` or `--manifest-path`
//! moves it, and the requirements files named on the command line. Which of
//! the lockfiles in that directory and its parents (a workspace root) exist
//! is for the caller, which reads the disk.

use super::tools;
use crate::paths;
use crate::shell::{ShellContext, Sink, commands};

/// At most this many installs are listed for one command line.
const MAX_INSTALLS: usize = 16;

/// What kind of file an install reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reads {
    /// `npm-shrinkwrap.json` or `package-lock.json`.
    Npm,
    /// `pnpm-lock.yaml`.
    Pnpm,
    /// `yarn.lock`.
    Yarn,
    /// `Cargo.lock`.
    Cargo,
    /// `poetry.lock`.
    Poetry,
    /// `uv.lock`.
    Uv,
    /// `go.sum` and `go.work.sum`.
    Go,
    /// The requirements files named on the command line (`pip install -r`).
    Requirements,
}

impl Reads {
    /// The lockfiles the tool reads in a directory; none for requirements,
    /// which the command line names.
    #[must_use]
    pub fn file_names(self) -> &'static [&'static str] {
        match self {
            Self::Npm => &["npm-shrinkwrap.json", "package-lock.json"],
            Self::Pnpm => &["pnpm-lock.yaml"],
            Self::Yarn => &["yarn.lock"],
            Self::Cargo => &["Cargo.lock"],
            Self::Poetry => &["poetry.lock"],
            Self::Uv => &["uv.lock"],
            Self::Go => &["go.sum", "go.work.sum"],
            Self::Requirements => &[],
        }
    }
}

/// One install that reads a lockfile or requirements file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockInstall {
    /// The program and its subcommand (`npm ci`, `pip install`), for reasons.
    pub command: String,
    /// What it reads.
    pub reads: Reads,
    /// The directory the tool starts from, absolute; `None` when it is not
    /// known (`cd "$X"`). The tool reads [`Reads::file_names`] there or in a
    /// parent that is a workspace root.
    pub dir: Option<String>,
    /// The requirements files named on the command line, absolute; `None` for
    /// one whose directory is not known.
    pub files: Vec<Option<String>>,
}

/// One tool's lockfile-reading subcommands and its options.
struct Grammar {
    reads: Reads,
    /// The words that start such an install; `[]` is the program alone (`yarn`).
    subcommands: &'static [&'static [&'static str]],
    /// Options whose value is the directory the tool starts from.
    dir_options: &'static [&'static str],
    /// Options whose value is a requirements file.
    file_options: &'static [&'static str],
    /// Whether the words after the subcommand are requirements files (`uv pip sync`).
    positional_files: bool,
}

const NPM: Grammar = Grammar {
    reads: Reads::Npm,
    subcommands: &[
        &["ci"],
        &["clean-install"],
        &["ic"],
        &["install-clean"],
        &["isntall-clean"],
        &["cit"],
        &["clean-install-test"],
        &["install-ci-test"],
        &["it"],
        &["install-test"],
        &["install"],
        &["i"],
        &["add"],
        &["in"],
        &["ins"],
        &["inst"],
        &["insta"],
        &["instal"],
        &["isnt"],
        &["isnta"],
        &["isntal"],
        &["isntall"],
    ],
    dir_options: &["--prefix", "-C"],
    file_options: &[],
    positional_files: false,
};

const PNPM: Grammar = Grammar {
    reads: Reads::Pnpm,
    subcommands: &[&["install"], &["i"], &["add"]],
    dir_options: &["-C", "--dir"],
    file_options: &[],
    positional_files: false,
};

const YARN: Grammar = Grammar {
    reads: Reads::Yarn,
    subcommands: &[&[], &["install"], &["add"]],
    dir_options: &["--cwd"],
    file_options: &[],
    positional_files: false,
};

const UV_LOCK: Grammar = Grammar {
    reads: Reads::Uv,
    subcommands: &[&["sync"], &["run"], &["add"]],
    dir_options: &["--project", "--directory"],
    file_options: &[],
    positional_files: false,
};

const UV_PIP_INSTALL: Grammar = Grammar {
    reads: Reads::Requirements,
    subcommands: &[&["pip", "install"]],
    dir_options: &["--directory"],
    file_options: &["-r", "--requirement", "--requirements"],
    positional_files: false,
};

const UV_PIP_SYNC: Grammar = Grammar {
    reads: Reads::Requirements,
    subcommands: &[&["pip", "sync"]],
    dir_options: &["--directory"],
    file_options: &["-r", "--requirement", "--requirements"],
    positional_files: true,
};

const POETRY: Grammar = Grammar {
    reads: Reads::Poetry,
    subcommands: &[&["install"], &["sync"], &["add"]],
    dir_options: &["-C", "--directory", "-P", "--project"],
    file_options: &[],
    positional_files: false,
};

const PIP: Grammar = Grammar {
    reads: Reads::Requirements,
    subcommands: &[&["install"]],
    dir_options: &[],
    file_options: &["-r", "--requirement"],
    positional_files: false,
};

const CARGO: Grammar = Grammar {
    reads: Reads::Cargo,
    subcommands: &[
        &["build"],
        &["b"],
        &["check"],
        &["c"],
        &["test"],
        &["t"],
        &["run"],
        &["r"],
        &["bench"],
        &["doc"],
        &["d"],
        &["clippy"],
        &["fetch"],
        &["vendor"],
    ],
    // `--manifest-path` names a file; its directory is where cargo starts
    dir_options: &["--manifest-path", "-C"],
    file_options: &[],
    positional_files: false,
};

const GO: Grammar = Grammar {
    reads: Reads::Go,
    subcommands: &[
        &["build"],
        &["test"],
        &["run"],
        &["install"],
        &["get"],
        &["vet"],
        &["mod", "download"],
        &["mod", "tidy"],
        &["mod", "vendor"],
        &["mod", "verify"],
    ],
    dir_options: &["-C"],
    file_options: &[],
    positional_files: false,
};

/// The grammars of `program`, in the order they are tried.
fn grammars(program: &str) -> &'static [Grammar] {
    match program {
        "npm" => &[NPM],
        "pnpm" => &[PNPM],
        "yarn" => &[YARN],
        "uv" => &[UV_LOCK, UV_PIP_INSTALL, UV_PIP_SYNC],
        "poetry" => &[POETRY],
        "cargo" => &[CARGO],
        "go" => &[GO],
        "bun" | "pipx" | "gem" => &[],
        // `pip`, `pip3`, `python -m pip` (the programs `tools::find` reads as pip)
        _ => &[PIP],
    }
}

/// What one command line's words say, read by one grammar.
#[derive(Default)]
struct Read<'a> {
    /// The words that are not options or option values, before `--`.
    words: Vec<&'a str>,
    dirs: Vec<&'a str>,
    files: Vec<&'a str>,
}

/// `args` read with `values` (the tool's options that take a value) and
/// `grammar`'s own options. A program that runs another (`uv run`, `cargo
/// run`) passes its words on after `--` or after its first word: they are
/// not read.
fn read<'a>(args: &'a [String], values: &[&str], grammar: &Grammar) -> Read<'a> {
    let mut out = Read::default();
    let takes_value = |flag: &str| {
        values.contains(&flag)
            || grammar.dir_options.contains(&flag)
            || grammar.file_options.contains(&flag)
    };
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        i += 1;
        if arg == "--" {
            break;
        }
        if arg.starts_with('+') {
            // `cargo +nightly build`: a toolchain
            continue;
        }
        if arg.starts_with('-') && arg.len() > 1 {
            let (flag, inline) = match arg.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                // `-rreq.txt`: a short option with its value attached
                None if !arg.starts_with("--")
                    && arg.len() > 2
                    && grammar.file_options.contains(&&arg[..2]) =>
                {
                    (&arg[..2], Some(&arg[2..]))
                }
                None => (arg.as_str(), None),
            };
            let value = match inline {
                Some(v) => Some(v),
                None if takes_value(flag) => {
                    i += 1;
                    args.get(i - 1).map(String::as_str)
                }
                None => None,
            };
            if let Some(value) = value {
                if grammar.dir_options.contains(&flag) {
                    out.dirs.push(value);
                } else if grammar.file_options.contains(&flag) {
                    out.files.push(value);
                }
            }
            continue;
        }
        // `uv run --project p pytest -k x`: the program `run` starts takes the rest
        if out.words == ["run"] || out.words == ["r"] {
            break;
        }
        out.words.push(arg);
    }
    out
}

/// The install `argv` is, read by the first of `program`'s grammars whose
/// subcommand it starts with; the tool's own option table skips option values.
fn install<'a>(argv: &'a [String], program: &str) -> Option<(&'static Grammar, Read<'a>, String)> {
    let (tool, operands) = tools::find(argv, program)?;
    grammars(program).iter().find_map(|grammar| {
        let read = read(operands, tool.values, grammar);
        let sub = grammar.subcommands.iter().find(|sub| {
            if sub.is_empty() {
                return read.words.is_empty();
            }
            read.words.len() >= sub.len() && read.words[..sub.len()] == ***sub
        })?;
        let rest = &read.words[sub.len()..];
        let files = !read.files.is_empty() || (grammar.positional_files && !rest.is_empty());
        if grammar.reads == Reads::Requirements && !files {
            return None;
        }
        let shown = std::iter::once(program)
            .chain(sub.iter().copied())
            .collect::<Vec<_>>();
        Some((grammar, read, shown.join(" ")))
    })
}

/// Note `argv` in `sink` when it is an install that reads a lockfile or a
/// requirements file. `program` is its base name.
pub(in crate::shell) fn note(
    argv: &[String],
    program: &str,
    ctx: &ShellContext<'_>,
    sink: &mut Sink,
) {
    let Some((grammar, read, command)) = install(argv, program) else {
        return;
    };
    let sub_len = command.split(' ').count() - 1;
    let positional: &[&str] = if grammar.positional_files {
        &read.words[sub_len..]
    } else {
        &[]
    };
    for cwd in ctx.cwd {
        if sink.lock_installs.len() >= MAX_INSTALLS {
            return;
        }
        let start = cwd.as_ref().and_then(|cwd| {
            let dir = paths::resolve(read.dirs.last()?, ctx.home, None, Some(cwd));
            // `--manifest-path crates/x/Cargo.toml`: cargo starts where the manifest is
            let manifest = program == "cargo"
                && read
                    .dirs
                    .last()
                    .is_some_and(|d| d.to_ascii_lowercase().ends_with(".toml"));
            if !manifest {
                return dir;
            }
            dir.map(|file| match file.rsplit_once('/') {
                Some(("", _)) => "/".to_owned(),
                Some((parent, _)) => parent.to_owned(),
                None => file,
            })
        });
        let start = match (cwd, read.dirs.is_empty()) {
            (Some(cwd), true) => Some(cwd.clone()),
            _ => start,
        };
        let files = read
            .files
            .iter()
            .chain(positional)
            .map(|file| match &start {
                Some(dir) => paths::resolve(file, ctx.home, None, Some(dir)),
                None => None,
            })
            .collect();
        let install = LockInstall {
            command: command.clone(),
            reads: grammar.reads,
            dir: start,
            files,
        };
        if !sink.lock_installs.contains(&install) {
            sink.lock_installs.push(install);
        }
    }
}

/// The installs in `command` that read a lockfile or requirements file, read
/// as the classifier reads it.
#[must_use]
pub fn lock_installs(command: &str, ctx: &ShellContext<'_>) -> Vec<LockInstall> {
    let mut sink = Sink::default();
    let _ = commands::classify_into(command, ctx, &mut sink, 0);
    let split = command.replace("${IFS}", " ").replace("$IFS", " ");
    if split != command {
        let _ = commands::classify_into(&split, ctx, &mut sink, 0);
    }
    sink.lock_installs
}

#[cfg(test)]
mod tests;
