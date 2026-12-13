//! The process that started this one, as the control-plane check reads it
//! from `/proc` (ADR-104).
//!
//! The anchored launcher is accepted only as this process's parent: a shell,
//! a `mise` shim, `make` or an agent between them is refused, since each can
//! run code of its own before `openmoat`. `openmoat` replacing a process
//! (`exec`) keeps that process's id, so it adds no ancestor. The parent must
//! be a Python 3 interpreter whose first argument is the launcher, started
//! without a variable that makes the interpreter, a shell or the dynamic
//! loader run other code first.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// Variables that run code before the launcher's own: a shell's startup file,
/// Python's search path, startup file, home and inspect mode, and the dynamic
/// loader's preload and search path.
const BANNED: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
];

/// What the check reads of one process.
#[derive(Debug, Default)]
pub(super) struct Process {
    /// Its argument vector (`/proc/<pid>/cmdline`).
    pub args: Vec<Vec<u8>>,
    /// The executable it runs (`/proc/<pid>/exe`); `None` when unreadable.
    pub exe: Option<PathBuf>,
    /// Its environment's `NAME=value` entries (`/proc/<pid>/environ`), as
    /// it was started; `None` when unreadable.
    pub environ: Option<Vec<Vec<u8>>>,
}

impl Process {
    /// The process `pid`, as far as it can be read.
    pub(super) fn read(pid: u32) -> Self {
        Self {
            args: words(std::fs::read(format!("/proc/{pid}/cmdline")).ok()).unwrap_or_default(),
            exe: std::fs::read_link(format!("/proc/{pid}/exe")).ok(),
            environ: words(std::fs::read(format!("/proc/{pid}/environ")).ok()),
        }
    }
}

/// The NUL-separated words of a `/proc` file.
fn words(raw: Option<Vec<u8>>) -> Option<Vec<Vec<u8>>> {
    Some(
        raw?.split(|byte| *byte == 0)
            .filter(|word| !word.is_empty())
            .map(<[u8]>::to_vec)
            .collect(),
    )
}

/// Whether the parent `parent` (`None` for none, or the init process) runs
/// the launcher at `script` as the control plane: a `python3*` executable
/// handed `script` as its first argument (`<interpreter> <script> …`, as a
/// console script's shebang runs it), with none of the [`BANNED`] variables.
/// Any process that cannot be read is refused.
pub(super) fn runs_launcher(parent: Option<&Process>, script: &str) -> bool {
    let Some(parent) = parent else {
        return false;
    };
    parent
        .args
        .get(1)
        .is_some_and(|arg| arg == script.as_bytes())
        && parent
            .exe
            .as_deref()
            .and_then(Path::file_name)
            .and_then(OsStr::to_str)
            .is_some_and(|name| name.starts_with("python3"))
        && parent
            .environ
            .as_ref()
            .is_some_and(|entries| !entries.iter().any(|entry| banned(entry)))
}

/// Whether one `NAME=value` entry sets a [`BANNED`] variable.
fn banned(entry: &[u8]) -> bool {
    let name = entry.split(|byte| *byte == b'=').next().unwrap_or_default();
    BANNED.iter().any(|banned| banned.as_bytes() == name)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{BANNED, Process, runs_launcher};

    const SCRIPT: &str = "/home/me/.venv/bin/ai-hub";

    fn process(args: &[&str], exe: &str, environ: &[&str]) -> Process {
        Process {
            args: args.iter().map(|a| a.as_bytes().to_vec()).collect(),
            exe: Some(PathBuf::from(exe)),
            environ: Some(environ.iter().map(|e| e.as_bytes().to_vec()).collect()),
        }
    }

    fn launcher(environ: &[&str]) -> Process {
        process(
            &["/home/me/.venv/bin/python3", SCRIPT, "install"],
            "/usr/lib/python3.13/bin/python3.13",
            environ,
        )
    }

    #[test]
    fn the_launcher_as_the_nearest_ancestor_is_the_control_plane() {
        let parent = launcher(&["HOME=/home/me", "PATH=/usr/bin"]);
        assert!(runs_launcher(Some(&parent), SCRIPT));
        assert!(!runs_launcher(Some(&parent), "/home/me/other"));
        assert!(
            !runs_launcher(None, SCRIPT),
            "no parent, or the init process"
        );
    }

    /// `BASH_ENV=/tmp/x.sh bash <launcher>` names the launcher as its first
    /// argument, and `sh -c 'openmoat …'` stands between it and `openmoat`:
    /// neither is the interpreter the launcher runs under.
    #[test]
    fn a_shell_between_is_refused() {
        let bash = process(&["bash", SCRIPT], "/usr/bin/bash", &["HOME=/home/me"]);
        assert!(!runs_launcher(Some(&bash), SCRIPT));
        let sh = process(&["sh", "-c", "openmoat init"], "/usr/bin/dash", &[]);
        assert!(!runs_launcher(Some(&sh), SCRIPT));
    }

    /// A `mise` shim named `python3` is the `mise` executable, whatever its
    /// `argv[0]`; `make` running the launcher's recipe is not Python either.
    #[test]
    fn a_mise_shim_or_make_between_is_refused() {
        let shim = process(
            &["/home/me/.local/share/mise/shims/python3", SCRIPT],
            "/usr/bin/mise",
            &[],
        );
        assert!(!runs_launcher(Some(&shim), SCRIPT));
        let make = process(&["make", SCRIPT], "/usr/bin/make", &[]);
        assert!(!runs_launcher(Some(&make), SCRIPT));
    }

    #[test]
    fn an_interpreter_other_than_python3_is_refused() {
        for exe in ["/usr/bin/node", "/usr/bin/python2.7", "/usr/bin/perl"] {
            let other = process(&["x", SCRIPT], exe, &[]);
            assert!(!runs_launcher(Some(&other), SCRIPT), "{exe}");
        }
        let unreadable = Process {
            exe: None,
            ..launcher(&[])
        };
        assert!(!runs_launcher(Some(&unreadable), SCRIPT));
    }

    #[test]
    fn a_variable_that_runs_other_code_first_is_refused() {
        for name in BANNED {
            let entry = format!("{name}=/tmp/x");
            let parent = launcher(&["HOME=/home/me", &entry]);
            assert!(!runs_launcher(Some(&parent), SCRIPT), "{name}");
        }
        // A name that only starts like a banned one is not banned.
        assert!(runs_launcher(Some(&launcher(&["ENVIRONMENT=x"])), SCRIPT));
        let unreadable = Process {
            environ: None,
            ..launcher(&[])
        };
        assert!(!runs_launcher(Some(&unreadable), SCRIPT));
    }
}
