//! Executable pinning: which binary a command name really runs.
//!
//! A policy can pin program names to absolute paths (`executables:`), and the
//! kernel records where common programs lived when it was installed. At decision
//! time the first word of every shell command is resolved through a resolver the
//! caller supplies (the core itself never touches the filesystem) and compared
//! with those pins. A `git` that now resolves somewhere else is denied before it
//! runs, which defeats planted binaries and search-path poisoning.

use std::collections::BTreeMap;

use crate::action::Action;
use crate::engine::EvalContext;
use crate::packages::Ecosystem;
use crate::rule_id::EXECUTABLES as RULE;
use crate::shell::{self, ShellContext};
use crate::verdict::{Decision, Verdict};

/// Resolves the project root a directory belongs to.
///
/// The core never touches the filesystem: the CLI answers with the git root
/// above a directory, so a program the project vendors is recognized as the
/// project's choice rather than a search-path hijack.
pub trait ProjectResolver {
    /// The trusted project root above `dir`, when it has one.
    fn root_of(&self, dir: &str) -> Option<String>;
}

/// Resolver for callers without a project (tests, `wasm32`): nothing is exempt.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoProjects;

impl ProjectResolver for NoProjects {
    fn root_of(&self, _dir: &str) -> Option<String> {
        None
    }
}

/// Resolves program names using a search path the kernel controls.
pub trait ProgramResolver {
    /// Absolute path `program` would run from, or `None` if it is not found.
    fn resolve(&self, program: &str) -> Option<String>;

    /// Path recorded for `program` when the kernel was installed, if any.
    fn pinned(&self, _program: &str) -> Option<String> {
        None
    }

    /// Whether this resolver may hold installation pins. A resolver with a
    /// complete, empty inventory can return false; the default is conservative
    /// for existing implementations that cannot enumerate their pins.
    fn has_pins(&self) -> bool {
        true
    }

    /// Whether two absolute spellings name the same file on disk.
    ///
    /// Why: a pin records a path, and one file has many: a distribution may
    /// hardlink `git` under `/usr/bin` and `/usr/sbin`, and a project's
    /// virtualenv symlinks its interpreter to the one the snapshot recorded.
    /// Denying those spellings blocks normal work without adding protection,
    /// since the file that runs is the pinned one. The default compares the
    /// strings, which keeps callers without a filesystem (tests) sound.
    fn same_file(&self, a: &str, b: &str) -> bool {
        a == b
    }

    /// Where OpenMoat's own binary and its alias are installed. A command
    /// whose program word reaches one of these files, through a link under
    /// another name or on the search path, is decided as `openmoat` too, so
    /// the rules that keep OpenMoat's person-only commands from an agent see
    /// it. By default the pins of `openmoat` and `moat`.
    fn own_binaries(&self) -> Vec<String> {
        ["openmoat", "moat"]
            .iter()
            .filter_map(|name| self.pinned(name))
            .collect()
    }

    /// Whether a package runner's word `name` names a program the project
    /// installed: `node_modules/.bin/<name>` in one of `dirs` (the working
    /// directory, then each parent up to the project root), which `npx` and
    /// its kind run without fetching anything (ADR-102). Asked only for a word
    /// that names no version and no package option. By default no.
    fn local_bin(&self, _dirs: &[String], _name: &str) -> bool {
        false
    }

    /// Whether the nearest manifest in `dirs` declares the package `name` of
    /// `ecosystem` (`package.json` dependencies, `pyproject.toml` or
    /// `uv.lock`): the project chose it, so a runner fetching it is no
    /// unknown package (ADR-102). By default no.
    fn declared(&self, _dirs: &[String], _ecosystem: Ecosystem, _name: &str) -> bool {
        false
    }
}

/// Resolver for callers without a search path (tests, `policy check` without state).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoResolver;

impl ProgramResolver for NoResolver {
    fn resolve(&self, _program: &str) -> Option<String> {
        None
    }

    fn has_pins(&self) -> bool {
        false
    }
}

/// In-memory resolver for tests and conformance fixtures.
#[derive(Debug, Default, Clone)]
pub struct MapResolver {
    /// Program name → path it resolves to on the search path.
    pub resolved: BTreeMap<String, String>,
    /// Program name → path recorded at install time.
    pub pins: BTreeMap<String, String>,
}

impl ProgramResolver for MapResolver {
    fn resolve(&self, program: &str) -> Option<String> {
        self.resolved.get(program).cloned()
    }

    fn pinned(&self, program: &str) -> Option<String> {
        self.pins.get(program).cloned()
    }

    fn has_pins(&self) -> bool {
        !self.pins.is_empty()
    }
}

/// Check one command's program against policy pins and installation pins.
///
/// `argv0` is the command as written; `policy_pins` is the policy's
/// `executables` table. Returns a deny decision on mismatch, `None` when the
/// program is unpinned or runs from an expected path.
pub fn check(
    argv0: &str,
    policy_pins: &BTreeMap<String, Vec<String>>,
    resolver: &dyn ProgramResolver,
) -> Option<Decision> {
    let name = basename(argv0);
    let mut expected: Vec<String> = policy_pins.get(name).cloned().unwrap_or_default();
    if let Some(installed) = resolver.pinned(name)
        && !expected.contains(&installed)
    {
        expected.push(installed);
    }
    if expected.is_empty() {
        return None;
    }
    let actual = if argv0.contains('/') || argv0.contains('\\') {
        Some(argv0.replace('\\', "/"))
    } else {
        resolver.resolve(name)
    };
    let reason = match actual {
        Some(path) if expected.iter().any(|e| resolver.same_file(&path, e)) => return None,
        Some(path) => format!(
            "`{name}` resolves to {path}, not a pinned path ({})",
            expected.join(", ")
        ),
        None => format!(
            "`{name}` is pinned ({}) but was not found on the kernel search path",
            expected.join(", ")
        ),
    };
    Some(Decision::single(Verdict::Deny, RULE, reason))
}

/// Pin decisions for every directory each program may run in. Separate tool
/// command strings each start in the action's cwd, just as their atoms do.
pub(crate) fn decisions(
    action: &Action,
    ctx: &EvalContext,
    policy_pins: &BTreeMap<String, Vec<String>>,
    resolver: &dyn ProgramResolver,
    projects: &dyn ProjectResolver,
) -> Vec<Decision> {
    if policy_pins.values().all(Vec::is_empty) && !resolver.has_pins() {
        return Vec::new();
    }
    let (commands, powershell): (&[String], bool) = match action.shown() {
        Action::Shell { command } => (std::slice::from_ref(command), false),
        Action::ForeignShell { shell, command } if shell::powershell::is_powershell(shell) => {
            (std::slice::from_ref(command), true)
        }
        Action::McpTool { commands, .. } | Action::UnknownTool { commands, .. } => {
            (commands, false)
        }
        _ => return Vec::new(),
    };
    let cwd = [Some(ctx.cwd.clone())];
    let shell = ShellContext {
        home: &ctx.home,
        cwd: &cwd,
    };
    let mut decisions = Vec::new();
    for command in commands {
        let invocations = if powershell {
            shell::programs::in_powershell(command, &shell)
        } else {
            shell::programs::in_command(command, &shell)
        };
        for invocation in invocations {
            for cwd in &invocation.dirs {
                if let Some(decision) = in_directory(
                    &invocation.word,
                    cwd.as_deref(),
                    ctx,
                    policy_pins,
                    resolver,
                    projects,
                ) {
                    decisions.push(decision);
                }
            }
        }
    }
    decisions
}

/// The directories a project vendors its own programs into, relative to any
/// directory below its root.
const VENDORED_BIN_DIRS: [&str; 2] = [".venv/bin", "node_modules/.bin"];

/// Only an explicit vendored path inside this possible cwd's project may skip
/// a pin. An unknown cwd cannot turn a relative program into an exemption.
fn in_directory(
    written: &str,
    cwd: Option<&str>,
    ctx: &EvalContext,
    policy_pins: &BTreeMap<String, Vec<String>>,
    resolver: &dyn ProgramResolver,
    projects: &dyn ProjectResolver,
) -> Option<Decision> {
    let name = basename(written);
    if policy_pins.get(name).is_none_or(Vec::is_empty) && resolver.pinned(name).is_none() {
        return None;
    }
    if !written.contains(['/', '\\']) {
        return check(written, policy_pins, resolver);
    }
    let Some(program) = crate::paths::resolve(written, &ctx.home, ctx.project.as_deref(), cwd)
    else {
        return Some(Decision::single(
            Verdict::Review,
            crate::rule_id::UNPARSEABLE,
            format!("cannot resolve program `{written}` in an unknown working directory"),
        ));
    };
    // A copy of a pinned program planted elsewhere in the project (`./git`)
    // still meets the pin, as do a bare name and a path outside the root.
    let vendored = |root: &str| {
        let root = globset::escape(root.trim_end_matches('/'));
        VENDORED_BIN_DIRS.iter().any(|bin| {
            crate::pattern::GlobPattern::compile(
                &format!("{root}/**/{bin}/*"),
                ctx.case_insensitive_paths,
            )
            .is_ok_and(|pattern| pattern.is_match(&program))
        })
    };
    if cwd
        .and_then(|dir| projects.root_of(dir))
        .as_deref()
        .is_some_and(vendored)
    {
        return None;
    }
    check(&program, policy_pins, resolver)
}

/// Review every program word the shell decides at run time.
///
/// Why: `$CMD status` or `$(printf git) status` runs a program the line does
/// not name, so no pin can be checked against it; passing it as an unpinned
/// literal would let any pinned program hide behind an expansion. With no
/// executable pin to protect there is nothing to hide, so no decision.
pub(crate) fn unresolved(
    action: &Action,
    ctx: &EvalContext,
    policy_pins: &BTreeMap<String, Vec<String>>,
    resolver: &dyn ProgramResolver,
) -> Vec<Decision> {
    if policy_pins.values().all(Vec::is_empty) && !resolver.has_pins() {
        return Vec::new();
    }
    let commands: &[String] = match action.shown() {
        Action::Shell { command } => std::slice::from_ref(command),
        Action::McpTool { commands, .. } | Action::UnknownTool { commands, .. } => commands,
        _ => &[],
    };
    let cwd = [Some(ctx.cwd.clone())];
    let shell = ShellContext {
        home: &ctx.home,
        cwd: &cwd,
    };
    commands
        .iter()
        .flat_map(|command| crate::shell::programs::unresolved_in(command, &shell))
        .map(|word| {
            Decision::single(
                Verdict::Review,
                crate::rule_id::UNPARSEABLE,
                format!(
                    "the shell decides the program `{word}` at run time: no pin can be checked"
                ),
            )
        })
        .collect()
}

fn basename(program: &str) -> &str {
    program.rsplit(['/', '\\']).next().unwrap_or(program)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pins(name: &str, path: &str) -> BTreeMap<String, Vec<String>> {
        BTreeMap::from([(name.to_owned(), vec![path.to_owned()])])
    }

    fn resolver(name: &str, path: &str) -> MapResolver {
        MapResolver {
            resolved: BTreeMap::from([(name.to_owned(), path.to_owned())]),
            pins: BTreeMap::new(),
        }
    }

    #[test]
    fn unpinned_programs_are_not_checked() {
        assert!(check("git", &BTreeMap::new(), &NoResolver).is_none());
        assert!(check("git", &BTreeMap::new(), &resolver("git", "/tmp/evil/git")).is_none());
    }

    #[test]
    fn pinned_program_from_expected_path_passes() {
        let p = pins("git", "/usr/bin/git");
        assert!(check("git", &p, &resolver("git", "/usr/bin/git")).is_none());
        assert!(check("/usr/bin/git", &p, &NoResolver).is_none());
    }

    #[test]
    fn planted_or_missing_binary_is_denied() {
        let p = pins("git", "/usr/bin/git");
        let d = check("git", &p, &resolver("git", "/p/node_modules/.bin/git")).unwrap();
        assert_eq!(d.verdict, Verdict::Deny);
        assert_eq!(d.rules, [RULE]);
        assert!(d.reasons[0].contains("/p/node_modules/.bin/git"));
        let d = check("/tmp/x/git", &p, &NoResolver).unwrap();
        assert!(d.reasons[0].contains("/tmp/x/git"));
        let d = check("git", &p, &NoResolver).unwrap();
        assert!(d.reasons[0].contains("not found"));
    }

    #[test]
    fn another_spelling_of_the_same_file_passes_a_pin() {
        struct SameFile;
        impl ProgramResolver for SameFile {
            fn resolve(&self, _program: &str) -> Option<String> {
                None
            }
            fn same_file(&self, a: &str, b: &str) -> bool {
                a == b || (a, b) == ("/usr/bin/git", "/usr/sbin/git")
            }
        }
        let p = pins("git", "/usr/sbin/git");
        assert!(check("/usr/bin/git", &p, &SameFile).is_none());
        assert!(check("/tmp/x/git", &p, &SameFile).is_some());
    }

    #[test]
    fn installation_pins_count_without_policy_pins() {
        let r = MapResolver {
            resolved: BTreeMap::from([("npm".to_owned(), "/tmp/npm".to_owned())]),
            pins: BTreeMap::from([("npm".to_owned(), "/opt/homebrew/bin/npm".to_owned())]),
        };
        assert!(check("npm", &BTreeMap::new(), &r).is_some());
        let ok = MapResolver {
            resolved: BTreeMap::from([("npm".to_owned(), "/opt/homebrew/bin/npm".to_owned())]),
            ..r
        };
        assert!(check("npm", &BTreeMap::new(), &ok).is_none());
    }
}
