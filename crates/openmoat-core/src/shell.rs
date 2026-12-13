//! Shell command classification (docs/ARCHITECTURE.md §3, docs/POLICY.md §3.1).
//!
//! A command line is lexed ([`crate::lexer`]), grouped into simple commands,
//! and each simple command is decomposed into [`AtomicAction`]s:
//!
//! | Source | Atomic action |
//! |---|---|
//! | the command itself | `Shell { argv }`; for `git`, without its global options (`git.rs`) |
//! | every pipeline / list suffix with ≥ 2 commands | `Pipeline { argv }` |
//! | a decoder stage piped into an interpreter reading stdin (`decoders.rs`) | canonical `Pipeline { <decoder> -d \| <interpreter> }` |
//! | any stages piped into an interpreter reading its program from stdin (`commands/pipelines.rs`) | canonical `Pipeline { <stages> \| <interpreter> }` |
//! | a `pkill`/`killall` pattern that could match an OpenMoat process name (`kills.rs`) | `@kills <name>` `Shell` atom |
//! | a WSL launcher (`wsl`, `C:\Windows\System32\bash.exe`, a distribution's), one handed to `cmd`/PowerShell, a word naming `\\wsl$` (`wsl.rs`) | `@wsl <launcher>`, `@wsl share` `Shell` atom |
//! | leading `VAR=value`, `export`/`declare`/`set` assignments | `EnvSet` |
//! | `$VAR` / `${VAR}` references, `printenv NAME` | `EnvRead` |
//! | path-looking arguments, relative operands (`operands.rs`), `<` targets other than `/dev/null` and stdin, `source`/`.` files | `FsRead`, one per directory `cd` may have moved to (`cwd.rs`); also listed as a glob when unquoted `* ? [` make the shell expand it (`crate::expand`) |
//! | `>`/`>>`/`&>` targets other than `/dev/null` and the standard streams (`tables::STREAM_SINKS`), `tee`, destructive/destination args | `FsWrite` |
//! | URLs with any host, bare dotted names under a known TLD, IPv4 literals (`crate::host`) | `Net` |
//! | `$( … )`, backticks, `sh -c` (any option spelling, `invocation.rs`), `eval`, `xargs`, `sudo`, `env`, … | nested classification |
//! | `python -c`, `node -e`, `perl -e`, … payloads | URL/path scan of the payload; `FsWrite` of every file name it shows when it writes (`commands/payload/writes.rs`); `@opaque-code <interpreter>` when it opens, connects or runs through names it builds (`commands/payload/opaque.rs`) |
//! | script operands, `./x` programs, modules inline code imports (`executes.rs`) | no atom: the side list `CompiledPolicy::executed` reads (ADR-039) |
//! | `find -exec/-execdir/-ok/-okdir` commands, `--output=FILE`, `gofmt -w` operands (`options.rs`) | nested classification, `FsWrite` |
//! | `watch`, `git rebase --exec`, `git submodule foreach`, `git bisect run`, `ssh -o ProxyCommand=`, `rsync -e`, `flock -c`, a shell's `-c` string among the arguments of a program no table names (`embedded.rs`) | nested classification |
//! | `file:` URLs (`curl file:///etc/passwd`) | `FsRead` |
//! | files `curl -F`/`-T`/`-d @` and `wget --post-file` send (`upload.rs`) | `FsRead` |
//! | `perl -i`/`ruby -i` operands, `patch` targets and `-o` (`in_place.rs`) | `FsWrite` |
//! | `xargs` input on the command line, `env -S 'cmd'`, `at`/`batch` jobs (`commands/wrappers.rs`), launchers (`taskset`, `systemd-run`, … in `commands/wrappers/launchers.rs`) | nested classification |
//! | local git remotes, `git clone` destinations, `--upload-pack` (`git.rs`, `embedded.rs`) | `FsRead`, `FsWrite`, nested classification |
//! | `make --eval`, `-e`, `SHELL=`, `X!=cmd`, `$(shell …)` (`make.rs`) | `make <arg>` `Shell` atom + nested classification |
//! | text tool options (`text.rs`): `sort -o FILE`, `uniq in out`; an unknown option | `FsWrite`; `<program> @<option>` `Shell` atom |
//! | `sed` scripts (`sed/`): `r FILE`, `w FILE`; `e`, anything not understood | `FsRead`, `FsWrite`; `sed @<script>` `Shell` atom |
//! | `awk` programs (`awk.rs`) with `system`, `\|`, `getline`, `ENVIRON`, `ARGV`, `@`, `print … >` | `awk @<program>` `Shell` atom |
//! | package installs (`installs.rs`): `npm install x`, `pip install y`, `cargo add z`, … | for a near miss of a popular name, `@package-near-miss <ecosystem> <name> <popular>`; nothing for any other name |
//!
//! Classification is conservative by design: when the input cannot be parsed
//! safely the result is [`ParseOutcome::Unparseable`], which the engine maps to
//! `review`, never `allow`. A simple command (or a path in it) that cannot be
//! classified does not stop the others: their atoms are kept, so a `deny` among
//! them still wins over the `review`. `<<<` here-strings and here-document bodies are data,
//! except that the substitutions and variables the shell expands in them are
//! classified and a shell or interpreter reading stdin runs them as its program.
//!
//! Module layout: `commands` groups tokens and classifies each simple command;
//! `tokens` recognises assignments and variable references inside one word;
//! `invocation` parses a shell's own options (`bash -lc`, `sh -ec`, `--login`);
//! `git` takes git's global options out of the command;
//! `operands` decides which plain arguments name files, and `copy` where a copy
//! or a move writes (`cp f ~/` writes `~/f`);
//! `decoders`, `make`, `options` and `embedded` handle constructs that hide a command or a
//! write (decoded pipelines, make arguments, `find -exec`, `--output=`, `watch 'cmd'`,
//! `git rebase --exec`, `ssh -o ProxyCommand=`);
//! `text` reads the options of text tools, whose values are data, not files,
//! and `sed` and `awk` their programs;
//! `tables` holds the program lists that drive all of them.

mod awk;
mod commands;
mod copy;
pub(crate) mod cwd;
mod database;
mod decoders;
mod embedded;
mod error;
pub(crate) mod executes;
mod extract;
mod fold;
pub(crate) mod git;
mod in_place;
pub(crate) mod installs;
mod invocation;
mod kills;
mod lookups;
pub(crate) mod mailbox;
mod make;
mod operands;
mod options;
mod path_options;
pub(crate) mod powershell;
mod process_env;
pub(crate) mod programs;
pub(crate) mod push;
pub(crate) mod replaced;
mod sed;
pub(crate) mod tables;
#[cfg(test)]
mod tests;
mod text;
pub(crate) mod tokens;
mod upload;
mod wsl;

pub(crate) use error::ClassifyError;

use crate::action::AtomicAction;
use crate::lexer::Token;
use crate::paths;

/// Result of classifying a command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseOutcome {
    Parsed(Vec<AtomicAction>),
    /// Some part could not be classified (`reason`); `atoms` are the parts that
    /// were, still decided so that a `deny` among them is not lost. `reviews` when
    /// the line could not be read in full or a classifier limit was reached
    /// ([`ClassifyError::needs_review`]).
    Unparseable {
        reason: String,
        atoms: Vec<AtomicAction>,
        needs_review: bool,
    },
}

/// Why part of an action could not be classified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unparsed {
    pub reason: String,
    /// The engine needs review, whatever the policy's catch-all says: the atoms of the
    /// rest of the line may be missing, so a deny among them must not become
    /// a `defer` (padding a command until the classifier gives up).
    pub needs_review: bool,
}

impl ParseOutcome {
    /// The atoms classified, and why the rest could not be, if anything was left.
    #[must_use]
    pub fn into_parts(self) -> (Vec<AtomicAction>, Option<Unparsed>) {
        match self {
            Self::Parsed(atoms) => (atoms, None),
            Self::Unparseable {
                reason,
                atoms,
                needs_review,
            } => (
                atoms,
                Some(Unparsed {
                    reason,
                    needs_review,
                }),
            ),
        }
    }
}

/// The program of a command's argv, without its directory (`/usr/bin/curl` → `curl`).
pub(crate) fn program_name(argv: &[String]) -> &str {
    argv.first().map_or("", |p| tokens::basename(p))
}

/// Whether the command connects where its arguments say: a program of
/// [`tables::HOST_PROGRAMS`], or `git` with a subcommand that names a remote.
pub(crate) fn names_hosts(argv: &[String]) -> bool {
    let program = program_name(argv);
    tables::HOST_PROGRAMS.contains(&program) || (program == "git" && git::names_hosts(argv))
}

/// What `${project}` is in a shell word: the shell's variable `project`, not
/// the policy's project root. Unset it expands to nothing, which is what the
/// word is resolved with; set by the line it is substituted (`locals.rs`), and
/// otherwise its value is not known (`paths::has_unexpanded_variable`).
const WORD_PROJECT: Option<&str> = None;

/// Context needed to normalise paths inside a command. No I/O.
#[derive(Debug, Clone, Copy)]
pub struct ShellContext<'a> {
    pub home: &'a str,
    /// Every directory the command may be running in: the session's working
    /// directory, plus wherever an earlier `cd` may have moved (`cwd.rs`).
    /// `None` is a directory that cannot be known (`cd "$X"`, `cd -`); one
    /// holding `*`, `?` or `[` is a glob the shell expanded (`cd ~/.ss?`).
    pub cwd: &'a [Option<String>],
}

impl ShellContext<'_> {
    /// Every canonical path a shell word may name: one per possible working
    /// directory for a relative word. An error when one of them is not known
    /// (`~-`, or a relative word after `cd "$X"`): the word is then an
    /// `@unknown-path` atom ([`Sink::paths`]), and the line one not read in full.
    pub(crate) fn paths(&self, word: &str) -> Result<Vec<String>, ClassifyError> {
        if let Some(path) = paths::resolve(word, self.home, WORD_PROJECT, None) {
            return Ok(vec![path]);
        }
        self.cwd
            .iter()
            .map(|cwd| {
                paths::resolve(word, self.home, WORD_PROJECT, cwd.as_deref())
                    .ok_or_else(|| ClassifyError::UnknownDirectory(word.to_owned()))
            })
            .collect()
    }

    /// Whether `word` is relative and a directory the command may be running
    /// in is a glob (`cd ~/.ss?; cat id_rsa`): the paths it names are globs.
    pub(crate) fn under_glob(&self, word: &str) -> bool {
        paths::resolve(word, self.home, WORD_PROJECT, None).is_none()
            && self.cwd.iter().flatten().any(|dir| cwd::is_glob(dir))
    }

    /// The absolute forms of `word` that kept a `..` (`c/../x`), one per
    /// possible working directory: the engine resolves them where the OS would
    /// (`crate::realpath::physical`). Empty when `word` has no `..` or its
    /// directory is not known ([`Self::paths`] already reports that).
    pub(crate) fn traversals(&self, word: &str) -> Vec<String> {
        if let Some(path) = paths::traversal(word, self.home, WORD_PROJECT, None) {
            return vec![path];
        }
        self.cwd
            .iter()
            .filter_map(|cwd| paths::traversal(word, self.home, WORD_PROJECT, cwd.as_deref()))
            .collect()
    }
}

/// Maximum nesting of `$( … )`, `sh -c`, `eval` and wrapper commands.
pub const MAX_DEPTH: u8 = 4;
/// Upper bound on atomic actions per command line, to bound work on hostile input.
pub const MAX_ATOMS: usize = 2048;
/// Upper bound on the directories one command line may be running in after `cd`.
pub const MAX_DIRS: usize = 16;

/// Classify a shell command string into atomic actions.
#[cfg(test)]
#[must_use]
pub fn classify(command: &str, ctx: &ShellContext<'_>) -> ParseOutcome {
    classify_globs(command, ctx).0
}

/// Classify a shell command string into atomic actions, and list the reads
/// and writes among them whose path is a glob the shell expands
/// (`crate::expand`), each with whether a last component starting with `.`
/// may name `.` and `..` ([`Sink::refuse_dot_dirs`]), and the commands with
/// a word it expands as a glob ([`glob_commands`]).
/// Each command of `command` that a wrapper runs in a directory of its own
/// (`env -C DIR cmd`), with that directory ([`Sink::in_dir`]), or whose
/// program word keeps its `~` literal (`'~/bin/tool'`): a path relative to it.
pub(crate) fn command_dirs(
    command: &str,
    ctx: &ShellContext<'_>,
) -> Vec<(AtomicAction, Option<std::path::PathBuf>, bool)> {
    let mut sink = Sink::default();
    commands::classify_into(command, ctx, &mut sink, 0).ok();
    let Sink {
        atoms,
        command_dirs,
        ..
    } = sink;
    command_dirs
        .into_iter()
        .map(|(i, dir, tilde)| (atoms[i].clone(), dir, tilde))
        .collect()
}

#[must_use]
pub fn classify_globs(
    command: &str,
    ctx: &ShellContext<'_>,
) -> (ParseOutcome, Vec<(AtomicAction, bool)>) {
    let mut sink = Sink::default();
    // a line written to hide what it runs is held whatever it runs (ADR-116)
    let assessed = crate::obfuscation::assess(command, crate::obfuscation::Dialect::Posix);
    let mut stopped = if assessed.obfuscated() {
        sink.push(obfuscated_atom(&assessed)).err()
    } else {
        None
    };
    stopped = stopped.or(commands::classify_into(command, ctx, &mut sink, 0).err());
    // `cat${IFS}~/.ssh/id_rsa`: the shell splits words where `$IFS` expands. The
    // line is classified a second time with it read as a space, and both sets of
    // actions count, so the split never loosens the verdict.
    let split = command.replace("${IFS}", " ").replace("$IFS", " ");
    if split != command {
        let again = commands::classify_into(&split, ctx, &mut sink, 0).err();
        stopped = stopped.or(again);
    }
    // `"$(printf %s rm)" -rf ~`: a substitution whose output is known text
    // (`fold.rs`) is classified as that text too; again both sets count
    if let Some(folded) = fold::substitutions(command)
        && folded != command
    {
        let again = commands::classify_into(&folded, ctx, &mut sink, 0).err();
        stopped = stopped.or(again);
    }
    let needs_review =
        sink.needs_review || stopped.as_ref().is_some_and(ClassifyError::needs_review);
    let commands = glob_commands(&sink.atoms, &sink.glob_words);
    sink.globs.extend(commands);
    let outcome = match sink.skipped.or(stopped) {
        Some(e) => ParseOutcome::Unparseable {
            reason: e.to_string(),
            atoms: sink.atoms,
            needs_review,
        },
        None if sink.atoms.is_empty() => ParseOutcome::Unparseable {
            reason: "no command found".to_owned(),
            atoms: Vec::new(),
            needs_review: false,
        },
        None => ParseOutcome::Parsed(sink.atoms),
    };
    (outcome, sink.globs)
}

/// The commands among `atoms` with a word the shell expands as a glob
/// (`gh auth tok*`), whose words it may replace with any file names the glob
/// matches: the engine matches them against what those words may become
/// ([`crate::pattern::ShellPattern::expansion_match`]). A tag the classifier
/// made (`@unknown-path x*`) is no command the shell runs.
fn glob_commands(atoms: &[AtomicAction], glob_words: &[String]) -> Vec<(AtomicAction, bool)> {
    atoms
        .iter()
        .filter(|atom| match atom {
            AtomicAction::Shell { argv } => {
                argv.first().is_some_and(|p| !p.starts_with('@'))
                    && argv.iter().any(|w| expands_as_glob(w, glob_words))
            }
            _ => false,
        })
        .map(|atom| (atom.clone(), false))
        .collect()
}

/// Whether the command word `word` holds a glob character and is, or ends, a
/// word of the line the shell expands as a glob ([`Sink::glob_words`]).
fn expands_as_glob(word: &str, glob_words: &[String]) -> bool {
    word.contains(['*', '?', '[']) && glob_words.iter().any(|w| w.ends_with(word))
}

/// The `@obfuscated <signals>` atom of a line the obfuscation score holds
/// (`crate::obfuscation`), which the default rule `obfuscated` names.
pub(crate) fn obfuscated_atom(assessed: &crate::obfuscation::Assessment) -> AtomicAction {
    AtomicAction::Shell {
        argv: vec![OBFUSCATED.to_owned(), assessed.signals.join(" ")],
    }
}

/// The tag of [`obfuscated_atom`].
pub(crate) const OBFUSCATED: &str = "@obfuscated";

/// All lowercase letters, digits and `_`, with one letter at least: a shell
/// variable by convention, not an environment variable.
pub(crate) fn is_lowercase(name: &str) -> bool {
    name.bytes().any(|b| b.is_ascii_lowercase())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Where the command being classified runs its program from.
#[derive(Debug, Default)]
struct Site {
    /// The directory a wrapper runs it in (`env -C DIR`), which only its
    /// child sees.
    child_dir: Option<String>,
    /// Its program word keeps its `~` literal (`'~/bin/tool'`).
    literal_tilde: bool,
    /// It runs in a directory each run chooses (`find -execdir`), so a
    /// relative program is found where the line does not say.
    unknown_dir: bool,
    /// Whether it is a `find -exec` child, where find puts each matched path in
    /// place of `{}`, or a shell that child runs.
    find_scope: options::FindScope,
}

/// Accumulates atomic actions with de-duplication and a hard size bound.
///
/// Every classifier function writes through a `&mut Sink`, never a bare
/// `Vec`, so no code path can exceed [`MAX_ATOMS`].
#[derive(Debug, Default)]
pub(crate) struct Sink {
    atoms: Vec<AtomicAction>,
    /// The first part classification went past without understanding it.
    skipped: Option<ClassifyError>,
    /// Whether any part skipped was one that needs review ([`ClassifyError::needs_review`]).
    needs_review: bool,
    /// Words of the command line, nested commands included, that the shell
    /// expands as globs ([`crate::lexer::Word::glob`]).
    glob_words: Vec<String>,
    /// Read and write atoms whose path is one of those globs: the engine
    /// evaluates every file it matches as well as the literal path.
    globs: Vec<(AtomicAction, bool)>,
    /// The command being classified refuses `.` and `..` as operands (`rm`,
    /// `rmdir`), so a glob of its own does not name them.
    no_dot_dirs: bool,
    /// Words of the command line with a `$` the shell expands (not one from
    /// single quotes): a path taken from one is not known as written.
    dollar_words: Vec<String>,
    /// Shell variables an earlier command of the line set on its own (`x=1;`,
    /// `for x in`, `export X=1`), with the nesting depth and the values they may
    /// hold, when those are known text. Such a variable is substituted where it
    /// is used, whatever its case; reading a lowercase one is no environment
    /// read, while an uppercase name, by convention an environment variable,
    /// keeps its `env.read`. A child shell (`sh -c`) does not see them.
    locals: Vec<(String, u8, Option<Vec<String>>)>,
    /// The nesting depth of the simple command being classified.
    depth: u8,
    /// Where the command being classified runs its program from.
    site: Site,
    /// Each `Shell` atom pushed under a [`Site::child_dir`] or for a
    /// [`Site::literal_tilde`] program: its index in the atoms, the directory
    /// it runs in and whether its program word keeps its `~` literal.
    command_dirs: Vec<(usize, Option<std::path::PathBuf>, bool)>,
    /// Commands that publish commits (`push.rs`).
    pushes: Vec<push::Push>,
    /// Installs that read a lockfile or requirements file (`installs/locked.rs`).
    lock_installs: Vec<installs::locked::LockInstall>,
    /// Files the command runs as code (`executes.rs`), each with whether its
    /// word is a glob the shell expands.
    executed: Vec<(String, bool)>,
    /// Program words the shell decides at run time (`programs.rs`).
    unresolved_programs: Vec<String>,
    /// The write being classified puts no chosen content in the file
    /// ([`tables::NO_CONTENT_WRITES`]).
    no_content: bool,
    /// Files a write of the line creates or replaces with content of its own
    /// (`replaced.rs`).
    replaced: Vec<String>,
}

impl Sink {
    /// Classify the next simple command at `depth`.
    pub(crate) fn enter(&mut self, depth: u8) {
        self.depth = depth;
        self.no_dot_dirs = false;
    }

    /// The command being classified is `program`: `rm` and `rmdir` refuse to
    /// remove `.` and `..` (POSIX), so `rm -rf .*` does not reach the parent.
    pub(crate) fn refuse_dot_dirs(&mut self, program: &str) {
        self.no_dot_dirs = matches!(program, "rm" | "rmdir");
    }

    /// `name`, set by a command of its own, is a shell variable from here on, if
    /// it is all lowercase: environment variables, secrets among them, are by
    /// convention uppercase, and deny rules name them so.
    pub(crate) fn note_local(&mut self, name: &str, values: Option<Vec<String>>) {
        // a later assignment replaces the earlier one
        self.locals
            .retain(|(n, d, _)| !(n == name && *d == self.depth));
        self.locals.push((name.to_owned(), self.depth, values));
    }

    /// The variables at `depth` whose values are all known.
    pub(crate) fn known_locals(&self, depth: u8) -> Vec<(String, Vec<String>)> {
        self.locals
            .iter()
            .filter(|(_, d, _)| *d == depth)
            .filter_map(|(n, _, v)| Some((n.clone(), v.clone()?)))
            .collect()
    }

    pub(crate) fn push(&mut self, atom: AtomicAction) -> Result<(), ClassifyError> {
        if let AtomicAction::EnvRead { name } = &atom
            && is_lowercase(name)
            && self
                .locals
                .iter()
                .any(|(n, d, v)| n == name && *d == self.depth && v.is_some())
        {
            return Ok(());
        }
        if let AtomicAction::FsWrite { path } = &atom
            && !self.no_content
            && !self.replaced.contains(path)
        {
            self.replaced.push(path.clone());
        }
        if self.atoms.contains(&atom) {
            return Ok(());
        }
        if self.atoms.len() >= MAX_ATOMS {
            return Err(ClassifyError::TooManyActions);
        }
        if matches!(atom, AtomicAction::Shell { .. })
            && (self.site.child_dir.is_some() || self.site.literal_tilde)
        {
            let dir = self.site.child_dir.as_ref().map(Into::into);
            self.command_dirs
                .push((self.atoms.len(), dir, self.site.literal_tilde));
        }
        self.atoms.push(atom);
        Ok(())
    }

    /// Classify what follows in `dir` (`env -C DIR`); the directory it
    /// replaces is returned so the wrapper can restore it.
    pub(crate) fn in_dir(&mut self, dir: Option<String>) -> Option<String> {
        std::mem::replace(&mut self.site.child_dir, dir)
    }

    /// The directory a wrapper runs the command being classified in.
    pub(crate) fn child_dir(&self) -> Option<&str> {
        self.site.child_dir.as_deref()
    }

    /// Note a part that could not be classified and carry on with the rest:
    /// the command still needs review, and what else it does is still decided.
    pub(crate) fn skip(&mut self, error: ClassifyError) {
        self.needs_review |= error.needs_review();
        self.skipped.get_or_insert(error);
    }

    /// Whether `word` uses `HOME`, `PWD` or `project` after the line gave it a
    /// value that is not known (`project=$(cat f)`, `read HOME`): path
    /// resolution reads those names as the real home, working directory and
    /// project, which the shell no longer does.
    fn overrides_a_known_name(&self, word: &str) -> bool {
        ["HOME", "PWD", "project"].iter().any(|name| {
            let refers = word.contains(&format!("${{{name}}}"))
                || word.match_indices(&format!("${name}")).any(|(at, _)| {
                    !word[at + 1 + name.len()..]
                        .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                });
            refers
                && self
                    .locals
                    .iter()
                    .any(|(n, d, v)| n == name && *d == self.depth && v.is_none())
        })
    }

    /// Every path `word` may name, or none when one of them is not known (skipped).
    fn paths(&mut self, ctx: &ShellContext<'_>, word: &str) -> Vec<String> {
        if self.site.find_scope.expands(word) {
            // A whole match is supplied by find, not a file literally named `{}`.
            // A composed path still has an unknown value, even when absolute.
            if word == "{}" {
                return Vec::new();
            }
            self.skip(ClassifyError::UnknownValue(word.to_owned()));
        }
        // `cat $d/id_rsa`: the literal path is still checked, so a deny on it wins,
        // but the file the shell opens is not known
        if (paths::has_unexpanded_variable(word) || self.overrides_a_known_name(word))
            && self.dollar_words.iter().any(|w| w.contains(word))
        {
            // `@unknown-path <word>`: a rule can hold a secret's file name for review in a
            // directory OpenMoat cannot place (`secret-names`)
            let atom = AtomicAction::Shell {
                argv: vec!["@unknown-path".to_owned(), word.to_owned()],
            };
            if let Err(full) = self.push(atom) {
                self.skip(full);
            }
            self.skip(ClassifyError::UnknownValue(word.to_owned()));
        }
        ctx.paths(word).unwrap_or_else(|e| {
            // Another user's home cannot be placed, and it may hold that user's
            // secrets: `@other-home <word>`, which the `other-home` rule holds for review.
            // A word relative to a directory that is not known (`cd "$X"; cat
            // id_rsa`) is `@unknown-path <word>`, as a path through an unknown
            // variable is: `secret-names` holds a secret's file name for review.
            let tag = if paths::other_user_home(word, ctx.home) {
                Some("@other-home")
            } else if matches!(e, ClassifyError::UnknownDirectory(_)) {
                Some("@unknown-path")
            } else {
                None
            };
            if let Some(tag) = tag {
                let atom = AtomicAction::Shell {
                    argv: vec![tag.to_owned(), word.to_owned()],
                };
                if let Err(full) = self.push(atom) {
                    self.skip(full);
                }
            }
            self.skip(e);
            Vec::new()
        })
    }

    /// Remember the words of `tokens` the shell expands as globs, and those
    /// with a `$` it expands.
    pub(crate) fn note_globs(&mut self, tokens: &[Token]) {
        for token in tokens {
            if let Token::Word(w) = token {
                if w.glob && !self.glob_words.contains(&w.text) {
                    self.glob_words.push(w.text.clone());
                }
                self.note_dollar_word(w);
            }
        }
    }

    /// Remember `word` when the shell expands a `$` or a command substitution in it.
    pub(crate) fn note_dollar_word(&mut self, word: &crate::lexer::Word) {
        let expands = !word.substitutions.is_empty()
            || word
                .text
                .match_indices('$')
                .any(|(pos, _)| !word.literal.iter().any(|span| span.contains(&pos)));
        if expands && !self.dollar_words.contains(&word.text) {
            self.dollar_words.push(word.text.clone());
        }
    }

    /// Note that the command runs the file `word` names as code
    /// ([`executes`]), in every directory it may run in. A word whose value is
    /// not known names no file; the classifier holds it for review or defers it already.
    pub(crate) fn execute(&mut self, ctx: &ShellContext<'_>, word: &str) {
        if self.site.find_scope.expands(word)
            || (self.site.find_scope != options::FindScope::Outside
                && word.contains(['$', '`'])
                && self.dollar_words.iter().any(|value| value.contains(word)))
        {
            self.opaque_find_code(ClassifyError::UnknownValue(word.to_owned()));
            return;
        }
        if word.is_empty() || word.contains(['$', '`']) || self.executed.len() >= MAX_ATOMS {
            return;
        }
        let glob = self.is_glob(ctx, word);
        let paths = match ctx.paths(word) {
            Ok(paths) => paths,
            Err(error) => {
                if self.site.find_scope != options::FindScope::Outside {
                    self.opaque_find_code(error);
                }
                return;
            }
        };
        for path in paths.into_iter().chain(ctx.traversals(word)) {
            let entry = (path, glob);
            if !self.executed.contains(&entry) {
                self.executed.push(entry);
            }
        }
    }

    /// Whether the paths `word` names are globs the shell expands: `word` is,
    /// or ends, a word the shell expands as one, or it is relative to a
    /// directory `cd` moved to through a glob ([`ShellContext::under_glob`]).
    fn is_glob(&self, ctx: &ShellContext<'_>, word: &str) -> bool {
        (word.contains(['*', '?', '[']) && self.glob_words.iter().any(|w| w.ends_with(word)))
            || ctx.under_glob(word)
    }

    /// An `FsRead` for every path `word` may name.
    pub(crate) fn read(&mut self, ctx: &ShellContext<'_>, word: &str) -> Result<(), ClassifyError> {
        self.fs(ctx, word, |path| AtomicAction::FsRead { path })
    }

    /// An `FsWrite` for every path `word` may name.
    pub(crate) fn write(
        &mut self,
        ctx: &ShellContext<'_>,
        word: &str,
    ) -> Result<(), ClassifyError> {
        self.fs(ctx, word, |path| AtomicAction::FsWrite { path })
    }

    /// [`Self::write`] for a program that puts no chosen content in the file:
    /// the same atom for the policy, not one of the files [`replaced`] lists.
    pub(crate) fn write_no_content(
        &mut self,
        ctx: &ShellContext<'_>,
        word: &str,
    ) -> Result<(), ClassifyError> {
        self.no_content = true;
        let written = self.write(ctx, word);
        self.no_content = false;
        written
    }

    /// An `FsRead` for every path a `<` redirection from `word` may name,
    /// except the empty source and standard input (`tables::STREAM_SOURCES`).
    pub(crate) fn redirect_read(
        &mut self,
        ctx: &ShellContext<'_>,
        word: &str,
    ) -> Result<(), ClassifyError> {
        self.redirect(ctx, word, tables::STREAM_SOURCES, |path| {
            AtomicAction::FsRead { path }
        })
    }

    /// An `FsWrite` for every path a `>` redirection to `word` may name,
    /// except the data sink and standard output and error (`tables::STREAM_SINKS`).
    pub(crate) fn redirect_write(
        &mut self,
        ctx: &ShellContext<'_>,
        word: &str,
    ) -> Result<(), ClassifyError> {
        self.redirect(ctx, word, tables::STREAM_SINKS, |path| {
            AtomicAction::FsWrite { path }
        })
    }

    /// `fs` for a redirection target, skipped when it resolves to one of
    /// `streams`. A glob is never skipped: the shell may expand it to a file.
    /// `/dev/tcp/HOST/PORT` is also a `Net` of `HOST`: bash connects to it.
    fn redirect(
        &mut self,
        ctx: &ShellContext<'_>,
        word: &str,
        streams: &[&str],
        atom: fn(String) -> AtomicAction,
    ) -> Result<(), ClassifyError> {
        if let Some(host) = crate::host::of_dev_socket(word) {
            self.push(AtomicAction::Net { host })?;
        }
        let stream = !word.contains(['*', '?', '['])
            && ctx
                .paths(word)
                .is_ok_and(|paths| paths.iter().all(|p| streams.contains(&p.as_str())));
        if stream {
            return Ok(());
        }
        self.fs(ctx, word, atom)
    }

    /// An atom for every path `word` may name, also kept as a glob when `word`
    /// is, or ends, a word the shell expands (`@file` and `--out=FILE` keep
    /// the glob of their word). An operand with the text of a glob elsewhere
    /// in the command line is expanded too: stricter, never looser.
    fn fs(
        &mut self,
        ctx: &ShellContext<'_>,
        word: &str,
        atom: fn(String) -> AtomicAction,
    ) -> Result<(), ClassifyError> {
        let glob = self.is_glob(ctx, word);
        // a `..` is also kept, to be followed where the OS goes (through a symlink)
        let traversals = ctx.traversals(word);
        for path in self.paths(ctx, word).into_iter().chain(traversals) {
            let atom = atom(path);
            let entry = (atom.clone(), !self.no_dot_dirs);
            if glob && !self.globs.contains(&entry) {
                self.globs.push(entry);
            }
            if glob && let Some(dir) = every_entry_of_home_or_root(&atom, ctx.home) {
                self.push(AtomicAction::Shell {
                    argv: vec![EVERY_ENTRY.to_owned(), dir.to_owned()],
                })?;
            }
            self.push(atom)?;
        }
        Ok(())
    }
}

/// The tag of a write of every entry of the home or the root
/// ([`every_entry_of_home_or_root`]), which the default rule `destructive` denies.
const EVERY_ENTRY: &str = "@every-entry";

/// `~` or `/` when `atom` writes the glob `*` directly below it, which the
/// shell expands to every entry there (`rm -rf ../*` run from `~/proj`, `cd ..;
/// rm -rf *`): the `@every-entry <dir>` atom, a shell atom so that no OS
/// sandbox is handed a pattern for a file named `*`.
fn every_entry_of_home_or_root<'a>(atom: &AtomicAction, home: &'a str) -> Option<&'a str> {
    let AtomicAction::FsWrite { path } = atom else {
        return None;
    };
    let dir = path.strip_suffix("/*")?;
    if dir.is_empty() {
        Some("/")
    } else {
        (dir == home.trim_end_matches('/')).then_some("~")
    }
}
