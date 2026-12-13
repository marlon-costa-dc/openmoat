//! Wrappers that run the rest of their arguments as a command (`sudo`, `env`,
//! `xargs`, `timeout`, `nice`, …).
//!
//! `env -S 'cmd args'` (`--split-string`) splits its value into words itself,
//! options included, and runs them with the words after it, so the value is
//! classified as the start of an `env` command line. `xargs` adds the words of
//! input the command line shows to the command it runs (`xargs.rs`). The
//! launchers of `launchers.rs` (`taskset`, `unshare`, `systemd-run`, …) are
//! read the same way. `at` and `batch` run the text on their stdin later, as a
//! shell would run it now, and read `-f FILE` instead. `rtk` (`rtk.rs`) and
//! `direnv exec` (`direnv.rs`) have rules of their own.

mod direnv;
mod launchers;
mod rtk;
mod xargs;

use super::super::options;
use super::super::tables::{
    WRAPPER_OPTIONS_WITH_VALUE, WRAPPER_SUBCOMMANDS, WRAPPERS, WRAPPERS_WITH_VALUE,
};
use super::super::tokens::assignment_name;
use super::super::{ClassifyError, ShellContext, Sink};
use super::piped::Piped;
use super::{SimpleCommand, classify_into, classify_with_tail, classify_wrapped};
use crate::lexer::{Token, Word};

/// Classify what the wrapper `program` runs; `None` when it is no wrapper or
/// runs nothing.
pub(super) fn classify(
    cmd: &SimpleCommand,
    argv: &[String],
    program: &str,
    ctx: &ShellContext<'_>,
    sink: &mut Sink,
    depth: u8,
) -> Option<Result<(), ClassifyError>> {
    let source = cmd.words_of_last(argv.len());
    if program != "env"
        || !source
            .iter()
            .any(|word| word.text.starts_with('~') && !word.literal_tilde())
    {
        return classify_env(cmd, argv, program, ctx, sink, depth);
    }
    // The outer shell expands argv before env changes its child's directory
    // or splits -S. This also fixes ~+ before a nested env sees the new cwd.
    let mut result = None;
    for dir in ctx.cwd {
        let words = match expand_tildes(&source, ctx.home, dir.as_deref()) {
            Ok(words) => words,
            Err(error) => return Some(Err(error)),
        };
        let expanded = SimpleCommand {
            words,
            outer_words: Vec::new(),
            ..cmd.clone()
        };
        let argv: Vec<String> = expanded
            .words
            .iter()
            .map(|word| word.text.clone())
            .collect();
        let dirs = [dir.clone()];
        let here = ShellContext { cwd: &dirs, ..*ctx };
        if let Some(classified) = classify_env(&expanded, &argv, program, &here, sink, depth) {
            if classified.is_err() {
                return Some(classified);
            }
            result = Some(Ok(()));
        }
    }
    result
}

/// The tilde prefix is quoted expansion output; the untouched suffix keeps
/// its original substitution and glob spans. No shell expansion runs twice.
fn expand_tildes(
    source: &[Word],
    home: &str,
    cwd: Option<&str>,
) -> Result<Vec<Word>, ClassifyError> {
    source
        .iter()
        .map(|word| {
            if !word.text.starts_with('~') || word.literal_tilde() {
                return Ok(word.clone());
            }
            let text = crate::paths::expand_tilde(&word.text, home, cwd)
                .ok_or_else(|| ClassifyError::UnknownValue(word.text.clone()))?;
            if text == word.text {
                return Ok(word.clone());
            }
            let end = word.text.find('/').unwrap_or(word.text.len());
            let prefix = text.len() - (word.text.len() - end);
            let mut expanded = launchers::suffix(word, end);
            for span in expanded.literal.iter_mut().chain(&mut expanded.unquoted) {
                span.start += prefix;
                span.end += prefix;
            }
            expanded.literal.push(0..prefix);
            expanded.text = text;
            Ok(expanded)
        })
        .collect()
}

/// [`classify`] once the outer shell's tilde expansion is done.
fn classify_env(
    cmd: &SimpleCommand,
    argv: &[String],
    program: &str,
    ctx: &ShellContext<'_>,
    sink: &mut Sink,
    depth: u8,
) -> Option<Result<(), ClassifyError>> {
    let source = cmd.words_of_last(argv.len());
    let env = (program == "env").then(|| environment(argv, &source));
    if let Some((line, start)) = env.as_ref().and_then(|env| env.split.as_ref()) {
        return Some(classify_with_tail(
            line,
            Some(&source[*start..]),
            env.as_ref().and_then(|env| env.directory.as_ref()),
            ctx,
            sink,
            depth + 1,
        ));
    }
    // `env -C DIR cmd`: only the command env runs is in `DIR`, resolved
    // against the directory env itself starts in
    let Some((dir, start)) = env.and_then(|env| Some((env.directory?, env.start))) else {
        return classify_here(cmd, argv, program, ctx, sink, depth);
    };
    let dir = match child_dir(&dir, ctx, sink) {
        Ok(dir) => dir,
        Err(error) => {
            // the program env runs is found in a directory only the running
            // shell knows, so no pin can be checked against it
            if let Some(word) = source.get(start) {
                super::super::programs::note_found_at_run_time(word, sink);
            }
            return Some(Err(error));
        }
    };
    // its relative operands name files in `DIR`, even under `find -execdir`
    let cwd = [Some(dir.clone())];
    let here = ShellContext { cwd: &cwd, ..*ctx };
    let outer = sink.in_dir(Some(dir));
    let unknown = std::mem::replace(&mut sink.site.unknown_dir, false);
    let done = classify_here(cmd, argv, program, &here, sink, depth);
    sink.site.unknown_dir = unknown;
    sink.in_dir(outer);
    done
}

/// The one directory `word` names from where env starts; an error when it is
/// not known as written (`env -C "$TARGET"`). env's chdir takes `-`, `-P`,
/// `--` and `+name` as pathnames, and a quoted `~` literally.
fn child_dir(word: &Word, ctx: &ShellContext<'_>, sink: &Sink) -> Result<String, ClassifyError> {
    let unknown = || ClassifyError::UnknownValue(word.text.clone());
    if !word.substitutions.is_empty() || word.text.contains(['$', '`', '*', '?', '[']) {
        return Err(unknown());
    }
    let target = if word.literal_tilde() {
        format!("./{}", word.text)
    } else {
        word.text.clone()
    };
    // a wrapper already running env in a directory of its own
    let start = sink.child_dir().map(|dir| [Some(dir.to_owned())]);
    let here = match &start {
        Some(cwd) => ShellContext { cwd, ..*ctx },
        None => *ctx,
    };
    match here.paths(&target)?.as_slice() {
        [one] => Ok(one.clone()),
        _ => Err(unknown()),
    }
}

/// [`classify`] in the directory the wrapper runs its command in.
fn classify_here(
    cmd: &SimpleCommand,
    argv: &[String],
    program: &str,
    ctx: &ShellContext<'_>,
    sink: &mut Sink,
    depth: u8,
) -> Option<Result<(), ClassifyError>> {
    // `argv` as written, so each command it runs keeps its words' quoting
    let source = cmd.words_of_last(argv.len());
    if matches!(program, "at" | "batch") {
        return Some(later(cmd, argv, ctx, sink, depth));
    }
    if program == "rtk" {
        let run = rtk::command(argv)?;
        // a word made up here (`cat`, `-c`) has no source
        let outer: Vec<Word> = run
            .from
            .iter()
            .map(|from| from.map_or_else(Word::default, |i| source[i].clone()))
            .collect();
        return Some(classify_wrapped(&run.words, &outer, ctx, sink, depth));
    }
    let inner = wrapped_command(argv, program);
    let start = inner.map(|inner| argv.len() - inner.len());
    let mut more = launchers::runs(argv, &source, program, start);
    let direnv_dir = (program == "direnv").then(|| direnv::dir(argv)).flatten();
    if program == "direnv"
        && let Some(file) = direnv::file_command(argv)
    {
        more.push(source[argv.len() - file.len()..].to_vec());
    }
    if inner.is_none() && more.is_empty() {
        return None;
    }
    let mut classify = || {
        // direnv reads the directory's `.envrc` before the command runs
        if let Some(dir) = direnv_dir {
            sink.read(ctx, dir)?;
        }
        // a launcher's own options are checked as any other program's are
        if launchers::is_launcher(program) {
            options::classify(argv, &[], program, ctx, sink, depth)?;
        }
        for run in &more {
            let inner: Vec<String> = run.iter().map(|word| word.text.clone()).collect();
            classify_wrapped(&inner, run, ctx, sink, depth)?;
        }
        let Some(inner) = inner else {
            return Ok(());
        };
        // `inner` is the tail of the command's words: their quoting and
        // substitutions still hold (`env "$CMD"`, `env sh -c "$(curl URL)"`)
        let outer = cmd.words_of_last(inner.len());
        if program == "xargs" {
            // each run starts with `inner`'s words, so their substitutions
            // line up (`echo x | xargs sh -c "$(curl URL)"`)
            for run in xargs::runs(cmd, argv, inner)? {
                classify_wrapped(&run, &outer, ctx, sink, depth)?;
            }
        }
        classify_wrapped(inner, &outer, ctx, sink, depth)
    };
    Some(classify())
}

/// `echo cmd | at now`, `at now <<< cmd`, `at -f FILE now`: the job is the
/// text on stdin, classified as a command line, or the file it is read from.
fn later(
    cmd: &SimpleCommand,
    argv: &[String],
    ctx: &ShellContext<'_>,
    sink: &mut Sink,
    depth: u8,
) -> Result<(), ClassifyError> {
    let piped = cmd.piped.iter().filter_map(Piped::text);
    for text in cmd.stdin_texts().chain(piped) {
        classify_into(text, ctx, sink, depth + 1)?;
    }
    let mut words = argv[1..].iter();
    while let Some(arg) = words.next() {
        if arg == "--" {
            break;
        }
        if let Some(cluster) = arg.strip_prefix('-')
            && let Some(at) = cluster.find('f')
        {
            let attached = &cluster[at + 1..];
            let file = if attached.is_empty() {
                words.next().map(String::as_str)
            } else {
                Some(attached)
            };
            if let Some(file) = file {
                sink.read(ctx, file)?;
            }
        }
    }
    options::classify(argv, &[], "at", ctx, sink, depth)
}

/// What env's options say: the command line `-S STRING` makes of it, with the
/// index in `argv` of the first word after the string; the directory of the
/// last `-C`; and the index of the command it runs.
struct Environment {
    split: Option<(String, usize)>,
    directory: Option<Word>,
    start: usize,
}

fn environment(argv: &[String], words: &[Word]) -> Environment {
    let mut i = 1;
    let mut split = None;
    let mut directory = None;
    while let Some(arg) = argv.get(i) {
        let at = i;
        i += 1;
        if arg == "-" {
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, attached) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            // getopt takes any unambiguous prefix (`--split`, `--chdir`)
            let is = |option: &str| !name.is_empty() && option.starts_with(name);
            if name.is_empty() {
                break;
            }
            if is("split-string") {
                split = env_value(argv, words, at, &mut i, attached).map(|word| word.text);
                break;
            }
            if is("unset") || is("chdir") || is("argv0") {
                let value = env_value(argv, words, at, &mut i, attached);
                if is("chdir") {
                    directory = value;
                }
            }
            continue;
        }
        let Some(cluster) = arg.strip_prefix('-').filter(|c| !c.is_empty()) else {
            i = at;
            break;
        };
        if let Some((pos, c)) = cluster
            .char_indices()
            .find(|(_, c)| matches!(c, 'S' | 'u' | 'C' | 'P' | 'a'))
        {
            let rest = &cluster[pos + c.len_utf8()..];
            let attached = (!rest.is_empty()).then_some(rest);
            let value = env_value(argv, words, at, &mut i, attached);
            match c {
                'S' => split = value.map(|word| word.text),
                'C' => directory = value,
                _ => {}
            }
        }
        if split.is_some() {
            break;
        }
    }
    let start = i.min(argv.len());
    let split = split.map(|value| {
        // env applies the last -C only after reading every option, those in
        // the string included: an earlier -C joins that same reading
        let prefix = directory.as_ref().map_or_else(
            || "env".to_owned(),
            |word| format!("env -C {}", quote(&word.text)),
        );
        let rest = argv[start..].iter().map(|word| quote(word));
        let line = std::iter::once(format!("{prefix} {value}"))
            .chain(rest)
            .collect::<Vec<_>>()
            .join(" ");
        (line, start)
    });
    while argv
        .get(i)
        .is_some_and(|word| assignment_name(word).is_some())
    {
        i += 1;
    }
    Environment {
        split,
        directory,
        start: i.min(argv.len()),
    }
}

/// The value of one env option, with its source word's spans; an attached
/// value drops only the option before it, as launchers do.
fn env_value(
    argv: &[String],
    words: &[Word],
    at: usize,
    next: &mut usize,
    attached: Option<&str>,
) -> Option<Word> {
    let (at, start) = if let Some(value) = attached {
        (at, argv.get(at)?.len() - value.len())
    } else {
        let at = *next;
        *next += 1;
        (at, 0)
    };
    let text = argv.get(at)?;
    let word = words.get(at).cloned().unwrap_or_else(|| Word {
        text: text.clone(),
        ..Word::default()
    });
    Some(launchers::suffix(&word, start))
}

/// `word` in single quotes, so the shell reads it back as written.
fn quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// For `sudo -u x cmd …`, `env A=1 cmd …`, `xargs -0 cmd …`, `timeout 5 cmd …`
/// return the wrapped argv.
pub(crate) fn wrapped_command<'a>(argv: &'a [String], program: &str) -> Option<&'a [String]> {
    if program == "direnv" {
        return direnv::command(argv);
    }
    if let Some((_, subcommands)) = WRAPPER_SUBCOMMANDS
        .iter()
        .find(|(name, _)| *name == program)
    {
        if !subcommands.contains(&argv.get(1)?.as_str()) {
            return None;
        }
        let mut i = 2;
        while let Some(arg) = argv.get(i) {
            if arg == "--" {
                i += 1;
                break;
            }
            if !arg.starts_with('-') {
                break;
            }
            i += 1;
        }
        return argv.get(i..).filter(|rest| !rest.is_empty());
    }
    let launcher = launchers::options(program);
    let wrapper = WRAPPERS.contains(&program) || launcher.is_some();
    if !wrapper || options::only_describes(argv, program) {
        return None;
    }
    // without `-u`, runuser's first operand is a user, as in `su`
    if program == "runuser" && !argv.iter().any(|a| a == "-u" || a.starts_with("--user")) {
        return None;
    }
    if program == "env" {
        let start = environment(argv, &[]).start;
        return argv.get(start..).filter(|rest| !rest.is_empty());
    }
    let options_with_value = WRAPPER_OPTIONS_WITH_VALUE
        .iter()
        .find(|(name, _)| *name == program)
        .map(|(_, opts)| *opts)
        .or(launcher)
        .unwrap_or_default();
    let mut i = 1;
    let mut value_pending =
        WRAPPERS_WITH_VALUE.contains(&program) || launchers::takes_value(program);
    while let Some(arg) = argv.get(i) {
        if arg == "--" {
            i += 1;
            break;
        }
        if options_with_value.contains(&arg.as_str()) {
            i += 2;
            continue;
        }
        let is_env_assignment = program == "env" && assignment_name(arg).is_some();
        if arg.starts_with('-') || is_env_assignment {
            i += 1;
            continue;
        }
        if value_pending {
            value_pending = false;
            i += 1;
            continue;
        }
        break;
    }
    argv.get(i..).filter(|rest| !rest.is_empty())
}

/// The words of the line `env -S` runs, as env reads them: env splits the
/// string without expanding a tilde in it, while the `-C` directory before
/// it (`env -C ~/.ssh -S …`) and the words after it keep their source form.
pub(super) fn restore_env_words(tokens: &mut [Token], tail: &[Word], directory: Option<&Word>) {
    for token in &mut *tokens {
        if let Token::Word(word) = token {
            word.literal.extend(
                word.text
                    .char_indices()
                    .filter(|(_, c)| *c == '~')
                    .map(|(at, _)| at..at + 1),
            );
        }
    }
    if let (Some(source), Some(Token::Word(word))) = (directory, tokens.get_mut(2))
        && word.text == source.text
    {
        *word = source.clone();
    }
    for (token, source) in tokens.iter_mut().rev().zip(tail.iter().rev()) {
        if let Token::Word(word) = token
            && word.text == source.text
        {
            *word = source.clone();
        }
    }
}
