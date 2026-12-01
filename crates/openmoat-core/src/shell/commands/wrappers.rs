//! Wrappers that run the rest of their arguments as a command (`sudo`, `env`,
//! `xargs`, `timeout`, `nice`, …).
//!
//! `env -S 'cmd args'` (`--split-string`) splits its value into words itself,
//! options included, and runs them with the words after it, so the value is
//! classified as the start of an `env` command line. `xargs` adds the words of
//! input the command line shows to the command it runs (`xargs.rs`). The
//! launchers of `launchers.rs` (`taskset`, `unshare`, `systemd-run`, …) are
//! read the same way. `at` and `batch` run the text on their stdin later, as a
//! shell would run it now, and read `-f FILE` instead.

mod launchers;
mod xargs;

use super::super::options;
use super::super::tables::{
    WRAPPER_OPTIONS_WITH_VALUE, WRAPPER_SUBCOMMANDS, WRAPPER_SUBCOMMANDS_WITH_VALUE, WRAPPERS,
    WRAPPERS_WITH_VALUE,
};
use super::super::tokens::assignment_name;
use super::super::{ClassifyError, ShellContext, Sink};
use super::piped::Piped;
use super::{SimpleCommand, classify_into, classify_with_tail, classify_wrapped};
use crate::lexer::Word;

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
        return classify_inner(cmd, argv, program, ctx, sink, depth);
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
        if let Some(classified) = classify_inner(&expanded, &argv, program, &here, sink, depth) {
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

fn classify_inner(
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
    if matches!(program, "at" | "batch") {
        return Some(later(cmd, argv, ctx, sink, depth));
    }
    let mut dirs = Vec::new();
    let here = match env.as_ref().and_then(|env| env.directory.as_ref()) {
        Some(word) => {
            let moved = super::super::cwd::directory(word, ctx, true);
            if let Err(error) = super::super::cwd::merge(&mut dirs, moved) {
                return Some(Err(error));
            }
            ShellContext { cwd: &dirs, ..*ctx }
        }
        None => *ctx,
    };
    let inner = wrapped_command(argv, program);
    let start = inner.map(|inner| argv.len() - inner.len());
    let more = launchers::runs(argv, &source, program, start);
    if inner.is_none() && more.is_empty() {
        return None;
    }
    let mut classify = || {
        // a launcher's own options are checked as any other program's are
        if launchers::is_launcher(program) {
            options::classify(argv, &[], program, ctx, sink, depth)?;
        }
        for run in &more {
            let inner: Vec<String> = run.iter().map(|word| word.text.clone()).collect();
            classify_wrapped(&inner, run, &here, sink, depth)?;
        }
        let Some(inner) = inner else {
            return Ok(());
        };
        // `inner` is the tail of the command's words: their substitutions
        // still feed a shell the wrapper runs (`env sh -c "$(curl URL)"`)
        let outer = cmd.words_of_last(inner.len());
        if program == "xargs" {
            // each run starts with `inner`'s words, so their substitutions
            // line up (`echo x | xargs sh -c "$(curl URL)"`)
            for run in xargs::runs(cmd, argv, inner)? {
                classify_wrapped(&run, &outer, &here, sink, depth)?;
            }
        }
        classify_wrapped(inner, &outer, &here, sink, depth)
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

/// The options already read for `env -S` also identify its child directory and
/// the start of its argv. Directory resolution remains in `cwd`.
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
            // getopt takes any unambiguous prefix (`--split`, `--chdir`).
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
        for (pos, c) in cluster.char_indices() {
            if matches!(c, 'S' | 'u' | 'C' | 'P' | 'a') {
                let rest = &cluster[pos + c.len_utf8()..];
                let attached = (!rest.is_empty()).then_some(rest);
                let value = env_value(argv, words, at, &mut i, attached);
                match c {
                    'S' => split = value.map(|word| word.text),
                    'C' => directory = value,
                    _ => {}
                }
                break;
            }
        }
        if split.is_some() {
            break;
        }
    }
    let start = i.min(argv.len());
    let split = split.map(|value| {
        // env applies the last -C only after parsing every option, including
        // those supplied by -S. Keep an earlier -C in that same parse; do not
        // change cwd before a later relative -C overrides it.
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

/// The value of one existing env option, with its source word's spans. An
/// attached value removes only the option prefix, just as launchers do.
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
    if let Some((_, subcommands)) = WRAPPER_SUBCOMMANDS_WITH_VALUE
        .iter()
        .find(|(name, _)| *name == program)
    {
        if !subcommands.contains(&argv.get(1)?.as_str()) {
            return None;
        }
        let mut i = 2;
        let mut value_pending = true;
        while let Some(arg) = argv.get(i) {
            if arg == "--" {
                i += 1;
                break;
            }
            if arg.starts_with('-') {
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
        return argv.get(i..).filter(|rest| !rest.is_empty());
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
    if program == "rtk"
        && matches!(
            argv.get(i).map(String::as_str),
            Some("proxy" | "err" | "summary" | "test")
        )
        && argv.get(i + 1).is_some()
    {
        i += 1;
    }
    argv.get(i..).filter(|rest| !rest.is_empty())
}
