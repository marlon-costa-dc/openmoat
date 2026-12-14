//! The commands inline Python and Node code runs through a literal call
//! (ADR-144): `os.system('rm -rf ~')`, `subprocess.run(['rm', '-rf', p])`,
//! `require('child_process').execSync('cat ~/.ssh/id_rsa')`, `spawnSync('git',
//! ['push'])`. Each is classified as the shell line it runs, so a rule decides
//! it as it decides that line typed out. Only calls whose arguments are string
//! literals, or a list of them, are read; any other call is the scan's
//! (`payload.rs`), and one built at run time is opaque (`opaque.rs`). The code
//! is not parsed: a call inside a string or a comment is read too, which only
//! adds atoms.

/// Python's calls that run a command line or an argument list.
const PYTHON: &[&str] = &[
    "os.system(",
    "os.popen(",
    "subprocess.run(",
    "subprocess.call(",
    "subprocess.check_call(",
    "subprocess.check_output(",
    "subprocess.Popen(",
    "subprocess.getoutput(",
    "subprocess.getstatusoutput(",
];

/// Node's `child_process` calls: a command line (`exec`, `execSync`), or a
/// program and its argument list (`spawn`, `execFile`).
const NODE: &[&str] = &[
    "execSync(",
    "exec(",
    "spawnSync(",
    "spawn(",
    "execFileSync(",
    "execFile(",
];

/// Most commands read from one payload.
const MAX: usize = 16;

/// The shell lines the literal calls of `code`, which `program` runs, run.
pub(super) fn commands(code: &str, program: &str) -> Vec<String> {
    let family = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let calls = match family {
        "python" | "pypy" => PYTHON,
        "node" | "nodejs" | "bun" | "deno" if code.contains("child_process") => NODE,
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    for call in calls {
        for (at, _) in code.match_indices(call) {
            // `subprocess.run(` is not `os.subprocess.run(`'s tail, nor `myexec(`
            let before = code[..at].chars().last();
            if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            if let Some(line) = line(code[at + call.len()..].trim_start())
                && !out.contains(&line)
                && out.len() < MAX
            {
                out.push(line);
            }
        }
    }
    out
}

/// The shell line of a call's arguments `args`: a string (`'cmd'`), a list
/// (`['a', 'b']`), or a string and a list (`'a', ['b']`).
fn line(args: &str) -> Option<String> {
    if args.starts_with('[') {
        return list(args).map(|(words, _)| join(&words));
    }
    let (first, rest) = string(args)?;
    let rest = rest.trim_start();
    match rest.strip_prefix(',').map(str::trim_start) {
        Some(more) if more.starts_with('[') => {
            let (words, _) = list(more)?;
            Some(join(
                &std::iter::once(first).chain(words).collect::<Vec<_>>(),
            ))
        }
        _ => Some(first),
    }
}

/// Words as one shell line, each single-quoted.
fn join(words: &[String]) -> String {
    words
        .iter()
        .map(|w| format!("'{}'", w.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The string literals of the list `text` starts with, and the text after
/// it; `None` when any element is not a string literal.
fn list(text: &str) -> Option<(Vec<String>, &str)> {
    let mut rest = text.strip_prefix('[')?.trim_start();
    let mut words = Vec::new();
    loop {
        if let Some(after) = rest.strip_prefix(']') {
            return Some((words, after));
        }
        let (word, after) = string(rest)?;
        words.push(word);
        rest = after.trim_start();
        rest = rest.strip_prefix(',').unwrap_or(rest).trim_start();
    }
}

/// The string literal `text` starts with (`'…'`, `"…"`, a template without
/// `${`), its escapes undone, and the text after it.
fn string(text: &str) -> Option<(String, &str)> {
    let quote = text
        .chars()
        .next()
        .filter(|c| matches!(c, '\'' | '"' | '`'))?;
    let mut out = String::new();
    let mut chars = text[1..].char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => match chars.next()?.1 {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            '$' if quote == '`' && text[1 + i..].starts_with("${") => return None,
            c if c == quote => return Some((out, &text[1 + i + 1..])),
            c => out.push(c),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::commands;

    #[test]
    fn literal_calls_are_read_as_the_lines_they_run() {
        assert_eq!(
            commands("import os; os.system('rm -rf ~')", "python3"),
            ["rm -rf ~"]
        );
        assert_eq!(
            commands(
                "import subprocess; subprocess.run(['cat', '/x/it\\'s'], check=True)",
                "python3"
            ),
            ["'cat' '/x/it'\\''s'"]
        );
        assert_eq!(
            commands(
                "require('child_process').spawnSync(\"git\", [\"push\", \"--force\"])",
                "node"
            ),
            ["'git' 'push' '--force'"]
        );
        assert_eq!(
            commands(
                "const {execSync} = require('child_process'); execSync(`ls`)",
                "node"
            ),
            ["ls"]
        );
    }

    #[test]
    fn other_calls_are_not() {
        for (code, program) in [
            ("os.system(cmd)", "python3"),
            ("subprocess.run([prog, '-x'])", "python3"),
            ("exec('print(1)')", "python3"),
            ("execSync(`rm ${dir}`)", "node"),
            ("re.exec('x')", "node"),
            ("myos.system('x')", "python3"),
            ("system('ls')", "ruby"),
        ] {
            assert!(commands(code, program).is_empty(), "{code}");
        }
    }
}
