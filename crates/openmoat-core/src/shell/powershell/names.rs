//! Names and words whose meaning in PowerShell the reader does not know, so a
//! statement that uses one is not read (ADR-144): reading it as the POSIX
//! command of the same name could decide it more loosely than it runs.

/// PowerShell's own aliases and functions outside the cmdlet table
/// (`cmdlets.rs`), in Windows PowerShell 5.1 and PowerShell 7: the shell runs
/// its cmdlet, not a program of that name. `r` runs an earlier command again,
/// `mount` maps a drive, `sp` writes the registry, `kill` stops a process, and
/// `sc` is `Set-Content` in 5.1 but the service manager `sc.exe` in 7.
const OWN: &[&str] = &[
    "%", "?", "asnp", "cd..", "cd\\", "clc", "clhy", "cli", "clp", "clv", "cnsn", "cpp", "cvpa",
    "dbp", "dnsn", "ebp", "epal", "epcsv", "epsn", "etsn", "exsn", "fc", "fhx", "foreach", "gal",
    "gbp", "gcb", "gcs", "gdr", "ghy", "gin", "gjb", "gm", "gmo", "gps", "gpv", "gsn", "gsnp",
    "gsv", "gtz", "gu", "gv", "gwmi", "h", "help", "history", "icm", "ihy", "ii", "ipal", "ipcsv",
    "ipsn", "ise", "iwmi", "kill", "lp", "man", "more", "mount", "mp", "nal", "ndr", "nmo",
    "npssc", "nsn", "nv", "ogv", "oh", "oss", "pause", "prompt", "ps", "r", "rbp", "rcjb", "rcsn",
    "rdr", "rjb", "rmo", "rnp", "rp", "rsn", "rsnp", "rujb", "rv", "rwmi", "sajb", "sal", "sasv",
    "sbp", "sc", "scb", "set", "shcm", "si", "sp", "spjb", "spps", "spsv", "stz", "sujb", "sv",
    "swmi", "tee", "trcm", "where", "wjb",
];

/// Windows programs that share a POSIX tool's name and do something else:
/// `expand` unpacks a cabinet into any folder, `replace` overwrites files,
/// `convert` and `format` change a disk, `timeout` only waits.
const WINDOWS: &[&str] = &[
    "attrib", "comp", "convert", "date", "expand", "find", "format", "label", "mode", "print",
    "replace", "subst", "time", "timeout", "tree",
];

/// PowerShell's approved verbs: a `Verb-Noun` name with one of them is a
/// cmdlet or a function, which the reader knows only from its table.
const VERBS: &[&str] = &[
    "add",
    "approve",
    "assert",
    "backup",
    "block",
    "build",
    "checkpoint",
    "clear",
    "close",
    "compare",
    "complete",
    "compress",
    "confirm",
    "connect",
    "convert",
    "convertfrom",
    "convertto",
    "copy",
    "debug",
    "deny",
    "deploy",
    "disable",
    "disconnect",
    "dismount",
    "edit",
    "enable",
    "enter",
    "exit",
    "expand",
    "export",
    "find",
    "foreach",
    "format",
    "get",
    "grant",
    "group",
    "hide",
    "import",
    "initialize",
    "install",
    "invoke",
    "join",
    "limit",
    "lock",
    "measure",
    "merge",
    "mount",
    "move",
    "new",
    "open",
    "optimize",
    "out",
    "ping",
    "pop",
    "protect",
    "publish",
    "push",
    "read",
    "receive",
    "redo",
    "register",
    "remove",
    "rename",
    "repair",
    "request",
    "reset",
    "resize",
    "resolve",
    "restart",
    "restore",
    "resume",
    "revoke",
    "save",
    "search",
    "select",
    "send",
    "set",
    "show",
    "skip",
    "sort",
    "split",
    "start",
    "step",
    "stop",
    "submit",
    "suspend",
    "switch",
    "sync",
    "tee",
    "test",
    "trace",
    "unblock",
    "undo",
    "uninstall",
    "unlock",
    "unprotect",
    "unpublish",
    "unregister",
    "update",
    "use",
    "wait",
    "watch",
    "where",
    "write",
];

/// Whether PowerShell may run `program` (a name the cmdlet table does not
/// hold) as something other than the external program the POSIX rules know
/// by that name: one of its own aliases or functions, a `Verb-Noun` cmdlet,
/// a drive (`D:`), or a Windows program that differs from its POSIX namesake.
pub(super) fn not_external(program: &str) -> bool {
    let lower = program.to_ascii_lowercase();
    let name = lower.strip_suffix(".exe").unwrap_or(&lower);
    if lower.contains(['/', '\\']) {
        return false;
    }
    let verb_noun = lower
        .split_once('-')
        .is_some_and(|(verb, noun)| VERBS.contains(&verb) && !noun.is_empty());
    let drive = lower.len() == 2 && lower.ends_with(':');
    // `sort.exe` is the program; `sort` is the alias
    let own = OWN.contains(&lower.as_str());
    own || verb_noun || drive || WINDOWS.contains(&name)
}

/// Whether `text`, a cmdlet's literal operand, names a path of a provider
/// other than the file system (`Env:PATH`, `HKCU:\Software\…`, `Function:x`,
/// `Cert:`), which a cmdlet reads or changes as it does a file, or a UNC
/// path (`\\host\share`), which reaches another machine.
pub(super) fn not_a_file(text: &str) -> bool {
    if text.starts_with("\\\\") || text.starts_with("//") {
        return true;
    }
    let Some((drive, rest)) = text.split_once(':') else {
        return false;
    };
    drive.len() >= 2
        && drive.starts_with(|c: char| c.is_ascii_alphabetic())
        && drive
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !rest.starts_with("//")
}

/// Whether `text`, any literal word, is a UNC path or `--%`, after which
/// PowerShell passes the rest of the line to the program as written.
pub(super) fn unread_word(text: &str) -> bool {
    text == "--%" || text.starts_with("\\\\")
}
