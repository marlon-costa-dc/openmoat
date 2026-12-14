//! The lockfile check at install (docs/POLICY.md §4.2.1, ADR-139) through the
//! real binary: the verdict Claude Code receives for `npm ci` in a git
//! repository whose `package-lock.json` holds a look-alike package, an install
//! script added since the last commit, or a hash swapped under the same version.

use std::fmt::Write as _;
use std::path::Path;

use crate::common::Sandbox;
use crate::hosts::dir_of;
use crate::push::{commit, repo};
use openmoat_hosts::Host;

/// A `package-lock.json` of `entries` packages and `extra` entries.
fn lock(entries: usize, extra: &str) -> String {
    let mut text = String::from("{\n  \"lockfileVersion\": 3,\n  \"packages\": {\n");
    for n in 0..entries {
        let _ = write!(
            text,
            "    \"node_modules/pkg-{n}\": {{\n      \"version\": \"1.{n}.0\",\n      \
             \"integrity\": \"sha512-{n:0>64}\"\n    }},\n"
        );
    }
    text.push_str(extra);
    text.push_str("    \"node_modules/last\": {\n      \"version\": \"1.0.0\"\n    }\n  }\n}\n");
    text
}

/// What the policy alone decides for `npm ci`: with no lockfile there is
/// nothing to check.
fn without_a_lockfile(sb: &Sandbox) -> String {
    let empty = sb.home.join("no-lockfile");
    std::fs::create_dir_all(&empty).unwrap();
    sb.guard_bash("s1", &empty, "npm ci").0
}

fn write(dir: &Path, text: &str) {
    std::fs::write(dir.join("package-lock.json"), text).unwrap();
}

#[test]
fn a_look_alike_in_a_committed_lockfile_holds_npm_ci() {
    let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
    let work = repo(&sb);
    let lodahs = "    \"node_modules/lodahs\": {\n      \"version\": \"4.17.21\"\n    },\n";
    commit(&work, "package-lock.json", &lock(5, lodahs), "lock");
    for command in ["npm ci", "cd . && npm install", "npm --prefix . ci"] {
        let (verdict, reason) = sb.guard_bash("s1", &work, command);
        assert_eq!(verdict, "ask", "{command}: {reason}");
        assert!(reason.contains("lockfile-install"), "{reason}");
        assert!(reason.contains("`lodahs`"), "{reason}");
    }
}

#[test]
fn a_clean_lockfile_keeps_the_verdict_and_new_scripts_or_hashes_do_not() {
    let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
    let work = repo(&sb);
    let script = "    \"node_modules/native-x\": {\n      \"version\": \"0.1.0\",\n      \
                  \"hasInstallScript\": true\n    },\n";
    let clean = lock(20, script);
    commit(&work, "package-lock.json", &clean, "lock");
    let (verdict, reason) = sb.guard_bash("s1", &work, "npm ci");
    assert_eq!(verdict, without_a_lockfile(&sb), "{reason}");
    assert!(!reason.contains("lockfile-install"), "{reason}");
    // a second install script written since the commit
    write(
        &work,
        &lock(
            20,
            &format!("{script}{}", script.replace("native-x", "native-y")),
        ),
    );
    let (verdict, reason) = sb.guard_bash("s1", &work, "npm ci");
    assert_eq!(verdict, "ask", "{reason}");
    assert!(reason.contains("install script for `native-y`"), "{reason}");
    // a hash swapped under the same version
    let swapped = clean.replacen(
        &format!("sha512-{:0>64}", 3),
        &format!("sha512-{:f>64}", 3),
        1,
    );
    write(&work, &swapped);
    let (verdict, reason) = sb.guard_bash("s1", &work, "npm ci");
    assert_eq!(verdict, "deny", "{reason}");
    assert!(reason.contains("diff-lock-integrity"), "{reason}");
}
