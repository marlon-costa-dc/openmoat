//! The file an install reads, checked whole and against its base (ADR-139).

use std::fmt::Write as _;

use crate::diffscan::{
    INSTALL_SCRIPT, LOCK_INTEGRITY, PACKAGE_NEAR_MISS, installed, requirement_includes,
};

/// A `package-lock.json` with `entries` packages (`pkg-<n>`), each with a
/// resolved URL and an integrity hash, as npm writes them.
pub(crate) fn npm_lock(entries: usize, extra: &str) -> String {
    let mut text = String::from(
        "{\n  \"name\": \"app\",\n  \"lockfileVersion\": 3,\n  \"requires\": true,\n  \"packages\": {\n",
    );
    for n in 0..entries {
        let _ = write!(
            text,
            "    \"node_modules/pkg-{n}\": {{\n      \"version\": \"1.{n}.0\",\n      \
             \"resolved\": \"https://registry.npmjs.org/pkg-{n}/-/pkg-{n}-1.{n}.0.tgz\",\n      \
             \"integrity\": \"sha512-{n:0>64}\",\n      \"dev\": true\n    }},\n"
        );
    }
    text.push_str(extra);
    text.push_str("    \"node_modules/last\": {\n      \"version\": \"1.0.0\"\n    }\n  }\n}\n");
    text
}

fn rules(hits: &[crate::diffscan::Hit]) -> Vec<&'static str> {
    hits.iter().map(|h| h.rule).collect()
}

/// No finding.
const NONE: [&str; 0] = [];

#[test]
fn a_clean_lockfile_has_no_finding_with_or_without_a_base() {
    let lock = npm_lock(300, "");
    assert_eq!(rules(&installed("package-lock.json", &lock, None)), NONE);
    assert_eq!(
        rules(&installed("package-lock.json", &lock, Some(&lock))),
        NONE
    );
    let cargo = include_str!("../../../../../Cargo.lock");
    assert_eq!(rules(&installed("Cargo.lock", cargo, None)), NONE);
}

#[test]
fn a_look_alike_is_found_even_when_the_base_holds_it() {
    let lock = npm_lock(
        20,
        "    \"node_modules/x/node_modules/lodahs\": {\n      \"version\": \"4.17.21\"\n    },\n",
    );
    for base in [None, Some(lock.as_str())] {
        let hits = installed("package-lock.json", &lock, base);
        assert_eq!(rules(&hits), [PACKAGE_NEAR_MISS], "{base:?}");
        assert!(hits[0].reason.contains("`lodahs`"), "{}", hits[0].reason);
    }
    let reqs = "flask==3.0\nreqeusts==2.31  # http\n";
    let hits = installed("/w/deps/prod.txt", reqs, None);
    assert_eq!(rules(&hits), [PACKAGE_NEAR_MISS]);
}

#[test]
fn an_install_script_counts_only_when_the_base_lacks_it() {
    let script = "    \"node_modules/esbuild-x\": {\n      \"version\": \"0.1.0\",\n      \
                  \"hasInstallScript\": true\n    },\n";
    let lock = npm_lock(20, script);
    let hits = installed("package-lock.json", &lock, None);
    assert_eq!(rules(&hits), [INSTALL_SCRIPT]);
    assert!(hits[0].reason.contains("`esbuild-x`"), "{}", hits[0].reason);
    // committed with it: nothing new
    assert_eq!(
        rules(&installed("package-lock.json", &lock, Some(&lock))),
        NONE
    );
    // added since the commit
    let hits = installed("package-lock.json", &lock, Some(&npm_lock(20, "")));
    assert_eq!(rules(&hits), [INSTALL_SCRIPT]);
}

#[test]
fn a_hash_changed_since_the_base_under_the_same_version_is_found() {
    let base = npm_lock(50, "");
    let swapped = base.replacen(
        &format!("sha512-{:0>64}", 7),
        &format!("sha512-{:f>64}", 7),
        1,
    );
    assert_ne!(base, swapped);
    let hits = installed("package-lock.json", &swapped, Some(&base));
    assert_eq!(rules(&hits), [LOCK_INTEGRITY]);
    // an upgrade moves the version with the hash
    let upgraded = swapped.replacen("\"1.7.0\"", "\"1.7.1\"", 1);
    assert_eq!(
        rules(&installed("package-lock.json", &upgraded, Some(&base))),
        NONE
    );
    // CRLF line endings read the same
    let crlf = |t: &str| t.replace('\n', "\r\n");
    let hits = installed("package-lock.json", &crlf(&swapped), Some(&crlf(&base)));
    assert_eq!(rules(&hits), [LOCK_INTEGRITY]);
}

#[test]
fn go_sum_hashes_are_compared_with_the_base() {
    let base = "example.com/mod v1.2.3 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\
                example.com/mod v1.2.3/go.mod h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n";
    let changed = base.replacen("h1:AAAA", "h1:CCCC", 1);
    assert_eq!(
        rules(&installed("go.sum", &changed, Some(base))),
        [LOCK_INTEGRITY]
    );
    assert_eq!(rules(&installed("go.sum", base, Some(base))), NONE);
}

#[test]
fn requirement_files_name_the_files_they_include() {
    let text = "-r base.txt\n--requirement=dev.txt\n-c constraints.txt\n--require-hashes\nflask\n";
    assert_eq!(requirement_includes(text), ["base.txt", "dev.txt"]);
}
