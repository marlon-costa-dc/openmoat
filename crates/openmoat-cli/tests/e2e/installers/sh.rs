//! `scripts/install.sh`, with `curl` and `gh` replaced by fakes on `PATH`.

use super::*;
use std::os::unix::fs::PermissionsExt as _;

fn executable(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// `curl -o FILE URL`: serves the rig's archive for any `.tar.xz` URL and its
/// `.sha256` for any `.sha256` URL, and records each URL.
const CURL: &str = r#"#!/bin/sh
out=; url=
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out=$2; shift 2 ;;
        *) url=$1; shift ;;
    esac
done
printf '%s\n' "$url" >>"$FAKE_FETCH_LOG"
case "$url" in
    *.sha256) cp "$FAKE_RELEASE/$FAKE_ARCHIVE.sha256" "$out" ;;
    *.tar.xz) cp "$FAKE_RELEASE/$FAKE_ARCHIVE" "$out" ;;
    *) exit 22 ;;
esac
"#;

/// `gh`: `auth status` answers `$FAKE_GH_AUTH`; `attestation verify FILE`
/// passes only when FILE's SHA-256 is the one the release workflow attested.
const GH: &str = r#"#!/bin/sh
printf '%s GH_HOST=%s\n' "$*" "${GH_HOST:-}" >>"$FAKE_GH_LOG"
case "$1 $2" in
    "auth status") exit "$FAKE_GH_AUTH" ;;
    "attestation verify")
        for arg in "$@"; do
            if [ "$arg" = --help ]; then
                echo "      --signer-workflow string   Enforce that the workflow that signed the attestation matches"
                exit 0
            fi
        done
        if command -v sha256sum >/dev/null 2>&1; then
            got=$(sha256sum "$3" | cut -d ' ' -f 1)
        else
            got=$(shasum -a 256 "$3" | cut -d ' ' -f 1)
        fi
        if [ "$got" = "$FAKE_GH_ATTESTED" ]; then
            echo "Loaded 1 attestation from GitHub API"
            exit 0
        fi
        echo "Error: no attestation for sha256:$got" >&2
        exit 1
        ;;
esac
exit 2
"#;

/// A release archive holding `openmoat` and `moat` that print `version`.
fn archive(rig: &Rig, version: &str) {
    let stage = rig.dir.path().join(format!("stage-{version}"));
    let inner = stage.join("openmoat-test");
    fs::create_dir_all(&inner).unwrap();
    for name in ["openmoat", "moat"] {
        executable(
            &inner.join(name),
            &format!("#!/bin/sh\necho 'openmoat {version} (OpenMoat)'\n"),
        );
    }
    let status = Command::new("tar")
        .arg("-cJf")
        .arg(rig.served())
        .arg("-C")
        .arg(&stage)
        .arg("openmoat-test")
        .status()
        .unwrap();
    assert!(status.success(), "tar -cJf");
}

/// A release of `openmoat 9.9.9` whose archive the release workflow attested.
fn rig(gh: Gh) -> Rig {
    let rig = Rig {
        dir: tempfile::tempdir().unwrap(),
        archive: "openmoat-test.tar.xz",
    };
    fs::create_dir_all(rig.bin()).unwrap();
    fs::create_dir_all(rig.release()).unwrap();
    fs::create_dir_all(rig.dir.path().join("home")).unwrap();
    executable(&rig.bin().join("curl"), CURL);
    if !matches!(gh, Gh::Missing) {
        executable(&rig.bin().join("gh"), GH);
    }
    archive(&rig, "9.9.9");
    rig.write_checksum();
    rig
}

fn install(rig: &Rig, gh: Gh, attested: &str, extra_env: &[(&str, &str)]) -> Output {
    install_with(rig, gh, attested, &[], extra_env)
}

fn install_with(
    rig: &Rig,
    gh: Gh,
    attested: &str,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Output {
    let mut path = vec![rig.bin()];
    path.extend(path_without_gh(rig.dir.path()));
    let mut cmd = Command::new("/bin/sh");
    // `--no-init --no-modify-path`: the script asks nothing, even when the
    // test runs at a terminal.
    cmd.arg(script("install.sh"))
        .args(["--no-init", "--no-modify-path"])
        .args(args)
        .env_clear()
        .env("PATH", std::env::join_paths(path).unwrap())
        .env("HOME", rig.dir.path().join("home"))
        .env("SHELL", "/bin/sh")
        .env("TMPDIR", rig.dir.path())
        .env("CARGO_HOME", rig.cargo_home())
        .env("FAKE_RELEASE", rig.release())
        .env("FAKE_ARCHIVE", rig.archive)
        .env("FAKE_FETCH_LOG", rig.fetch_log())
        .env("FAKE_GH_LOG", rig.gh_log())
        .env("FAKE_GH_ATTESTED", attested)
        .env("FAKE_GH_AUTH", gh.auth_status())
        .envs(extra_env.iter().copied())
        .stdin(Stdio::null());
    cmd.output().unwrap()
}

#[test]
fn attestation_verifies_then_installs() {
    let rig = rig(Gh::SignedIn);
    let attested = sha256_hex(&rig.served());
    let out = install(&rig, Gh::SignedIn, &attested, &[]);
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}{}", text(&out.stderr));
    assert!(stdout.contains("Checked: SHA-256"), "{stdout}");
    assert!(
        stdout.contains(&format!("Checked: build attestation, signed by {SIGNER}")),
        "{stdout}"
    );
    rig.assert_verified_as_release();
    let installed = rig.cargo_home().join("bin/openmoat");
    assert!(installed.is_file() && rig.cargo_home().join("bin/moat").is_file());
    assert!(stdout.contains("Installed: openmoat 9.9.9"), "{stdout}");
}

#[test]
fn failed_attestation_installs_nothing() {
    let rig = rig(Gh::SignedIn);
    let out = install(&rig, Gh::SignedIn, &"0".repeat(64), &[]);
    let stderr = text(&out.stderr);
    assert!(!out.status.success());
    assert!(
        stderr.contains("has no valid build attestation")
            && stderr.contains("nothing was installed"),
        "{stderr}"
    );
    // gh's own reason is shown.
    assert!(
        stderr.contains("Error: no attestation for sha256:"),
        "{stderr}"
    );
    rig.assert_verified_as_release();
    rig.assert_nothing_installed();
}

/// A release whose archive and `.sha256` were both replaced: the checksum
/// matches, and only the attestation, bound to the archive the release
/// workflow built, catches it.
#[test]
fn replaced_archive_with_matching_checksum_is_caught_by_the_attestation() {
    let rig = rig(Gh::SignedIn);
    let attested = sha256_hex(&rig.served());
    archive(&rig, "6.6.6");
    rig.write_checksum();
    assert_ne!(sha256_hex(&rig.served()), attested);
    let out = install(&rig, Gh::SignedIn, &attested, &[]);
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "{stdout}");
    assert!(
        stdout.contains("Checked: SHA-256"),
        "the checksum passes: {stdout}"
    );
    assert!(
        stderr.contains("has no valid build attestation"),
        "{stderr}"
    );
    rig.assert_nothing_installed();
}

#[test]
fn without_gh_only_the_checksum_is_checked_and_says_so() {
    let rig = rig(Gh::Missing);
    let out = install(&rig, Gh::Missing, "", &[]);
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}{}", text(&out.stderr));
    assert!(stdout.contains("Checked: SHA-256"), "{stdout}");
    assert!(
        stdout.contains(
            "Not checked: the build attestation, because the GitHub CLI (gh) is not installed."
        ),
        "{stdout}"
    );
    assert!(stdout.contains("Only the SHA-256 was checked"), "{stdout}");
    // The by-hand check names the same signer the script requires.
    assert!(
        stdout.contains("gh attestation verify openmoat-"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "--repo {REPO} --signer-workflow {SIGNER} --deny-self-hosted-runners"
        )),
        "{stdout}"
    );
    assert!(rig.cargo_home().join("bin/openmoat").is_file());
    assert_eq!(Rig::log(&rig.gh_log()), "");
}

#[test]
fn signed_out_gh_is_treated_as_missing() {
    let rig = rig(Gh::SignedOut);
    let out = install(&rig, Gh::SignedOut, "", &[]);
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}{}", text(&out.stderr));
    assert!(
        stdout.contains("because gh is not signed in to github.com"),
        "{stdout}"
    );
    assert!(!Rig::log(&rig.gh_log()).contains("attestation verify /"));
}

#[test]
fn strict_mode_without_gh_downloads_and_installs_nothing() {
    for (env, flag) in [
        (&[("OPENMOAT_REQUIRE_ATTESTATION", "1")][..], false),
        (&[][..], true),
    ] {
        let rig = rig(Gh::Missing);
        let args: &[&str] = if flag {
            &["--require-attestation"]
        } else {
            &[]
        };
        let out = install_with(&rig, Gh::Missing, "", args, env);
        let stderr = text(&out.stderr);
        assert!(!out.status.success(), "flag={flag}: {}", text(&out.stdout));
        assert!(
            stderr.contains("the build attestation is required")
                && stderr.contains("the GitHub CLI (gh) is not installed")
                && stderr.contains("nothing was downloaded or installed"),
            "flag={flag}: {stderr}"
        );
        assert_eq!(Rig::log(&rig.fetch_log()), "", "downloaded anyway");
        rig.assert_nothing_installed();
    }
}

#[test]
fn strict_mode_with_gh_installs_after_the_attestation() {
    let rig = rig(Gh::SignedIn);
    let attested = sha256_hex(&rig.served());
    let out = install(
        &rig,
        Gh::SignedIn,
        &attested,
        &[("OPENMOAT_REQUIRE_ATTESTATION", "1")],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    rig.assert_verified_as_release();
    assert!(rig.cargo_home().join("bin/openmoat").is_file());
}
