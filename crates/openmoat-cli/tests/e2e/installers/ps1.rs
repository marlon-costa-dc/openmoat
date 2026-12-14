//! `scripts/install.ps1`, with `Invoke-WebRequest` replaced by a function and
//! `gh` by a `gh.cmd` on `PATH`.

use super::*;

/// `gh.cmd`: `auth status` answers `%FAKE_GH_AUTH%`; `attestation verify
/// FILE` passes only when FILE's SHA-256 is the one the release workflow
/// attested.
const GH: &str = "@echo off\r\n\
echo %* GH_HOST=%GH_HOST%>>\"%FAKE_GH_LOG%\"\r\n\
if \"%1 %2\"==\"auth status\" exit /b %FAKE_GH_AUTH%\r\n\
if not \"%1 %2\"==\"attestation verify\" exit /b 2\r\n\
if \"%3\"==\"--help\" (\r\n\
  echo       --signer-workflow string   Enforce that the workflow that signed the attestation matches\r\n\
  exit /b 0\r\n\
)\r\n\
set got=\r\n\
for /f \"skip=1 tokens=*\" %%h in ('certutil -hashfile \"%~3\" SHA256') do (\r\n\
  set \"got=%%h\"\r\n\
  goto have\r\n\
)\r\n\
:have\r\n\
set \"got=%got: =%\"\r\n\
if /i \"%got%\"==\"%FAKE_GH_ATTESTED%\" (\r\n\
  echo Loaded 1 attestation from GitHub API\r\n\
  exit /b 0\r\n\
)\r\n\
echo Error: no attestation for sha256:%got% 1>&2\r\n\
exit /b 1\r\n";

/// Runs `install.ps1` with `Invoke-WebRequest` replaced by a copy from the
/// rig's release folder (a function is found before a cmdlet of that name).
const DRIVER: &str = r#"$ErrorActionPreference = 'Stop'
function Invoke-WebRequest {
    param([switch]$UseBasicParsing, [string]$Uri, [string]$OutFile)
    Add-Content -LiteralPath $env:FAKE_FETCH_LOG -Value $Uri
    $name = if ($Uri.EndsWith('.sha256')) { "$env:FAKE_ARCHIVE.sha256" } else { $env:FAKE_ARCHIVE }
    Copy-Item -LiteralPath (Join-Path $env:FAKE_RELEASE $name) -Destination $OutFile
}
& $env:FAKE_SCRIPT
"#;

/// A release zip holding `openmoat.exe` and `moat.exe` (the built binary),
/// plus `extra` when given, so two archives differ.
fn archive(rig: &Rig, extra: Option<&str>) {
    let stage = rig.dir.path().join(format!("stage-{}", extra.is_some()));
    fs::create_dir_all(&stage).unwrap();
    for name in ["openmoat.exe", "moat.exe"] {
        fs::copy(env!("CARGO_BIN_EXE_openmoat"), stage.join(name)).unwrap();
    }
    if let Some(extra) = extra {
        fs::write(stage.join("extra.txt"), extra).unwrap();
    }
    let _ = fs::remove_file(rig.served());
    let status = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!(
            "Compress-Archive -Path '{}\\*' -DestinationPath '{}'",
            stage.display(),
            rig.served().display()
        ))
        .status()
        .unwrap();
    assert!(status.success(), "Compress-Archive");
}

fn rig(gh: Gh) -> Rig {
    let rig = Rig {
        dir: tempfile::tempdir().unwrap(),
        archive: "openmoat-x86_64-pc-windows-msvc.zip",
    };
    fs::create_dir_all(rig.bin()).unwrap();
    fs::create_dir_all(rig.release()).unwrap();
    if !matches!(gh, Gh::Missing) {
        fs::write(rig.bin().join("gh.cmd"), GH).unwrap();
    }
    fs::write(rig.dir.path().join("driver.ps1"), DRIVER).unwrap();
    archive(&rig, None);
    rig.write_checksum();
    rig
}

fn install(rig: &Rig, gh: Gh, attested: &str, extra_env: &[(&str, &str)]) -> Output {
    let mut path = vec![rig.bin()];
    path.extend(path_without_gh(rig.dir.path()));
    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
    ])
    .arg(rig.dir.path().join("driver.ps1"))
    .env("PATH", std::env::join_paths(path).unwrap())
    .env("CARGO_HOME", rig.cargo_home())
    .env("FAKE_SCRIPT", script("install.ps1"))
    .env("FAKE_RELEASE", rig.release())
    .env("FAKE_ARCHIVE", rig.archive)
    .env("FAKE_FETCH_LOG", rig.fetch_log())
    .env("FAKE_GH_LOG", rig.gh_log())
    .env("FAKE_GH_ATTESTED", attested)
    .env("FAKE_GH_AUTH", gh.auth_status())
    .env_remove("GH_HOST")
    .env_remove("OPENMOAT_VERSION")
    .env_remove("OPENMOAT_REQUIRE_ATTESTATION")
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
    assert!(
        stdout.contains(&format!("Build attestation checked: signed by {SIGNER}")),
        "{stdout}"
    );
    rig.assert_verified_as_release();
    assert!(rig.cargo_home().join("bin").join("openmoat.exe").is_file());
}

#[test]
fn failed_attestation_installs_nothing() {
    let rig = rig(Gh::SignedIn);
    let out = install(&rig, Gh::SignedIn, &"0".repeat(64), &[]);
    let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "{all}");
    assert!(all.contains("has no valid build attestation"), "{all}");
    rig.assert_verified_as_release();
    rig.assert_nothing_installed();
}

#[test]
fn replaced_archive_with_matching_checksum_is_caught_by_the_attestation() {
    let rig = rig(Gh::SignedIn);
    let attested = sha256_hex(&rig.served());
    archive(&rig, Some("replaced"));
    rig.write_checksum();
    assert_ne!(sha256_hex(&rig.served()), attested);
    let out = install(&rig, Gh::SignedIn, &attested, &[]);
    let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "{all}");
    assert!(
        all.contains("SHA-256 checked"),
        "the checksum passes: {all}"
    );
    assert!(all.contains("has no valid build attestation"), "{all}");
    rig.assert_nothing_installed();
}

#[test]
fn without_gh_only_the_checksum_is_checked_and_says_so() {
    let rig = rig(Gh::Missing);
    let out = install(&rig, Gh::Missing, "", &[]);
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}{}", text(&out.stderr));
    assert!(
        stdout.contains(
            "Not checked: the build attestation, because the GitHub CLI (gh) is not installed."
        ),
        "{stdout}"
    );
    assert!(stdout.contains(&format!("--repo {REPO} --signer-workflow {SIGNER}")));
    assert!(rig.cargo_home().join("bin").join("openmoat.exe").is_file());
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
}

#[test]
fn strict_mode_without_gh_downloads_and_installs_nothing() {
    let rig = rig(Gh::Missing);
    let out = install(
        &rig,
        Gh::Missing,
        "",
        &[("OPENMOAT_REQUIRE_ATTESTATION", "1")],
    );
    let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(!out.status.success(), "{all}");
    assert!(all.contains("The build attestation is required"), "{all}");
    assert_eq!(Rig::log(&rig.fetch_log()), "", "downloaded anyway");
    rig.assert_nothing_installed();
}
