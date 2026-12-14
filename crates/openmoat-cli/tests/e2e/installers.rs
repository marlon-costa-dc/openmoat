//! The one-line installers, `scripts/install.sh` and `scripts/install.ps1`, check
//! the release's build attestation with `gh attestation verify` when the GitHub
//! CLI is there and signed in, stop with nothing installed when it fails, say
//! plainly when only the checksum was checked, and refuse to install without the
//! attestation when `--require-attestation` / `OPENMOAT_REQUIRE_ATTESTATION=1`
//! asks for it.
//!
//! Nothing here reaches the network. The download tool (`curl` for the shell
//! script, `Invoke-WebRequest` for PowerShell) is a stand-in that serves a
//! release built by the test, and `gh` is a fake on `PATH` that answers
//! `attestation verify` the way the real one does for this release: it passes
//! only for the archive whose SHA-256 the release workflow attested. Every real
//! `gh` is taken off `PATH`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use sha2::{Digest as _, Sha256};

#[cfg(windows)]
mod ps1;
#[cfg(unix)]
mod sh;

/// The repository and workflow the installers require as the attestation's
/// signer: the `host` job of `.github/workflows/release.yml` attests every
/// release file (`actions/attest-build-provenance`).
const REPO: &str = "crocodile-labs/openmoat";
const SIGNER: &str = "crocodile-labs/openmoat/.github/workflows/release.yml";

fn script(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts")
        .join(name)
}

fn sha256_hex(path: &Path) -> String {
    let digest = Sha256::digest(fs::read(path).unwrap());
    digest.iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        write!(out, "{byte:02x}").unwrap();
        out
    })
}

const GH_NAMES: [&str; 4] = ["gh", "gh.exe", "gh.cmd", "gh.bat"];

/// This process's `PATH` with every real `gh` taken out, so a test decides
/// whether `gh` exists. A directory that holds one is left out on Windows,
/// where `gh` has a folder of its own; on Unix (`/usr/bin/gh` on GitHub's
/// Ubuntu runners) it is replaced by a folder of links to everything else in it,
/// made under `scratch`.
fn path_without_gh(scratch: &Path) -> Vec<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut out = Vec::new();
    for (index, dir) in std::env::split_paths(&path).enumerate() {
        if !GH_NAMES.iter().any(|name| dir.join(name).exists()) {
            out.push(dir);
            continue;
        }
        #[cfg(unix)]
        {
            let mirror = scratch.join(format!("path-{index}"));
            fs::create_dir_all(&mirror).unwrap();
            for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
                let name = entry.file_name();
                if !GH_NAMES.iter().any(|gh| name == *gh) {
                    let _ = std::os::unix::fs::symlink(entry.path(), mirror.join(&name));
                }
            }
            out.push(mirror);
        }
        #[cfg(not(unix))]
        let _ = (scratch, index);
    }
    out
}

/// What the fake `gh` is.
#[derive(Clone, Copy)]
enum Gh {
    /// Not on `PATH`.
    Missing,
    /// Installed and signed in.
    SignedIn,
    /// Installed, but `gh auth status` fails.
    SignedOut,
}

impl Gh {
    /// The exit code the fake's `gh auth status` gives.
    fn auth_status(self) -> &'static str {
        match self {
            Gh::SignedOut => "1",
            Gh::Missing | Gh::SignedIn => "0",
        }
    }
}

/// A throwaway release, install folder and `PATH` for one installer run.
struct Rig {
    dir: tempfile::TempDir,
    /// The archive name this rig serves, whatever the script asks for.
    archive: &'static str,
}

impl Rig {
    fn bin(&self) -> PathBuf {
        self.dir.path().join("fakebin")
    }
    fn release(&self) -> PathBuf {
        self.dir.path().join("release")
    }
    fn cargo_home(&self) -> PathBuf {
        self.dir.path().join("cargo")
    }
    fn gh_log(&self) -> PathBuf {
        self.dir.path().join("gh.log")
    }
    fn fetch_log(&self) -> PathBuf {
        self.dir.path().join("fetch.log")
    }
    fn served(&self) -> PathBuf {
        self.release().join(self.archive)
    }

    /// Writes `.sha256` for the archive being served, as a release does.
    fn write_checksum(&self) {
        let line = format!("{}  {}\n", sha256_hex(&self.served()), self.archive);
        fs::write(
            self.release().join(format!("{}.sha256", self.archive)),
            line,
        )
        .unwrap();
    }

    fn log(path: &Path) -> String {
        fs::read_to_string(path).unwrap_or_default()
    }

    /// Nothing of OpenMoat's landed in the install folder.
    fn assert_nothing_installed(&self) {
        let bin = self.cargo_home().join("bin");
        let names: Vec<std::ffi::OsString> = fs::read_dir(&bin)
            .map(|entries| entries.map(|e| e.unwrap().file_name()).collect())
            .unwrap_or_default();
        assert_eq!(
            names,
            Vec::<std::ffi::OsString>::new(),
            "installed into {}",
            bin.display()
        );
    }

    /// The fake `gh` was asked to verify with the release workflow as the
    /// required signer, on GitHub-hosted runners only, against github.com.
    fn assert_verified_as_release(&self) {
        let log = Self::log(&self.gh_log());
        assert!(
            log.contains(&format!(
                "--repo {REPO} --signer-workflow {SIGNER} --deny-self-hosted-runners"
            )),
            "gh calls: {log}"
        );
        assert!(log.contains("GH_HOST=github.com"), "gh calls: {log}");
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
