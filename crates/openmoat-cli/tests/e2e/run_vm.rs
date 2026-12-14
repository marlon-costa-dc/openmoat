//! `openmoat run --vm` (ADR-128, ADR-146). On macOS it starts the Isolated
//! tier, a Linux guest, once the policy pins an image; elsewhere it refuses
//! with exit 64, starts nothing, and names what this system would use, the
//! policy's image and the score.

use crate::common::{Sandbox, USAGE, stderr, text};
use crate::hosts::dir_of;
use openmoat_hosts::Host;

#[cfg(not(target_os = "macos"))]
#[test]
fn the_vm_tier_refuses_and_names_what_this_system_would_use() {
    let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
    let marker = sb.home.join("started");
    let marker = marker.to_string_lossy().into_owned();
    let out = sb.moat(&["run", "--vm", "--", "touch", &marker]);
    assert_eq!(out.status.code(), Some(USAGE), "{}", text(&out));
    let err = stderr(&out);
    assert!(err.contains("cannot start an agent"), "{err}");
    assert!(
        err.contains("score: 0/100; missing: vm_hypervisor"),
        "{err}"
    );
    assert!(err.contains("sandbox.vm: not set"), "{err}");
    assert!(err.contains("docs/SANDBOX.md"), "{err}");
    assert!(!std::path::Path::new(&marker).exists(), "nothing may start");
}

#[test]
fn the_vm_tier_is_not_combined_with_another_tier() {
    let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
    for other in ["--isolate", "--no-isolate"] {
        let out = sb.moat(&["run", "--vm", other, "--", "true"]);
        assert_eq!(out.status.code(), Some(USAGE), "{other}: {}", text(&out));
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::path::Path;

    use super::*;
    use crate::common::{OK, output, stdout};

    /// The installed policy with `sandbox.vm` pinning `kernel` and `rootfs`
    /// to the digests given, re-pinned as a person would.
    fn pin_image(
        sb: &Sandbox,
        (kernel, kernel_sha): (&Path, &str),
        (rootfs, rootfs_sha): (&Path, &str),
    ) {
        let path = sb.home.join(".moat/policy.yaml");
        let policy = std::fs::read_to_string(&path).unwrap();
        let nl = if policy.contains("\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        let needle = format!("{nl}sandbox:{nl}");
        assert!(
            policy.contains(&needle),
            "the default policy has a sandbox section"
        );
        let memory = memory_mib();
        let block = format!(
            "{nl}sandbox:{nl}  vm:{nl}    memory_mib: {memory}{nl}    cpus: 1{nl}    image:{nl}      \
             kernel: {{ path: '{}', sha256: '{kernel_sha}' }}{nl}      rootfs: {{ path: '{}', \
             sha256: '{rootfs_sha}' }}{nl}",
            kernel.display(),
            rootfs.display()
        );
        std::fs::write(&path, policy.replacen(&needle, &block, 1)).unwrap();
        let out = sb.accept_policy();
        assert!(text(&out).contains("lock re-pinned"), "{}", text(&out));
    }

    /// The guest's memory: `OPENMOAT_TEST_VM_MEMORY_MIB`, or 512, the value
    /// `scripts/vm/build-image.sh` prints for its reference image.
    fn memory_mib() -> u32 {
        std::env::var("OPENMOAT_TEST_VM_MEMORY_MIB")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(512)
    }

    fn sha256(path: &Path) -> String {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(std::fs::read(path).unwrap());
        digest.iter().fold(String::new(), |mut hex, b| {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
            hex
        })
    }

    /// Without an image the guest cannot start: refused, nothing runs.
    #[test]
    fn the_vm_tier_without_an_image_is_refused() {
        let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
        let project = sb.project();
        let out = output(
            sb.command()
                .current_dir(&project)
                .args(["run", "--vm", "--", "true"]),
            None,
        );
        assert_eq!(out.status.code(), Some(USAGE), "{}", text(&out));
        assert!(stderr(&out).contains("sandbox.vm.image"), "{}", text(&out));
    }

    /// Attack: a root image changed after it was pinned is refused before
    /// the boot, on every Mac (the check comes before the framework is asked
    /// whether this Mac can run a guest).
    #[test]
    fn a_mismatched_image_refuses_the_boot() {
        let sb = Sandbox::installed(&[&dir_of(Host::ClaudeCode)]);
        let images = sb.home.join("vm");
        std::fs::create_dir_all(&images).unwrap();
        let (kernel, rootfs) = (images.join("vmlinux"), images.join("rootfs.ext4"));
        std::fs::write(&kernel, b"kernel").unwrap();
        std::fs::write(&rootfs, b"root image").unwrap();
        pin_image(
            &sb,
            (&kernel, &sha256(&kernel)),
            (&rootfs, &sha256(&rootfs)),
        );
        std::fs::write(&rootfs, b"root image, changed").unwrap();
        let project = sb.project();
        let out = output(
            sb.command()
                .current_dir(&project)
                .args(["run", "--vm", "--", "true"]),
            None,
        );
        assert_eq!(out.status.code(), Some(USAGE), "{}", text(&out));
        let err = stderr(&out);
        assert!(err.contains("does not match `sandbox.vm.image`"), "{err}");
        assert!(err.contains("nothing boots"), "{err}");
    }

    /// The boot: runs only when a person names a guest image, since none is
    /// part of the repository and none is downloaded. Needs
    /// `OPENMOAT_TEST_VM_KERNEL` (a Linux 6.7 or later kernel with virtio
    /// block, console, entropy, vsock and virtiofs built in, Landlock and
    /// seccomp) and `OPENMOAT_TEST_VM_ROOTFS` (an ext4 image holding this
    /// build's Linux `openmoat` at `/usr/lib/openmoat/openmoat`, `/bin/sh`,
    /// and `/run` and `/tmp` folders), on a Mac that can run a VM;
    /// `OPENMOAT_TEST_VM_MEMORY_MIB` sets the guest's memory (512 if unset).
    /// `scripts/vm/build-image.sh` builds such an image and
    /// `scripts/vm/boot-test.sh` runs this test with it. The test
    /// signs a copy of the binary with the entitlement first. It checks the
    /// agent ran in a Linux guest, wrote in the project, and could not read
    /// `.env`.
    #[test]
    fn a_named_image_boots_and_the_agent_runs_in_the_guest() {
        let (Some(kernel), Some(rootfs)) = (
            std::env::var_os("OPENMOAT_TEST_VM_KERNEL"),
            std::env::var_os("OPENMOAT_TEST_VM_ROOTFS"),
        ) else {
            eprintln!(
                "skipped: no guest image named (OPENMOAT_TEST_VM_KERNEL and \
                 OPENMOAT_TEST_VM_ROOTFS); the boot is not tested"
            );
            return;
        };
        let (kernel, rootfs) = (Path::new(&kernel), Path::new(&rootfs));
        // macOS's temporary folder `/var/folders/…` is a link into
        // `/private/var`. The guest makes the home folder's path and mounts the
        // shares at their host paths, and a Linux root image has its own
        // read-only `/var` (ADR-146 §4): the throwaway home must sit at its
        // real path, as a person's `/Users/…` does.
        let temp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let sb = Sandbox::installed_in(&temp, &[&dir_of(Host::ClaudeCode)]);
        pin_image(&sb, (kernel, &sha256(kernel)), (rootfs, &sha256(rootfs)));
        // A signed copy under another name: `init` refuses a binary in a
        // temporary folder, so the install stays the build's own binary, and
        // the run takes no snapshot of the project (it says so), which this
        // test does not check.
        let signed = sb.home.join("openmoat-signed");
        std::fs::copy(env!("CARGO_BIN_EXE_openmoat"), &signed).unwrap();
        let entitlements =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("macos/openmoat.entitlements");
        let sign = std::process::Command::new("codesign")
            .args(["--force", "--sign", "-", "--entitlements"])
            .arg(&entitlements)
            .arg(&signed)
            .output()
            .unwrap();
        assert!(
            sign.status.success(),
            "{}",
            String::from_utf8_lossy(&sign.stderr)
        );
        let project = sb.project();
        std::fs::write(project.join(".env"), "TOKEN=kept-out").unwrap();
        let script = "uname -s; echo vm-ok > in-guest.txt; cat .env 2>/dev/null && echo LEAK; true";
        let out = output(
            sb.command_at(&signed)
                .current_dir(&project)
                .args(["run", "--vm", "--", "sh", "-c", script]),
            None,
        );
        assert_eq!(out.status.code(), Some(OK), "{}", text(&out));
        let shown = stdout(&out);
        assert!(shown.contains("Linux"), "{}", text(&out));
        assert!(
            !shown.contains("LEAK") && !shown.contains("kept-out"),
            "{}",
            text(&out)
        );
        let written = std::fs::read_to_string(project.join("in-guest.txt")).unwrap();
        assert_eq!(written.trim(), "vm-ok");
    }
}
