//! `openmoat run --vm` (ADR-128, ADR-146): the VM boundary. On macOS it is
//! built, as the Isolated tier (`macos/boot.rs`, a preview), and `--vm`
//! starts it as `--isolate` does. Elsewhere it refuses (exit 64), never
//! falling back to another tier: a person who asked for a VM must not get
//! less without being told. The refusal says what this system would use
//! (its VM monitor, or why it has none), what the policy's `sandbox.vm`
//! names, and the score, 0 with every feature named.
//!
//! The guest's side, OpenMoat's Linux build as the guest's first process,
//! is `openmoat vm-init` ([`init`]).

use std::fmt::Write as _;

use openmoat_core::boundary::vm_score;
use openmoat_core::vm::VmSettings;

use crate::exit::Code;
use crate::home::Home;

/// The vsock bridges and the init's reports (both ends).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod bridge;
/// The guest kernel's command line.
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
pub mod cmdline;
/// The guest's init, over its system calls.
#[cfg(any(target_os = "linux", all(test, unix)))]
pub mod guest;
/// The image's digests before a boot.
#[cfg(any(target_os = "macos", test))]
pub mod image;
/// What the host tells the guest's init.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod spec;

#[cfg(target_os = "linux")]
mod linux;
/// macOS: the VM boundary, built (ADR-146).
#[cfg(target_os = "macos")]
pub(crate) mod macos;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod other;

#[cfg(target_os = "linux")]
use linux as host;
#[cfg(target_os = "macos")]
use macos as host;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use other as host;

/// Where the tier is explained.
const DOCS: &str = "docs/SANDBOX.md \"The VM boundary\"";

/// Whether `openmoat run` starts the VM boundary on this system.
pub const BUILT_HERE: bool = host::BUILT;

/// What `--print-boundary` shows of a guest the run would start for the
/// project and `--write` paths `roots` (ADR-146); `None` where the VM
/// boundary is not built or the policy names no image.
pub fn planned(
    policy: &openmoat_core::Policy,
    ctx: &openmoat_core::EvalContext,
    roots: &[String],
) -> Option<openmoat_core::boundary::VmBoundary> {
    host::planned(policy, ctx, roots)
}

/// `openmoat vm-init`: the guest's first process (Linux), never a person's.
pub fn init() -> anyhow::Result<Code> {
    host::init()
}

/// Refuse the run, saying why and what this system would use.
pub fn refuse() -> Code {
    // Read only, and only to name the image: a policy that cannot be read
    // changes nothing about the refusal.
    let vm = Home::locate()
        .ok()
        .and_then(|home| home.load_policy().ok())
        .and_then(|policy| policy.sandbox.and_then(|s| s.vm));
    eprint!("{}", message(&host::monitor(), vm.as_ref()));
    Code::Usage
}

/// The refusal for a system whose VM monitor is `monitor` (or why it has
/// none) and a policy whose `sandbox.vm` is `vm`.
pub(super) fn message(monitor: &Result<String, String>, vm: Option<&VmSettings>) -> String {
    let mut out = String::from(
        "openmoat run --vm: the VM boundary is built on macOS only (ADR-146); on this system \
         it cannot start an agent (ADR-128); nothing was started.\n",
    );
    let _ = match monitor {
        Ok(name) => writeln!(out, "  this system would use: {name}"),
        Err(why) => writeln!(
            out,
            "  this system has no VM monitor the tier would use: {why}"
        ),
    };
    match vm {
        Some(vm) => {
            let files: Vec<String> = vm
                .files()
                .iter()
                .map(|(what, file)| {
                    let short = file.sha256.get(..12).unwrap_or(&file.sha256);
                    format!("{what} {} (sha256 {short}…)", file.path)
                })
                .collect();
            let _ = writeln!(
                out,
                "  sandbox.vm.image: {}; {} MiB, {} CPUs",
                files.join(", "),
                vm.memory_mib(),
                vm.cpus()
            );
        }
        None => {
            let _ = writeln!(
                out,
                "  sandbox.vm: not set in your policy (the image to boot)"
            );
        }
    }
    let monitor = monitor.as_deref().map_err(String::as_str);
    let _ = writeln!(out, "  score: {}", vm_score(monitor).line());
    let _ = writeln!(
        out,
        "Use `openmoat run -- <agent>` for the OS sandbox (`openmoat doctor` shows its score). Docs: {DOCS}"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::message;

    #[test]
    fn the_refusal_names_the_monitor_the_image_and_the_score() {
        let text = message(&Err("no /dev/kvm".to_owned()), None);
        assert!(text.contains("cannot start an agent"), "{text}");
        assert!(
            text.contains("has no VM monitor the tier would use: no /dev/kvm"),
            "{text}"
        );
        assert!(text.contains("sandbox.vm: not set"), "{text}");
        assert!(
            text.contains("score: 0/100; missing: vm_hypervisor"),
            "{text}"
        );
        assert!(text.contains("openmoat run -- <agent>"), "{text}");
        assert!(text.contains("docs/SANDBOX.md"), "{text}");
        let policy = openmoat_core::Policy::parse(
            "version: 1\nsandbox:\n  vm:\n    cpus: 4\n    image:\n      kernel: { path: ~/vm/vmlinux, sha256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef }\n      rootfs: { path: ~/vm/rootfs.ext4, sha256: fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 }\n",
        )
        .unwrap();
        let vm = policy.sandbox.unwrap().vm.unwrap();
        let text = message(&Ok("KVM".to_owned()), Some(&vm));
        assert!(text.contains("this system would use: KVM"), "{text}");
        assert!(
            text.contains("kernel ~/vm/vmlinux (sha256 0123456789ab…)"),
            "{text}"
        );
        assert!(text.contains("2048 MiB, 4 CPUs"), "{text}");
    }
}
