//! The VM boundary's record and protection score (ADR-128, ADR-146). Its
//! boundary is of another kind than a sandbox on the host's kernel, so it has
//! a table of its own (a score compares runs of one platform and tier,
//! ADR-108). On macOS it is built as a preview (ADR-146): a run in the guest
//! scores what its [`VmBoundary`] shows. Where it is not built (Linux, other
//! systems), [`vm_score`] scores 0 with every feature named.

use serde::{Deserialize, Serialize};

use super::{LaunchCheck, Mechanism, ProtectionScore, ScoreItem};

/// The weights of the VM boundary, adding up to 100: the kernel of its own
/// first, then the network, what the guest sees, the hook's way to the guard
/// and the image's digests.
pub const WEIGHTS_VM: [(Mechanism, u32); 5] = [
    (Mechanism::VmHypervisor, 35),
    (Mechanism::VmProxyNetwork, 25),
    (Mechanism::VmProjectOnly, 20),
    (Mechanism::VmGuardRelay, 10),
    (Mechanism::VmImagePinned, 10),
];

/// The guest's way to the run's proxy (ADR-146 §8).
pub const PROXY_VSOCK: u32 = 1024;
/// The guest's way to the guard relay.
pub const GUARD_VSOCK: u32 = 1025;
/// The guest's init's reports.
pub const CONTROL_VSOCK: u32 = 1026;

/// What one run in a guest had (ADR-146 §10). Names and digests only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmBoundary {
    /// The VM monitor, as the system names it.
    pub monitor: String,
    /// Guest memory in MiB.
    pub memory_mib: u32,
    /// Virtual CPUs.
    pub cpus: u8,
    /// The image's files as checked before the boot.
    pub image: Vec<VmImageFile>,
    /// The host folders shared into the guest, at the same paths.
    pub shares: Vec<VmShare>,
    /// Every share is one of the run's own (the project, a `--write` path,
    /// the run's temp folder, the CA and helper folders, the spec share).
    pub only_run_shares: bool,
    /// How many paths the policy denies inside the shares the guest covers.
    pub covered: usize,
    /// Whether the guest has a network device. Never, by construction.
    pub network_device: bool,
    /// The vsock ports the host serves: [`PROXY_VSOCK`], [`GUARD_VSOCK`]
    /// (relay requests only) and [`CONTROL_VSOCK`].
    pub vsock_ports: Vec<u32>,
    /// `None` before the boot; then whether the guest started and reported
    /// its launch.
    pub started: Option<bool>,
    /// Milliseconds from the monitor's start to the guest's launch report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_ms: Option<u64>,
}

/// One file of the image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmImageFile {
    /// `kernel`, `rootfs` or `initrd`.
    pub what: String,
    /// The path the policy names, as resolved.
    pub path: String,
    /// The SHA-256 the policy pins.
    pub sha256: String,
    /// The file's digest matched it.
    pub matched: bool,
}

/// One shared folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmShare {
    /// The host path, and the guest's.
    pub path: String,
    /// Shared read-only.
    pub read_only: bool,
}

/// Whether `name` is one of the VM boundary's features.
pub(super) fn is_vm(name: Mechanism) -> bool {
    WEIGHTS_VM.iter().any(|(m, _)| *m == name)
}

/// What brings `name`.
pub(super) fn needs(name: Mechanism) -> &'static str {
    match name {
        Mechanism::VmHypervisor => {
            "a VM monitor: Virtualization.framework (macOS 12 or later), or Firecracker or \
             cloud-hypervisor on KVM (Linux, `/dev/kvm`)"
        }
        Mechanism::VmProxyNetwork => "a guest with no network device and a vsock port to the proxy",
        Mechanism::VmProjectOnly => {
            "the project shared into the guest by virtiofs, and nothing else"
        }
        Mechanism::VmGuardRelay => "the guest's hook client reaching the guard relay over vsock",
        Mechanism::VmImagePinned => {
            "`sandbox.vm.image` in your policy, each digest checked at boot"
        }
        _ => "",
    }
}

/// The VM boundary's score on a system where it is not built, whose VM
/// monitor is `monitor` (or why there is none): every feature named with
/// what it needs, and the system's lack of a monitor named too.
#[must_use]
pub fn vm_score(monitor: Result<&str, &str>) -> ProtectionScore {
    let items = WEIGHTS_VM
        .iter()
        .map(|&(name, weight)| {
            let mut missing = format!(
                "not built on this system (ADR-128; macOS has it, ADR-146): {}",
                needs(name)
            );
            if let (Mechanism::VmHypervisor, Err(why)) = (name, monitor) {
                missing.push_str("; this system has none: ");
                missing.push_str(why);
            }
            ScoreItem {
                name,
                weight,
                in_force: false,
                missing: Some(missing),
            }
        })
        .collect();
    ProtectionScore { points: 0, items }
}

/// The score of a run in a guest: `vm` as planned or as it ran, with the
/// guest's launch check `launch` once it reported.
pub(super) fn of(vm: &VmBoundary, launch: Option<&LaunchCheck>) -> ProtectionScore {
    let failed = launch.is_some_and(|l| l.failure.is_some()) || vm.started == Some(false);
    let launched = vm.started == Some(true);
    let items: Vec<ScoreItem> = WEIGHTS_VM
        .iter()
        .map(|&(name, weight)| {
            let held = match name {
                Mechanism::VmHypervisor => true,
                Mechanism::VmImagePinned => {
                    !vm.image.is_empty() && vm.image.iter().all(|f| f.matched)
                }
                Mechanism::VmProxyNetwork => {
                    !vm.network_device && vm.vsock_ports.contains(&PROXY_VSOCK)
                }
                Mechanism::VmProjectOnly => vm.only_run_shares,
                // The guest's guard relays because the seccomp filter is on it
                // (ADR-075's probe on Linux): the launch must show the filter.
                Mechanism::VmGuardRelay => {
                    vm.vsock_ports.contains(&GUARD_VSOCK)
                        && (!launched
                            || launch.is_some_and(|l| l.proc_seccomp_filter == Some(true)))
                }
                _ => false,
            };
            let missing = if failed {
                Some("the guest did not start or its launch check failed".to_owned())
            } else if held {
                None
            } else {
                Some(format!("not in this run: {}", needs(name)))
            };
            ScoreItem {
                name,
                weight,
                in_force: missing.is_none(),
                missing,
            }
        })
        .collect();
    let points = items.iter().filter(|i| i.in_force).map(|i| i.weight).sum();
    ProtectionScore { points, items }
}

#[cfg(test)]
mod tests {
    use super::{
        CONTROL_VSOCK, GUARD_VSOCK, LaunchCheck, PROXY_VSOCK, VmBoundary, VmImageFile, WEIGHTS_VM,
        of, vm_score,
    };

    #[test]
    fn the_vm_table_adds_up_to_100_and_scores_nothing_where_not_built() {
        assert_eq!(WEIGHTS_VM.iter().map(|(_, w)| w).sum::<u32>(), 100);
        let score = vm_score(Ok("KVM"));
        assert_eq!(score.points, 0);
        assert!(!score.complete());
        assert_eq!(score.missing().len(), 5);
        assert!(
            score
                .line()
                .starts_with("0/100; missing: vm_hypervisor (not built on this system")
        );
        let none = vm_score(Err("no /dev/kvm"));
        assert!(none.missing()[0].contains("this system has none: no /dev/kvm"));
        assert!(!vm_score(Ok("KVM")).missing()[0].contains("has none"));
    }

    fn whole() -> VmBoundary {
        VmBoundary {
            monitor: "Virtualization.framework".to_owned(),
            image: vec![VmImageFile {
                what: "kernel".to_owned(),
                path: "/vm/k".to_owned(),
                sha256: "0".repeat(64),
                matched: true,
            }],
            only_run_shares: true,
            vsock_ports: vec![PROXY_VSOCK, GUARD_VSOCK, CONTROL_VSOCK],
            ..VmBoundary::default()
        }
    }

    #[test]
    fn a_planned_guest_scores_what_its_configuration_holds() {
        assert_eq!(of(&whole(), None).points, 100);
        let mut unpinned = whole();
        unpinned.image[0].matched = false;
        let score = of(&unpinned, None);
        assert_eq!(score.points, 90);
        assert!(score.line().contains("vm_image_pinned"), "{}", score.line());
        let mut wired = whole();
        wired.network_device = true;
        assert_eq!(of(&wired, None).points, 75);
        let mut home = whole();
        home.only_run_shares = false;
        assert_eq!(of(&home, None).points, 80);
    }

    #[test]
    fn after_the_start_the_guard_needs_the_seccomp_filter_and_a_failure_scores_nothing() {
        let mut ran = whole();
        ran.started = Some(true);
        let filtered = LaunchCheck {
            proc_seccomp_filter: Some(true),
            ..LaunchCheck::default()
        };
        assert_eq!(of(&ran, Some(&filtered)).points, 100);
        assert_eq!(of(&ran, Some(&LaunchCheck::default())).points, 90);
        ran.started = Some(false);
        let score = of(&ran, None);
        assert_eq!(score.points, 0);
        assert!(score.line().contains("did not start"), "{}", score.line());
    }
}
