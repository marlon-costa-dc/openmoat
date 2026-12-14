//! Linux: the VM boundary would run Firecracker or cloud-hypervisor on KVM,
//! which needs `/dev/kvm` open for reading and writing by the person; that
//! monitor is not built (ADR-128), so `--vm` refuses here. Linux's build is
//! also the guest's side of macOS's boundary: `openmoat vm-init` (ADR-146).

/// Not built here: `--vm` refuses.
pub const BUILT: bool = false;

/// `openmoat vm-init`, the guest's first process.
pub fn init() -> anyhow::Result<crate::exit::Code> {
    crate::commands::run::guest_init()
}

/// Nothing to plan: not built here.
pub fn planned(
    _: &openmoat_core::Policy,
    _: &openmoat_core::EvalContext,
    _: &[String],
) -> Option<openmoat_core::boundary::VmBoundary> {
    None
}

/// The VM monitor this system would use, or why it has none. Opening
/// `/dev/kvm` makes no VM.
pub fn monitor() -> Result<String, String> {
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
    {
        Ok(_) => Ok("KVM (`/dev/kvm`), for Firecracker or cloud-hypervisor".to_owned()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(
            "no `/dev/kvm`: KVM is off, or this is a VM without nested virtualisation".to_owned(),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            Err("`/dev/kvm` is not open to you: add yourself to its group (often `kvm`)".to_owned())
        }
        Err(e) => Err(format!("`/dev/kvm` cannot be opened: {e}")),
    }
}
