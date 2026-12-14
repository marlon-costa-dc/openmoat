//! macOS: the VM boundary is built here as the Isolated tier (ADR-146), on
//! Apple's Virtualization.framework, which boots a Linux guest and shares
//! folders with it (virtiofs) from macOS 12.

/// The run's side of the guest.
pub mod boot;
/// The framework's calls.
mod vz;

/// Built here.
pub const BUILT: bool = true;

/// The guest's init is OpenMoat's Linux build; on macOS it refuses.
pub fn init() -> anyhow::Result<crate::exit::Code> {
    anyhow::bail!("`openmoat vm-init` is the first process of a Linux guest, not a command")
}

/// The guest the run would start, for `--print-boundary`.
pub fn planned(
    policy: &openmoat_core::Policy,
    ctx: &openmoat_core::EvalContext,
    roots: &[String],
) -> Option<openmoat_core::boundary::VmBoundary> {
    boot::planned(policy, ctx, roots)
}

/// The first macOS the boundary covers.
const MIN_MACOS: u32 = 12;

/// The VM monitor this system would use, or why it has none.
pub fn monitor() -> Result<String, String> {
    let version = crate::os_version::macos();
    let major = version
        .as_deref()
        .and_then(|v| v.split('.').next())
        .and_then(|m| m.parse::<u32>().ok());
    match (version.as_deref(), major) {
        (Some(v), Some(m)) if m >= MIN_MACOS && vz::supported() => {
            Ok(format!("Apple Virtualization.framework (macOS {v})"))
        }
        (Some(v), Some(m)) if m >= MIN_MACOS => Err(format!(
            "macOS {v}: Virtualization.framework says this Mac cannot run a virtual machine \
             (no hardware virtualisation, or a VM without nested virtualisation)"
        )),
        (Some(v), _) => Err(format!(
            "macOS {v}: Virtualization.framework shares folders with a Linux guest from macOS \
             {MIN_MACOS}"
        )),
        (None, _) => Err("the macOS version cannot be read".to_owned()),
    }
}

#[cfg(test)]
mod tests;
