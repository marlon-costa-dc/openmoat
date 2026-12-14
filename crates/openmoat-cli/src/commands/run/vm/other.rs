//! Windows and other systems: the VM boundary covers macOS (built, ADR-146)
//! and Linux (designed, ADR-128); Hyper-V is not part of it.

/// Not built here.
pub const BUILT: bool = false;

/// The guest's init is OpenMoat's Linux build.
pub fn init() -> anyhow::Result<crate::exit::Code> {
    anyhow::bail!("`openmoat vm-init` is the first process of a Linux guest, not a command")
}

/// Nothing to plan: not built here.
pub fn planned(
    _: &openmoat_core::Policy,
    _: &openmoat_core::EvalContext,
    _: &[String],
) -> Option<openmoat_core::boundary::VmBoundary> {
    None
}

/// Why this system has no VM monitor the boundary would use.
pub fn monitor() -> Result<String, String> {
    Err(
        "the VM boundary is built for macOS and designed for Linux; Windows (Hyper-V) and other \
         systems are not covered"
            .to_owned(),
    )
}
