//! The guest kernel's command line (ADR-146 §5): OpenMoat's fixed part,
//! then the policy's `sandbox.vm.image.cmdline`, then `-- vm-init`, which the
//! kernel hands to the init as its arguments. The policy lint refuses a
//! reserved word already; the run checks again, so a policy that reached the
//! run some other way still cannot replace the init or the root.

use anyhow::{Result, bail};

use super::spec::GUEST_OPENMOAT;

/// The subcommand the init runs as.
pub const INIT_COMMAND: &str = "vm-init";

/// OpenMoat's own parameters: the console on the first virtio console, the
/// root image on the first virtio block device, read-only, and the init.
fn base() -> String {
    format!("console=hvc0 root=/dev/vda rootfstype=ext4 ro init={GUEST_OPENMOAT}")
}

/// The whole command line with the policy's `extra` parameters.
pub fn build(extra: Option<&str>) -> Result<String> {
    let mut line = base();
    if let Some(extra) = extra.map(str::trim).filter(|e| !e.is_empty()) {
        if extra.chars().any(char::is_control) {
            bail!("`sandbox.vm.image.cmdline` holds a control character; nothing boots");
        }
        if let Some(word) = openmoat_core::vm::reserved_word(extra) {
            bail!(
                "`sandbox.vm.image.cmdline` sets `{word}`: OpenMoat's own init must be the \
                 guest's first process, on the pinned root image, read-only; nothing boots"
            );
        }
        line.push(' ');
        line.push_str(extra);
    }
    line.push_str(" -- ");
    line.push_str(INIT_COMMAND);
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_init_and_its_arguments_come_last_and_the_policy_adds_in_between() {
        let line = build(Some("quiet loglevel=3")).unwrap();
        assert_eq!(
            line,
            "console=hvc0 root=/dev/vda rootfstype=ext4 ro init=/usr/lib/openmoat/openmoat \
             quiet loglevel=3 -- vm-init"
        );
        assert!(
            build(None)
                .unwrap()
                .ends_with("ro init=/usr/lib/openmoat/openmoat -- vm-init")
        );
        assert_eq!(build(Some("  ")).unwrap(), build(None).unwrap());
    }

    /// Attack: a command line that would start another init, replace the
    /// root, make it writable or end OpenMoat's part early is refused.
    #[test]
    fn a_cmdline_that_replaces_the_init_or_the_root_is_refused() {
        for evil in [
            "init=/bin/sh",
            "quiet rdinit=/bin/sh",
            "root=/dev/vdb",
            "rootfstype=xfs",
            "rw",
            "-- sh",
            "quiet\nrw",
        ] {
            let error = build(Some(evil)).unwrap_err().to_string();
            assert!(error.contains("nothing boots"), "{evil}: {error}");
        }
    }
}
