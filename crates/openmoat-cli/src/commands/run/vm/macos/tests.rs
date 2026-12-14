use std::path::Path;

use super::vz;
use crate::commands::run::vm::spec::shares;

/// The configuration the run builds, checked by the framework itself: the
/// kernel and image here are placeholder files (no Linux kernel is part of
/// the tests), which `validateWithError:` reads only for their presence.
/// Where the framework says this Mac has no virtualisation, or the test
/// binary is unsigned, the test says so and checks nothing more. A
/// configuration the framework refuses must never reach `initWithConfiguration:`,
/// which raises an Objective-C exception Rust cannot catch: `configure`
/// validates first.
#[test]
fn the_framework_accepts_the_configuration_and_it_has_no_network_device() {
    if !vz::supported() {
        eprintln!(
            "skipped: Virtualization.framework says this Mac cannot run a virtual machine \
             (`VZVirtualMachine.isSupported` is false)"
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let kernel = dir.path().join("vmlinux");
    let rootfs = dir.path().join("rootfs.ext4");
    std::fs::write(&kernel, b"placeholder kernel").unwrap();
    std::fs::File::create(&rootfs)
        .unwrap()
        .set_len(1 << 20)
        .unwrap();
    let project = dir.path().join("proj");
    std::fs::create_dir(&project).unwrap();
    let shares = shares(&[(project.to_string_lossy().into_owned(), false)]);
    let configured = vz::configure(&vz::Config {
        kernel: &kernel,
        initrd: None,
        rootfs: &rootfs,
        cmdline: &crate::commands::run::vm::cmdline::build(None).unwrap(),
        memory_mib: 512,
        cpus: 1,
        shares: &shares,
        console: false,
    });
    // `cargo test` builds the test binary unsigned: the framework then
    // refuses every configuration for the missing entitlement, before
    // looking at it (seen on macOS 12.7 with the binary signed and not).
    let config = match configured {
        Ok(config) => config,
        Err(error) if format!("{error:#}").contains("com.apple.security.virtualization") => {
            eprintln!("skipped: this test binary lacks the entitlement: {error:#}");
            return;
        }
        Err(error) => panic!("{error:#}"),
    };
    assert_eq!(vz::network_devices(&config), 0);
}

/// A root image that is not there is refused before any machine is made.
#[test]
fn a_missing_root_image_is_refused_by_the_framework() {
    if !vz::supported() {
        eprintln!("skipped: no virtualisation on this Mac (see the test above)");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let kernel = dir.path().join("vmlinux");
    std::fs::write(&kernel, b"placeholder kernel").unwrap();
    let error = vz::configure(&vz::Config {
        kernel: &kernel,
        initrd: None,
        rootfs: Path::new("/nonexistent/rootfs.ext4"),
        cmdline: "console=hvc0",
        memory_mib: 512,
        cpus: 1,
        shares: &[],
        console: false,
    })
    .unwrap_err();
    assert!(format!("{error:#}").contains("read-only"), "{error:#}");
}
