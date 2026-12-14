# ADR-146: On macOS the Isolated tier is a Virtualization.framework guest, and `--vm` names it

Status: accepted (a preview on macOS; a first boot was observed on an Intel Mac on
2026-11-30, see "Evidence") · Date: 2026-11-30 · Supersedes ADR-023's choice of option (c) · Amends
ADR-128 §1, §5, §6 and §7 for macOS · Builds on ADR-018 (tiers), ADR-028 and ADR-075
(the guard relay), ADR-077 (full boundary), ADR-080 (the Isolated tier's view),
ADR-089 (the boundary record), ADR-108 (the score)

## Context

Two accepted or proposed decisions describe a Linux guest for `openmoat run` on macOS:

- **ADR-023** (accepted, 2026-10-09) made the macOS Isolated tier a Linux guest and
  chose Apple's `container` CLI (option (c)) over calling Virtualization.framework
  directly (option (a)). Its own note of 2026-10-12 found that the reasons for (c) do
  not hold: Apple does not build or sign the guest kernel (it is a Kata Containers
  build `container` downloads), `container` runs a launch agent and XPC helpers, the
  cold-start figures cited cannot be reproduced, and `container` needs macOS 26 and
  gives the guest a vmnet network interface by default. `openmoat run --isolate` on
  macOS has stayed a stub that refuses.
- **ADR-128** (proposed, 2026-11-24) designs a `--vm` tier on macOS and Linux with
  option (a) on macOS: Virtualization.framework from the `openmoat` binary, no
  network device, virtiofs shares, vsock to the proxy and the guard relay, and an
  image the person pins by digest in `sandbox.vm`. Only its flag, its refusal, the
  `sandbox.vm` model and lint, and the score entries are built.

On macOS both describe the same boundary: a Linux kernel of the agent's own, the
project shared in, the network only through OpenMoat's proxy. Two flags for one
boundary, built twice or half-built twice, would be two things to test, document and
keep in step, and a person could not tell which to choose.

## Decision

1. **One boundary on macOS, two names for it.** On macOS `openmoat run --isolate` and
   `openmoat run --vm` start the same thing: the agent in a Linux guest of
   Virtualization.framework, built here. It is the macOS Isolated tier (the boundary
   record says `tier: isolated`, with a `vm` section), and `--vm` is the name ADR-128
   gives it across systems. Neither starts by default: a plain `openmoat run` on macOS
   stays the Seatbelt tier, because the guest needs an image the person supplies.
   It is a **preview** in user-facing text (see "Evidence" for what has been observed).
2. **Option (a), not (c).** ADR-023's choice of Apple's `container` is superseded. The
   monitor is Virtualization.framework, called from the `openmoat` binary through the
   `objc2` bindings (`objc2-virtualization`), as ADR-023 option (a) and ADR-128 §2
   describe. Reasons: it works from macOS 12 (virtiofs) rather than 26; there is no
   launch agent, helper or vmnet interface between OpenMoat and the VM; the guest gets
   no network device at all, so the vsock ports are its only way out; and the kernel
   is the one the person pins, as ADR-023's note already said OpenMoat must do under
   either option.
3. **Linux and Windows.** On Linux `--isolate` stays bubblewrap (ADR-080), and `--vm`
   keeps refusing (exit 64) until a Firecracker or cloud-hypervisor monitor is built
   (ADR-128 §2); its refusal names what is missing. Windows refuses both.
4. **The image (ADR-128 §6, amended).** The person names a kernel, a root image and,
   if needed, an initial RAM disk in `sandbox.vm.image`, each with its SHA-256.
   Before the boot `openmoat run` reads each file and compares its digest; a missing
   file or a mismatch refuses the run (exit 64) and nothing boots. The files are read
   once, by path, and the same paths are handed to the framework, so a file changed
   between the check and the boot is the person's own machine changing under them;
   the record keeps the digests that were checked. The root image is attached
   read-only. The image must hold:
   - a kernel with virtio block, console, vsock and virtiofs built in, and
     Landlock (ABI 4, Linux 6.7 or later) and seccomp, which the guest applies as the
     Linux tier does (step 6);
   - an ext4 root image with OpenMoat's Linux build at `/usr/lib/openmoat/openmoat`
     (the same release as the host's), `/bin/sh`, `/run` and `/tmp` folders, and the
     agent with its runtime. A share may not sit below a top folder the image has
     (other than `/tmp` and `/run`), since the image stays read-only; macOS's
     `/Users`, `/Volumes` and `/private` are not in a Linux image.
   OpenMoat downloads no image. A reference recipe for Intel Macs is in the repository
   (note of 2026-11-30 below).
5. **The kernel command line.** OpenMoat's own part is fixed:
   `console=hvc0 root=/dev/vda rootfstype=ext4 ro init=/usr/lib/openmoat/openmoat`,
   then the policy's `cmdline`, then `-- vm-init`, which the kernel hands to the init
   as its arguments. Besides ADR-128's `init=` and `rdinit=`, `cmdline` may not set
   `root=`, `rootfstype=`, `rw` or `--` (each would replace the root, make it
   writable, or end the line before OpenMoat's own arguments); the policy lint and the
   run both refuse them.
6. **The guest's first process is OpenMoat.** `openmoat vm-init`, built for Linux and
   run as PID 1, builds a new root in memory holding the image's top folders bound
   read-only and an empty `/tmp` and `/run`, mounts the run's spec share read-only,
   reads the spec and unmounts the share, mounts each virtiofs share at the same
   absolute path it has on the host, moves into the new root, mounts `/proc`, `/sys`
   and `/dev`, and brings up loopback. Then it covers the paths the policy denies inside the shares as
   the Isolated tier on Linux does (ADR-080): the host computes the same mount list
   bubblewrap would get (`sandbox::bwrap::generate`) and keeps the entries inside the
   shared folders; the guest hides each denied file or folder under a mode-000 blank,
   binds each denied write read-only, and creates a placeholder for a denied name
   that does not exist, removing it after the run only while it is still as made.
   It serves the proxy's port and the guard's port on the guest's loopback, then
   starts the agent as the person's user id with the Linux tier's Landlock rules
   (read below `/`, which holds only the root image and the shares; write in the
   shares and the run's temp folder; TCP only to the proxy's port) and seccomp
   filter, through the same launch check (ADR-089). When the agent ends it sends the
   exit code and powers the guest off.
7. **What is shared.** The project (read-write), each `--write` path (read-write), the
   folders of the proxy CA's files and the credential helpers (read-only), and the
   spec share (read-only, unmounted before the agent starts). Nothing else of the host:
   no home folder, no `~/.moat`, no agent configuration outside the project, no temp
   folder (the guest's `/tmp` is its own). The agent's environment is what the run
   passes on any tier, with the guest's own `PATH`, `TMPDIR` and `SHELL`. `HOME` keeps
   the host's path: the init makes that folder empty, in memory and the agent's, so
   `--write ~/.claude` shares the agent's settings where it looks (their hook settings
   kept read-only by the covers), and at each path where the host keeps `openmoat` and
   `moat` it makes a link to the guest's build, so a hook that names the host's binary
   runs the guest's guard. What the agent writes in its home outside a share is gone
   with the guest. The agent is looked up by name on the guest's `PATH`: the host's
   program is a macOS one.
   The tool-shell wrapper (ADR-075) is not set up, since it links the macOS binary, so
   tool commands keep the relay token, as the record says.
8. **Three vsock ports, all opened by the guest.** The host listens; the guest connects.
   - `1024`, the proxy: each connection to the guest's loopback proxy port is copied
     byte for byte to the host's run proxy, as the Unix socket of the Linux tier is.
   - `1025`, the guard: the guest's `MOAT_GUARD_SOCKET` names the same loopback port
     as the proxy, as on every tier (Landlock lets the agent connect to one port), and
     the init sends a connection that starts with the relay's request header
     (`MOAT-GUARD/1`) here instead of to `1024`. The host reads the first bytes again
     and passes the connection on to the run's listener only when they are that
     header; anything else is closed, and `1024` closes a connection that starts with
     it, so each port carries one kind. The guest's `openmoat guard`
     is the ordinary relay client: it relays because the seccomp filter is on it
     (ADR-075's probe on Linux), carries the per-run token, and denies when the relay
     cannot be reached or does not answer (invariant 4).
   - `1026`, control: one line `launch <json>` with the launch check, then one line
     `exit <code>`. The host gives the launch check to the boundary record; a guest
     that stops without an `exit` line is a failed run.
   The guest has no network device; DNS is the proxy's, as in every tier.
9. **The terminal.** The guest's console (`hvc0`) is the host's standard input and
   output; when standard input is a terminal, `openmoat run` puts it in raw mode
   while the guest runs and restores it after, and the guest sets the console's size
   from the host's at the start (a resize later is not passed on).
10. **The record and the score (ADR-128 §7, amended).** The boundary record gets a `vm`
    section: the monitor, memory, CPUs, the image's files with the digests checked,
    the shared folders, the number of covered paths, whether a network device exists
    (never), the vsock ports and the time from the monitor's start to the launch
    report. The VM table scores it: `vm_hypervisor` when the guest started,
    `vm_image_pinned` when every digest matched, `vm_proxy_network` when the
    configuration has no network device and the proxy port is served, `vm_project_only`
    when only the folders of step 7 are shared, `vm_guard_relay` when the guard port is
    served and the launch check shows the seccomp filter the relay probe reads. A run
    that did not start scores 0 with each feature named.
11. **The entitlement.** The macOS binaries are to be signed ad hoc with
    `com.apple.security.virtualization` (`crates/openmoat-cli/macos/openmoat.entitlements`,
    `scripts/ci/sign-macos-vm.sh`, run on the release's macOS runners after `dist
    build`). The release workflow does not run that step yet: it is added after a
    release dry run checks the archive layout and the checksums it rewrites. Until
    then a person signs their own copy with the same `codesign` command. A binary
    without the entitlement gets an error from the framework when the configuration
    is validated, which the run reports and refuses on.

## Evidence

What the tests prove, and what they do not:

- Unit and attack tests prove the configuration the host builds (memory, CPUs, devices,
  shares, no network device), the digest check (a changed byte refuses), the command
  line (`init=`, `rdinit=`, `root=`, `rw` and `--` refused), the spec the guest reads,
  the guest's mount plan (every denied path covered before the agent starts, the spec
  share gone), the three bridges over Unix socket pairs (the guard port drops
  anything that is not a relay request; a guard with no relay denies), and the score.
- On the development Mac (Intel, macOS 12.7.6, Darwin 21.6, inside a command sandbox)
  a throwaway program with the same bindings and a placeholder kernel got
  `VZVirtualMachine.isSupported == false`; unsigned, `validateWithError:` answered
  "Invalid virtual machine configuration. The process doesn’t have the
  “com.apple.security.virtualization” entitlement."; signed ad hoc with
  `openmoat.entitlements` (`codesign` accepted it and shows the key), it answered
  "Invalid virtual machine configuration. Virtualization is not available on this
  hardware." Whether the hardware or the command sandbox withholds the hypervisor could
  not be told there (`sysctl kern.hv_support` is refused inside the sandbox). So the
  ad hoc signature carries the entitlement as far as the framework's check, and no
  guest has booted. Making a machine from a configuration the framework refuses raises
  an Objective-C exception that aborts the process, so `openmoat run` validates first
  and refuses with the framework's words. No Linux kernel or image was supplied (none
  is downloaded). The boot test (`OPENMOAT_TEST_VM_KERNEL`, `OPENMOAT_TEST_VM_ROOTFS`)
  runs only when a person names an image, and says it skipped otherwise.
- The guest code (`openmoat vm-init`) is built and checked by CI's Linux job; it had not
  run as PID 1 of a guest before the boot in the note below.
- GitHub's hosted arm64 macOS runners do not offer nested virtualization, so CI cannot
  boot the guest either. GitHub's runner reference
  (<https://docs.github.com/en/actions/reference/runners/github-hosted-runners>,
  "Limitations for arm64 macOS runners", read 2026-11-30): "Nested-virtualization is
  not supported due to the limitation of Apple's Virtualization Framework." The page
  says nothing either way for the Intel macOS runners; CI does not try them.

User-facing text calls the macOS VM boundary a preview. The first boot, below, was on
one Intel Mac with a test command; a real agent in the guest, Apple silicon and signed
release binaries are still to come.

### Note of 2026-11-30: the reference image

`scripts/vm/build-image.sh <folder>` builds an image for Intel Macs, and
`scripts/vm/boot-test.sh <folder>` runs the boot test above with it (with
`OPENMOAT_TEST_VM_MEMORY_MIB`, default 512). They booted a guest the same day (the
next note). The recipe pins, each by SHA-256 at the top of the script:

- the kernel: Kata Containers 4.4.0's `kata-static-substrate-4.4.0-amd64.tar.zst`, which
  holds Kata's standard guest kernel, Linux 6.18.62, as a bzImage, with its build
  configuration (digest: GitHub's for the release asset). Apple documents no kernel
  format for `VZLinuxBootLoader`; its "Running Linux in a Virtual Machine" sample boots
  Fedora's x86_64 `vmlinuz`, a bzImage, on Intel Macs, so the recipe uses Kata's bzImage.
  Kata's configuration fragments set the options step 4 asks for
  (`tools/packaging/kernel/configs/fragments/common/`: `virtio.conf`, `virtio-extras.conf`,
  `network.conf`, `fs.conf`, `landlock.conf`, `seccomp.conf`), and Linux 6.18's default
  `CONFIG_LSM` starts with `landlock`, so no `lsm=` is needed. The script still reads the
  kernel's own configuration and refuses to build if any option is missing;
- the root folder: Alpine Linux 3.24.4's x86_64 minirootfs (digest: Alpine's
  `latest-releases.yaml`);
- for the person to fetch, not downloaded by the script: zig 0.13.0 for x86_64 macOS
  (digest: ziglang.org's `index.json`), the last release that runs on macOS 12; it is the
  C compiler and linker `cargo-zigbuild` uses to build OpenMoat's static Linux binary
  (`x86_64-unknown-linux-musl`), which includes the C code of SQLite and ring.

The root image is made without root: `mke2fs -d` copies the folder, `debugfs` sets every
file's owner to root and adds `/dev/console`, and `e2fsck` must find it clean. The boot
test's throwaway home now sits at its real path (macOS's `/var/folders` is a link into
`/private/var`, and the guest image has a read-only `/var` of its own).

### Note of 2026-11-30: the first boot

On an Intel Mac (a two-core Core i5, 8 GB, macOS 12.7.6, `kern.hv_support` 1), run in
the person's own terminal, `scripts/vm/build-image.sh` built the reference image and
`scripts/vm/boot-test.sh` passed: `a_named_image_boots_and_the_agent_runs_in_the_guest`
booted Linux 6.18.62 with 512 MiB and one CPU, `openmoat vm-init` ran as PID 1, and
`openmoat run --vm -- sh -c …` printed `Linux` from `uname -s`, wrote a file in the
project that the host then read, and could not read the project's `.env`. The run's
exit code came back over the control port. Two faults in the recipe came out on the
way, both fixed before the pass:

- Kata's kernel has no `CONFIG_HW_RANDOM_VIRTIO`. The init never reads `/dev/hwrng`,
  and Linux 6.x seeds its random generator at boot from RDRAND and its jitter source,
  so the driver was taken off the required list (step 4 no longer names entropy).
- `debugfs`'s `mknod /dev/console` linked an entry named `/dev/console`, slashes and
  all, into the image's top folder, and Linux refuses to list a folder holding such a
  name (`EIO`, `verify_dirent_name` in `fs/readdir.c`): the init stopped at its first
  step, listing `/`. The script now makes the node from `/dev` by its own name, and
  every step of the init now names what it was doing when it fails.

The test's binary is a signed copy under another name in its temporary home, so the
run took no snapshot of the project (it said so); the test does not check one. Not
observed yet: a real agent in the guest, an Apple silicon Mac (it needs an arm64
kernel), and the release workflow's signing step.

## Alternatives considered

- **Keep ADR-023's option (c).** Rejected for the reasons in its own note and above.
- **Keep `--isolate` and `--vm` as two macOS tiers.** One would be the other with
  bubblewrap inside the guest. bubblewrap inside adds little the guest's own kernel,
  mounts and Landlock do not already give, and two tiers double the tests and docs.
- **A host-side filter of the share instead of guest mounts.** Virtualization.framework
  shares whole folders; it has no per-path exclusion, so the guest must cover.
- **One vsock port for proxy and guard.** The run's listener already tells them apart;
  a port of its own lets the host refuse anything but relay requests on it, which
  costs one more forwarder.

## Consequences

- `openmoat run --isolate` and `--vm` start an agent on macOS once the person has an
  image; the docs call it a preview and say what the image must hold.
- The policy lint refuses four more `cmdline` words.
- ADR-023's stub, the `container` lookup and its messages are gone.
- What stays outside OpenMoat's control: the hypervisor and the framework (an escape
  is Apple's to fix), the guest kernel and root image the person supplies, and
  side channels between guest and host.
