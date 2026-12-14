//! The guest init's system calls (ADR-146 §6): mounts, the move into the
//! new root, loopback, vsock and power-off. Each is one `libc` call, which
//! std does not offer; this file alone in the guest's code makes them.
#![expect(
    unsafe_code,
    reason = "mount, umount2, chroot, socket and connect for vsock, an interface's flags, \
              setsid and TIOCSCTTY, and reboot in a VM guest's init (ADR-146)"
)]

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result};

use crate::commands::run::vm::guest::GuestSys;
use crate::commands::run::vm::spec::{Cover, SPEC_TAG, Share};

/// The new root, on a `tmpfs` under the root image's `/run`.
const NEW_ROOT: &str = "/run/openmoat/root";
/// Where the spec's share is mounted, outside the new root.
const SPEC_DIR: &str = "/run/openmoat/spec";
/// The blanks hidden paths are covered with, in the new root's `/run`.
const BLANK_FILE: &str = "/run/openmoat/blank-file";
const BLANK_DIR: &str = "/run/openmoat/blank-dir";
/// What the new root makes itself rather than take from the image.
const OWN: [&str; 6] = ["proc", "sys", "dev", "tmp", "run", "lost+found"];

fn c(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes()).context("a path with a NUL byte")
}

fn check(rc: libc::c_int, what: &str, path: &Path) -> Result<()> {
    if rc == 0 {
        return Ok(());
    }
    Err(io::Error::last_os_error()).with_context(|| format!("{what} {}", path.display()))
}

/// `mount(2)`.
fn mount(
    source: &str,
    target: &Path,
    fstype: &str,
    flags: libc::c_ulong,
    data: &str,
) -> Result<()> {
    let (source, target_c) = (CString::new(source)?, c(target)?);
    let (fstype, data) = (CString::new(fstype)?, CString::new(data)?);
    // SAFETY: every pointer is a NUL-terminated string that outlives the call.
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target_c.as_ptr(),
            fstype.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    };
    check(rc, "mounting", target)
}

/// `create_dir_all`, naming the folder when it fails.
fn make_dirs(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).with_context(|| format!("making the folder {}", path.display()))
}

/// Bind `from` over `to`, then make the bind read-only.
fn bind_read_only(from: &Path, to: &Path, recursive: bool) -> Result<()> {
    let rec = if recursive { libc::MS_REC } else { 0 };
    let from = from.to_string_lossy();
    mount(&from, to, "", libc::MS_BIND | rec, "")?;
    mount(
        "",
        to,
        "",
        libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY,
        "",
    )
}

/// The guest's kernel, as the init uses it.
#[derive(Debug, Default)]
pub struct Linux {
    entered: bool,
}

impl Linux {
    /// `path` in the new root before the init entered it, as is after.
    fn at(&self, path: &str) -> PathBuf {
        if self.entered {
            PathBuf::from(path)
        } else {
            Path::new(NEW_ROOT).join(path.trim_start_matches('/'))
        }
    }
}

impl GuestSys for Linux {
    fn new_root(&mut self) -> Result<(Vec<String>, PathBuf)> {
        mount("tmpfs", Path::new("/run"), "tmpfs", 0, "mode=0755")?;
        make_dirs(Path::new(NEW_ROOT))?;
        mount("tmpfs", Path::new(NEW_ROOT), "tmpfs", 0, "mode=0755")?;
        let mut tops = Vec::new();
        for entry in std::fs::read_dir("/").context("reading the root image")? {
            let entry = entry.context("reading the root image")?;
            let name = entry.file_name().to_string_lossy().into_owned();
            tops.push(name.clone());
            if OWN.contains(&name.as_str()) {
                continue;
            }
            let (from, to) = (entry.path(), Path::new(NEW_ROOT).join(&name));
            let kind = entry
                .file_type()
                .with_context(|| format!("reading the type of {}", from.display()))?;
            if kind.is_symlink() {
                let target = std::fs::read_link(&from)
                    .with_context(|| format!("reading the link {}", from.display()))?;
                std::os::unix::fs::symlink(target, &to)
                    .with_context(|| format!("making the link {}", to.display()))?;
            } else if kind.is_dir() {
                std::fs::create_dir(&to)
                    .with_context(|| format!("making the folder {}", to.display()))?;
                bind_read_only(&from, &to, true)?;
            } else {
                std::fs::File::create(&to)
                    .with_context(|| format!("making the file {}", to.display()))?;
                bind_read_only(&from, &to, false)?;
            }
        }
        for own in ["proc", "sys", "dev", "tmp", "run"] {
            make_dirs(&Path::new(NEW_ROOT).join(own))?;
        }
        mount("tmpfs", &self.at("/tmp"), "tmpfs", 0, "mode=1777")?;
        mount("tmpfs", &self.at("/run"), "tmpfs", 0, "mode=0755")?;
        make_dirs(Path::new(SPEC_DIR))?;
        mount(
            SPEC_TAG,
            Path::new(SPEC_DIR),
            "virtiofs",
            libc::MS_RDONLY,
            "",
        )?;
        Ok((tops, PathBuf::from(SPEC_DIR)))
    }

    fn drop_spec(&mut self) -> Result<()> {
        let dir = c(Path::new(SPEC_DIR))?;
        // SAFETY: a NUL-terminated path that outlives the call.
        let rc = unsafe { libc::umount2(dir.as_ptr(), libc::MNT_DETACH) };
        check(rc, "unmounting", Path::new(SPEC_DIR))
    }

    fn mount_share(&mut self, share: &Share) -> Result<()> {
        let target = self.at(&share.path);
        make_dirs(&target)?;
        let flags = if share.read_only { libc::MS_RDONLY } else { 0 };
        mount(&share.tag, &target, "virtiofs", flags, "")
    }

    fn enter_root(&mut self) -> Result<()> {
        std::env::set_current_dir(NEW_ROOT).with_context(|| format!("moving into {NEW_ROOT}"))?;
        mount(".", Path::new("/"), "", libc::MS_MOVE, "")?;
        let dot = c(Path::new("."))?;
        // SAFETY: a NUL-terminated path that outlives the call.
        check(
            unsafe { libc::chroot(dot.as_ptr()) },
            "entering",
            Path::new(NEW_ROOT),
        )?;
        std::env::set_current_dir("/").context("moving into the new root")?;
        self.entered = true;
        mount("proc", Path::new("/proc"), "proc", 0, "")?;
        mount("sysfs", Path::new("/sys"), "sysfs", libc::MS_RDONLY, "")?;
        mount("devtmpfs", Path::new("/dev"), "devtmpfs", 0, "")?;
        make_dirs(Path::new("/dev/pts"))?;
        mount(
            "devpts",
            Path::new("/dev/pts"),
            "devpts",
            0,
            "newinstance,ptmxmode=0666",
        )?;
        make_dirs(Path::new("/run/openmoat"))?;
        std::fs::write(BLANK_FILE, b"").with_context(|| format!("making {BLANK_FILE}"))?;
        std::fs::set_permissions(
            BLANK_FILE,
            std::os::unix::fs::PermissionsExt::from_mode(0o0),
        )
        .with_context(|| format!("closing {BLANK_FILE}"))?;
        make_dirs(Path::new(BLANK_DIR))?;
        std::fs::set_permissions(BLANK_DIR, std::os::unix::fs::PermissionsExt::from_mode(0o0))
            .with_context(|| format!("closing {BLANK_DIR}"))?;
        loopback_up()
    }

    fn cover(&mut self, cover: &Cover) -> Result<()> {
        match cover {
            Cover::Hide { path, dir } => {
                let blank = if *dir { BLANK_DIR } else { BLANK_FILE };
                bind_read_only(Path::new(blank), Path::new(path), false)
            }
            Cover::ReadOnly { path } => bind_read_only(Path::new(path), Path::new(path), true),
            Cover::Tmpfs { path } => mount("tmpfs", Path::new(path), "tmpfs", 0, "mode=0755"),
        }
    }
}

/// `struct ifreq` with the flags member of its union, padded to its size.
#[repr(C)]
struct IfFlags {
    name: [u8; 16],
    flags: libc::c_short,
    _pad: [u8; 22],
}

/// Bring up `lo`: the guest's one interface, for the proxy's port.
fn loopback_up() -> Result<()> {
    // SAFETY: a plain socket call; the descriptor is owned at once.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("a socket to bring up loopback");
    }
    // SAFETY: `fd` was just made and nothing else owns it.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut request = IfFlags {
        name: [0; 16],
        flags: 0,
        _pad: [0; 22],
    };
    request.name[..2].copy_from_slice(b"lo");
    // SAFETY: `request` is a valid `ifreq` for the duration of each call.
    let rc = unsafe {
        libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCGIFFLAGS as _,
            &raw mut request,
        )
    };
    check(rc, "reading the flags of", Path::new("lo"))?;
    request.flags |= libc::c_short::try_from(libc::IFF_UP).unwrap_or(1);
    // SAFETY: as above.
    let rc = unsafe {
        libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCSIFFLAGS as _,
            &raw mut request,
        )
    };
    check(rc, "bringing up", Path::new("lo"))
}

/// A stream to the host's vsock `port` (the host is context id 2).
pub fn vsock_connect(port: u32) -> io::Result<UnixStream> {
    // SAFETY: a plain socket call; the descriptor is owned at once.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just made and nothing else owns it.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: all-zero is a valid `sockaddr_vm`; the fields that matter are set below.
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::sa_family_t::try_from(libc::AF_VSOCK).unwrap_or_default();
    addr.svm_cid = libc::VMADDR_CID_HOST;
    addr.svm_port = port;
    let len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_vm>()).unwrap_or(0);
    // SAFETY: `addr` is a valid `sockaddr_vm` of `len` bytes for the call.
    let rc = unsafe { libc::connect(socket.as_raw_fd(), (&raw const addr).cast(), len) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(UnixStream::from(socket))
}

/// Start `command` in a session of its own whose controlling terminal is
/// its standard input (the guest's console), so the agent's terminal works.
pub fn with_terminal(command: &mut Command) {
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            // Not every standard input is a terminal; then there is none.
            let _ = libc::ioctl(0, libc::TIOCSCTTY as _, 0);
            Ok(())
        });
    }
}

/// Write everything out and power the guest off. PID 1 never returns.
pub fn power_off() -> ! {
    // SAFETY: `sync` and `reboot` take no pointers.
    unsafe {
        libc::sync();
        libc::reboot(libc::RB_POWER_OFF);
    }
    // `reboot` returns only on failure; PID 1 must not exit.
    loop {
        std::thread::park();
    }
}
