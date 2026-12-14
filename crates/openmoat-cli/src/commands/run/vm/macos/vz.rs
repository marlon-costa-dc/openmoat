//! Apple's Virtualization.framework through the `objc2` bindings (ADR-146):
//! the guest's configuration, its vsock listener and its start. Every call
//! into the framework is `unsafe` in the bindings because Objective-C cannot
//! promise Rust's rules; this file is the one place that makes them, each
//! with the reason it holds.
//!
//! The machine is made with `initWithConfiguration:`, which binds it to the
//! main queue: every call must come from the main thread, and its callbacks
//! (the start's completion, the listener's delegate) arrive there while the
//! main run loop runs ([`pump`]).
#![expect(
    unsafe_code,
    reason = "calls into Virtualization.framework, whose bindings are all `unsafe`, and one \
              `dup` of a descriptor the framework owns (ADR-146)"
)]

use std::cell::RefCell;
use std::os::fd::{FromRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::{Bool, NSObject, NSObjectProtocol, ProtocolObject};
use objc2::{
    AllocAnyThread as _, DefinedClass as _, MainThreadMarker, Message as _, define_class, msg_send,
};
use objc2_foundation::{NSArray, NSDate, NSError, NSFileHandle, NSRunLoop, NSString, NSURL};
use objc2_virtualization::{
    VZDirectorySharingDeviceConfiguration, VZDiskImageStorageDeviceAttachment,
    VZEntropyDeviceConfiguration, VZFileHandleSerialPortAttachment, VZLinuxBootLoader,
    VZSerialPortConfiguration, VZSharedDirectory, VZSingleDirectoryShare,
    VZSocketDeviceConfiguration, VZStorageDeviceConfiguration, VZVirtioBlockDeviceConfiguration,
    VZVirtioConsoleDeviceSerialPortConfiguration, VZVirtioEntropyDeviceConfiguration,
    VZVirtioFileSystemDeviceConfiguration, VZVirtioSocketConnection, VZVirtioSocketDevice,
    VZVirtioSocketDeviceConfiguration, VZVirtioSocketListener, VZVirtioSocketListenerDelegate,
    VZVirtualMachine, VZVirtualMachineConfiguration, VZVirtualMachineState,
};

use crate::commands::run::vm::spec::Share;

/// What the guest is made of.
#[derive(Debug)]
pub struct Config<'a> {
    pub kernel: &'a Path,
    pub initrd: Option<&'a Path>,
    pub rootfs: &'a Path,
    pub cmdline: &'a str,
    pub memory_mib: u32,
    pub cpus: u8,
    /// The run's shares, and the spec's ([`crate::commands::run::vm::spec::SPEC_TAG`]).
    pub shares: &'a [Share],
    /// The guest's console on this process's standard input and output.
    pub console: bool,
}

/// Whether this Mac can run a virtual machine at all (the framework's own
/// answer: hardware support, not the entitlement).
pub fn supported() -> bool {
    // SAFETY: a class method without arguments.
    unsafe { VZVirtualMachine::isSupported() }
}

fn url(path: &Path) -> Retained<NSURL> {
    NSURL::fileURLWithPath(&NSString::from_str(&path.to_string_lossy()))
}

fn describe(error: &NSError) -> String {
    error.localizedDescription().to_string()
}

/// The guest's configuration for `config`, validated by the framework. It
/// has no network device: none is ever added.
pub fn configure(config: &Config<'_>) -> Result<Retained<VZVirtualMachineConfiguration>> {
    // SAFETY: each call is a plain initialiser or setter on objects made
    // here, with arguments of the types the headers name; the framework
    // copies the configuration when a machine is made from it.
    unsafe {
        let boot =
            VZLinuxBootLoader::initWithKernelURL(VZLinuxBootLoader::alloc(), &url(config.kernel));
        boot.setCommandLine(&NSString::from_str(config.cmdline));
        if let Some(initrd) = config.initrd {
            boot.setInitialRamdiskURL(Some(&url(initrd)));
        }
        let vm = VZVirtualMachineConfiguration::new();
        vm.setBootLoader(Some(&boot));
        vm.setMemorySize(u64::from(config.memory_mib) * 1024 * 1024);
        vm.setCPUCount(usize::from(config.cpus));

        let root = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
            VZDiskImageStorageDeviceAttachment::alloc(),
            &url(config.rootfs),
            true,
        )
        .map_err(|e| anyhow::Error::msg(describe(&e)))
        .with_context(|| format!("attaching {} read-only", config.rootfs.display()))?;
        let disk = VZVirtioBlockDeviceConfiguration::initWithAttachment(
            VZVirtioBlockDeviceConfiguration::alloc(),
            &root,
        );
        let disks: Retained<NSArray<VZStorageDeviceConfiguration>> =
            NSArray::from_retained_slice(&[Retained::into_super(disk)]);
        vm.setStorageDevices(&disks);

        let shares: Vec<Retained<VZDirectorySharingDeviceConfiguration>> = config
            .shares
            .iter()
            .map(|share| {
                let dir = VZSharedDirectory::initWithURL_readOnly(
                    VZSharedDirectory::alloc(),
                    &url(Path::new(&share.path)),
                    share.read_only,
                );
                let single = VZSingleDirectoryShare::initWithDirectory(
                    VZSingleDirectoryShare::alloc(),
                    &dir,
                );
                let device = VZVirtioFileSystemDeviceConfiguration::initWithTag(
                    VZVirtioFileSystemDeviceConfiguration::alloc(),
                    &NSString::from_str(&share.tag),
                );
                device.setShare(Some(&Retained::into_super(single)));
                Retained::into_super(device)
            })
            .collect();
        vm.setDirectorySharingDevices(&NSArray::from_retained_slice(&shares));

        let socket: Retained<VZSocketDeviceConfiguration> =
            Retained::into_super(VZVirtioSocketDeviceConfiguration::new());
        vm.setSocketDevices(&NSArray::from_retained_slice(&[socket]));
        let entropy: Retained<VZEntropyDeviceConfiguration> =
            Retained::into_super(VZVirtioEntropyDeviceConfiguration::new());
        vm.setEntropyDevices(&NSArray::from_retained_slice(&[entropy]));

        if config.console {
            let input = NSFileHandle::initWithFileDescriptor(NSFileHandle::alloc(), 0);
            let output = NSFileHandle::initWithFileDescriptor(NSFileHandle::alloc(), 1);
            let attachment =
                VZFileHandleSerialPortAttachment::initWithFileHandleForReading_fileHandleForWriting(
                    VZFileHandleSerialPortAttachment::alloc(),
                    Some(&input),
                    Some(&output),
                );
            let port = VZVirtioConsoleDeviceSerialPortConfiguration::new();
            port.setAttachment(Some(&attachment));
            let ports: Retained<NSArray<VZSerialPortConfiguration>> =
                NSArray::from_retained_slice(&[Retained::into_super(port)]);
            vm.setSerialPorts(&ports);
        }

        vm.validateWithError()
            .map_err(|e| anyhow::Error::msg(describe(&e)))
            .context("Virtualization.framework refused the guest's configuration")?;
        Ok(vm)
    }
}

/// How many network devices `config` has: none, by construction.
#[cfg(test)]
pub fn network_devices(config: &VZVirtualMachineConfiguration) -> usize {
    // SAFETY: a getter on a configuration made here.
    unsafe { config.networkDevices() }.count()
}

/// What a guest connection is handed to: its vsock port and the stream.
pub type OnConnection = Arc<dyn Fn(u32, UnixStream) + Send + Sync>;

/// The listener delegate's state.
pub struct ListenerIvars {
    on_connection: OnConnection,
    /// The framework's connection objects, kept for the machine's life as
    /// its documentation asks.
    connections: RefCell<Vec<Retained<VZVirtioSocketConnection>>>,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements, and the class has
    // no `Drop`.
    #[unsafe(super(NSObject))]
    #[name = "OpenMoatVsockListener"]
    #[ivars = ListenerIvars]
    struct Listener;

    unsafe impl NSObjectProtocol for Listener {}

    unsafe impl VZVirtioSocketListenerDelegate for Listener {
        #[unsafe(method(listener:shouldAcceptNewConnection:fromSocketDevice:))]
        fn should_accept(
            &self,
            _listener: &VZVirtioSocketListener,
            connection: &VZVirtioSocketConnection,
            _device: &VZVirtioSocketDevice,
        ) -> Bool {
            // SAFETY: getters on the connection the framework passes in.
            let (fd, port) = unsafe { (connection.fileDescriptor(), connection.destinationPort()) };
            // SAFETY: `fd` is the connection's open socket; `dup` makes a
            // descriptor of our own, which the `OwnedFd` closes.
            let own = unsafe { libc::dup(fd) };
            if own < 0 {
                return Bool::NO;
            }
            // SAFETY: `own` was just made by `dup` and nothing else owns it.
            let stream = UnixStream::from(unsafe { OwnedFd::from_raw_fd(own) });
            self.ivars()
                .connections
                .borrow_mut()
                .push(connection.retain());
            let handler = Arc::clone(&self.ivars().on_connection);
            std::thread::spawn(move || handler(port, stream));
            Bool::YES
        }
    }
);

impl Listener {
    fn new(on_connection: OnConnection) -> Retained<Self> {
        let this = Self::alloc().set_ivars(ListenerIvars {
            on_connection,
            connections: RefCell::new(Vec::new()),
        });
        // SAFETY: NSObject's `init` on a freshly allocated object.
        unsafe { msg_send![super(this), init] }
    }
}

/// Where the guest is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Starting,
    Running,
    /// It stopped, or the framework reported an error.
    Stopped,
}

/// A started guest.
pub struct Machine {
    vm: Retained<VZVirtualMachine>,
    _listener: Retained<VZVirtioSocketListener>,
    _delegate: Retained<Listener>,
    started: Rc<RefCell<Option<std::result::Result<(), String>>>>,
}

impl std::fmt::Debug for Machine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Machine")
            .field("vm", &self.vm)
            .finish_non_exhaustive()
    }
}

/// Make the machine from `config`, listen on `ports`, and start it. Must
/// run on the main thread.
pub fn boot(
    config: &VZVirtualMachineConfiguration,
    ports: &[u32],
    on_connection: OnConnection,
) -> Result<Machine> {
    if MainThreadMarker::new().is_none() {
        bail!("the VM must be started from the main thread");
    }
    // SAFETY: on the main thread, as `initWithConfiguration:` requires; the
    // configuration was validated by `configure`.
    let vm = unsafe { VZVirtualMachine::initWithConfiguration(VZVirtualMachine::alloc(), config) };
    // SAFETY: getters on the machine, on its queue (the main thread).
    let device = unsafe { vm.socketDevices() }
        .firstObject()
        .context("the guest has no socket device")?
        .downcast::<VZVirtioSocketDevice>()
        .map_err(|_| anyhow::Error::msg("the guest's socket device is not a virtio one"))?;
    let delegate = Listener::new(on_connection);
    // SAFETY: a new listener, its delegate kept alive by `Machine`, set for
    // each port on the main thread.
    let listener = unsafe {
        let listener = VZVirtioSocketListener::new();
        listener.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        for port in ports {
            device.setSocketListener_forPort(&listener, *port);
        }
        listener
    };
    let started = Rc::new(RefCell::new(None));
    let slot = Rc::clone(&started);
    let done = RcBlock::new(move |error: *mut NSError| {
        // SAFETY: the framework passes nil or a valid error.
        let error = unsafe { error.as_ref() };
        *slot.borrow_mut() = Some(error.map_or(Ok(()), |e| Err(describe(e))));
    });
    // SAFETY: on the machine's queue; the block lives until it is called.
    unsafe { vm.startWithCompletionHandler(&done) };
    Ok(Machine {
        vm,
        _listener: listener,
        _delegate: delegate,
        started,
    })
}

/// Let the main run loop deliver the framework's callbacks for `seconds`.
pub fn pump(seconds: f64) {
    NSRunLoop::currentRunLoop().runUntilDate(&NSDate::dateWithTimeIntervalSinceNow(seconds));
}

impl Machine {
    /// The start's outcome, once the framework reported it.
    pub fn start_result(&self) -> Option<std::result::Result<(), String>> {
        self.started.borrow().clone()
    }

    /// Where the guest is now.
    pub fn phase(&self) -> Phase {
        // SAFETY: a getter, on the main thread.
        match unsafe { self.vm.state() } {
            VZVirtualMachineState::Starting => Phase::Starting,
            VZVirtualMachineState::Stopped | VZVirtualMachineState::Error => Phase::Stopped,
            // Running; pausing and the rest are never asked for here.
            _ => Phase::Running,
        }
    }

    /// Stop the guest at once: the agent and everything it started end.
    pub fn stop(&self) {
        let done = RcBlock::new(|_: *mut NSError| {});
        // SAFETY: on the main thread; `canStop` first, as the framework asks.
        unsafe {
            if self.vm.canStop() {
                self.vm.stopWithCompletionHandler(&done);
            }
        }
    }
}
