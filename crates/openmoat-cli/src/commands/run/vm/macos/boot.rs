//! `openmoat run --isolate` (or `--vm`) on macOS (ADR-146): the run's side
//! of the guest. [`prepare`] checks the image, builds the command line,
//! the shares and the covers before anything starts; [`Prepared::run`]
//! writes the spec, starts the guest, bridges its vsock ports to the run's
//! listener and waits for the init's reports.

use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use openmoat_core::boundary::{LaunchCheck, VmBoundary, VmImageFile, VmShare};
use openmoat_core::vm::VmSettings;
use openmoat_core::{EvalContext, Policy};

use super::vz;
use crate::commands::run::vm::bridge::{self, CONTROL_PORT, Control, GUARD_PORT, PROXY_PORT};
use crate::commands::run::vm::spec::{
    Cover, GuestPlaceholder, RunSpec, SPEC_FILE, SPEC_TAG, SPEC_VERSION, Share, covers, guest_env,
    placeholders, shares,
};
use crate::commands::run::vm::{cmdline, image};
use crate::sandbox::Grants;

/// The monitor's name in the record.
pub const MONITOR: &str = "Apple Virtualization.framework";

/// How long a guest that reported the agent's exit may take to power off.
const POWER_OFF: Duration = Duration::from_secs(5);

/// What the run prepared before the agent's command is known.
#[derive(Debug)]
pub struct Prepared {
    vm: VmSettings,
    image: Vec<VmImageFile>,
    cmdline: String,
    shares: Vec<Share>,
    covers: Vec<Cover>,
    placeholders: Vec<GuestPlaceholder>,
    proxy_port: u16,
    cwd: String,
    spec_dir: SpecDir,
}

/// The spec's private folder, removed when the run ends.
#[derive(Debug)]
struct SpecDir(PathBuf);

impl Drop for SpecDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0.join(SPEC_FILE));
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// Why the guest cannot start without an image, and what to write.
const NO_IMAGE: &str = "`openmoat run --isolate` (or `--vm`) on macOS starts the agent in a Linux \
     guest (a preview, ADR-146) and needs the guest's image in your policy: `sandbox.vm.image` with \
     `kernel`, `rootfs` and their SHA-256 digests. OpenMoat downloads no image; docs/SANDBOX.md \
     \"The VM boundary on macOS\" says what the image must hold. Nothing was started";

/// Check everything the guest needs before anything starts.
pub fn prepare(policy: &Policy, ctx: &EvalContext, grants: Grants) -> Result<Prepared> {
    let vm = policy
        .sandbox
        .as_ref()
        .and_then(|s| s.vm.clone())
        .context(NO_IMAGE)?;
    // The policy's own problems first, on every Mac: the image and the
    // command line, then whether this Mac can run a guest at all.
    let home = crate::home::user_home()?;
    let image = image::verified(&vm, &home)?;
    let cmdline = cmdline::build(vm.image.cmdline.as_deref())?;
    if !vz::supported() {
        bail!(
            "this Mac cannot run a virtual machine (Virtualization.framework says it is not \
             supported here: no hardware virtualisation, or this is a VM without nested \
             virtualisation); nothing was started"
        );
    }
    let proxy_port = grants.proxy_port.context("no proxy port")?;
    let project = ctx
        .real_project
        .clone()
        .or_else(|| ctx.project.clone())
        .context("no project")?;
    let roots: Vec<(String, bool)> = std::iter::once((project, false))
        .chain(grants.writes.iter().map(|w| (w.clone(), false)))
        .chain(grants.tmpdir.iter().map(|t| (t.clone(), false)))
        .chain(grants.trust.iter().map(|t| (t.clone(), true)))
        .chain(grants.helpers.iter().map(|h| (h.clone(), true)))
        .collect();
    let shares = shares(&roots);
    let generated = crate::sandbox::bwrap_mounts(policy, ctx, grants)?;
    let spec_dir = spec_dir()?;
    Ok(Prepared {
        image,
        cmdline,
        covers: covers(&generated.mounts, &shares),
        placeholders: placeholders(&generated.placeholders, &shares),
        shares,
        proxy_port,
        cwd: ctx.cwd.clone(),
        spec_dir,
        vm,
    })
}

/// What `--print-boundary` shows: the image as checked now and the folders
/// `roots` a run would share; nothing starts, nothing is covered yet, so
/// `covered` is 0. `None` when the policy names no image.
pub fn planned(policy: &Policy, _ctx: &EvalContext, roots: &[String]) -> Option<VmBoundary> {
    let vm = policy.sandbox.as_ref()?.vm.clone()?;
    let home = crate::home::user_home().ok()?;
    let (image, _) = image::check(&vm, &home);
    let roots: Vec<(String, bool)> = roots.iter().map(|r| (r.clone(), false)).collect();
    Some(record_of(&vm, image, &shares(&roots), 0))
}

/// The record's `vm` section before the boot (ADR-146 §10). Only the run's
/// own folders are ever shared ([`prepare`]), the configuration has no
/// network device ([`vz::configure`]) and the host serves the three ports.
fn record_of(
    vm: &VmSettings,
    image: Vec<VmImageFile>,
    shares: &[Share],
    covered: usize,
) -> VmBoundary {
    VmBoundary {
        monitor: MONITOR.to_owned(),
        memory_mib: vm.memory_mib(),
        cpus: vm.cpus(),
        image,
        shares: shares
            .iter()
            .map(|s| VmShare {
                path: s.path.clone(),
                read_only: s.read_only,
            })
            .collect(),
        only_run_shares: true,
        covered,
        network_device: false,
        vsock_ports: vec![PROXY_PORT, GUARD_PORT, CONTROL_PORT],
        started: None,
        start_ms: None,
    }
}

/// A new private folder for the spec, under the temporary folder.
fn spec_dir() -> Result<SpecDir> {
    let random = crate::guard_relay::random_hex(8)?;
    let dir = std::env::temp_dir().join(format!("openmoat-vm-{}", random.as_str()));
    crate::home::create_private_dir(&dir)?;
    Ok(SpecDir(dir))
}

impl Prepared {
    /// The record's `vm` section as planned (ADR-146 §10).
    pub fn record(&self) -> VmBoundary {
        record_of(
            &self.vm,
            self.image.clone(),
            &self.shares,
            self.covers.len(),
        )
    }

    /// The spec for the agent `command` would start.
    fn spec(&self, command: &Command) -> RunSpec {
        // The agent is looked up by name on the guest's `PATH`: the host's
        // file is a macOS program.
        let program = Path::new(command.get_program())
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let argv = std::iter::once(program)
            .chain(command.get_args().map(|a| a.to_string_lossy().into_owned()))
            .collect();
        let set = command
            .get_envs()
            .map(|(n, v)| (n.to_owned(), v.map(ToOwned::to_owned)));
        RunSpec {
            version: SPEC_VERSION,
            argv,
            env: guest_env(std::env::vars_os(), set),
            cwd: self.cwd.clone(),
            uid: rustix::process::getuid().as_raw(),
            gid: rustix::process::getgid().as_raw(),
            home: crate::home::user_home()
                .map(|h| crate::context::path_string(&h))
                .unwrap_or_default(),
            binaries: host_binaries(),
            shares: self.shares.clone(),
            covers: self.covers.clone(),
            placeholders: self.placeholders.clone(),
            proxy_port: self.proxy_port,
            terminal: terminal_size(),
        }
    }

    /// Start the guest for `command`, hand the init's launch check to
    /// `on_launch` and wait for the agent's exit.
    pub fn run(
        self,
        command: &Command,
        on_launch: impl FnOnce(Option<LaunchCheck>) -> Result<()>,
    ) -> Result<ExitStatus> {
        let spec = self.spec(command);
        crate::home::write_private(
            &self.spec_dir.0.join(SPEC_FILE),
            &serde_json::to_vec(&spec)?,
        )?;
        let mut all = self.shares.clone();
        all.push(Share {
            tag: SPEC_TAG.to_owned(),
            path: crate::context::path_string(&self.spec_dir.0),
            read_only: true,
        });
        let (kernel, rootfs, initrd) = image_paths(&self.image);
        let config = vz::configure(&vz::Config {
            kernel: &kernel,
            initrd: initrd.as_deref(),
            rootfs: &rootfs,
            cmdline: &self.cmdline,
            memory_mib: self.vm.memory_mib(),
            cpus: self.vm.cpus(),
            shares: &all,
            console: true,
        })?;
        let (reports, received) = mpsc::channel();
        let proxy_port = self.proxy_port;
        // The init's one control connection; the agent cannot open a vsock
        // socket (the seccomp filter allows IPv4 and IPv6 alone), and any
        // later connection to the port is closed unread all the same.
        let control_taken = AtomicBool::new(false);
        let on_connection: vz::OnConnection = Arc::new(move |port, stream| {
            if port == CONTROL_PORT {
                if !control_taken.swap(true, Ordering::SeqCst) {
                    read_reports(stream, &reports);
                }
            } else {
                bridge::host_connection(port, stream, proxy_port);
            }
        });
        let _raw = RawTerminal::enter();
        let started = Instant::now();
        let machine = vz::boot(
            &config,
            &[PROXY_PORT, GUARD_PORT, CONTROL_PORT],
            on_connection,
        )?;
        wait(&machine, &received, started, on_launch)
    }
}

/// The kernel, root image and initial RAM disk of `image`.
fn image_paths(image: &[VmImageFile]) -> (PathBuf, PathBuf, Option<PathBuf>) {
    let find = |what: &str| {
        image
            .iter()
            .find(|f| f.what == what)
            .map(|f| PathBuf::from(&f.path))
    };
    (
        find("kernel").unwrap_or_default(),
        find("rootfs").unwrap_or_default(),
        find("initrd"),
    )
}

/// Pass each report on `stream` to `reports` until it ends.
fn read_reports(stream: UnixStream, reports: &mpsc::Sender<Result<Control>>) {
    let mut input = BufReader::new(stream);
    loop {
        match Control::read_from(&mut input) {
            Ok(Some(report)) => {
                if reports.send(Ok(report)).is_err() {
                    return;
                }
            }
            Ok(None) => return,
            Err(error) => {
                let _ = reports.send(Err(error));
                return;
            }
        }
    }
}

/// Run the main loop until the guest reported the agent's exit and powered
/// off, or stopped without it. A launch check that `on_launch` refuses, or a
/// report the run cannot read, stops the guest.
fn wait(
    machine: &vz::Machine,
    received: &mpsc::Receiver<Result<Control>>,
    started: Instant,
    on_launch: impl FnOnce(Option<LaunchCheck>) -> Result<()>,
) -> Result<ExitStatus> {
    let mut on_launch = Some(on_launch);
    let mut exit: Option<(i32, Instant)> = None;
    loop {
        vz::pump(0.05);
        if let Some(Err(why)) = machine.start_result() {
            if let Some(report) = on_launch.take() {
                let _ = report(None);
            }
            bail!("the guest did not start: {why}");
        }
        while let Ok(report) = received.try_recv() {
            match report {
                Ok(Control::Launch(mut check)) => {
                    check.vm_start_ms = u64::try_from(started.elapsed().as_millis()).ok();
                    if let Some(report) = on_launch.take()
                        && let Err(error) = report(Some(*check))
                    {
                        machine.stop();
                        return Err(error);
                    }
                }
                Ok(Control::Exit(code)) => exit = Some((code, Instant::now())),
                Err(error) => {
                    machine.stop();
                    return Err(error.context("the guest's report"));
                }
            }
        }
        let stopped = machine.phase() == vz::Phase::Stopped && machine.start_result().is_some();
        match exit {
            Some((code, at)) if stopped || at.elapsed() > POWER_OFF => {
                machine.stop();
                if on_launch.is_some() {
                    bail!("the guest reported the agent's exit but never its start");
                }
                return Ok(std::os::unix::process::ExitStatusExt::from_raw(
                    (code & 0xff) << 8,
                ));
            }
            None if stopped => {
                if let Some(report) = on_launch.take() {
                    let _ = report(None);
                }
                bail!("the guest stopped without reporting the agent's exit");
            }
            _ => {}
        }
    }
}

/// Where this binary and its `moat` beside it are, as started and as
/// resolved: the paths the agent's hook settings can name.
fn host_binaries() -> Vec<String> {
    let Ok(exe) = std::env::current_exe() else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for path in [Some(exe.clone()), std::fs::canonicalize(&exe).ok()]
        .into_iter()
        .flatten()
    {
        for name in ["openmoat", "moat"] {
            let binary = crate::context::path_string(&path.with_file_name(name));
            if !out.contains(&binary) {
                out.push(binary);
            }
        }
    }
    out
}

/// The rows and columns of the terminal on standard input, if it is one.
fn terminal_size() -> Option<(u16, u16)> {
    let stdin = std::io::stdin();
    rustix::termios::tcgetwinsize(&stdin)
        .ok()
        .filter(|w| w.ws_row > 0 && w.ws_col > 0)
        .map(|w| (w.ws_row, w.ws_col))
}

/// Standard input in raw mode while the guest runs, so each key reaches the
/// guest's console; restored when dropped.
struct RawTerminal(Option<rustix::termios::Termios>);

impl RawTerminal {
    fn enter() -> Self {
        let stdin = std::io::stdin();
        let Ok(before) = rustix::termios::tcgetattr(&stdin) else {
            return Self(None);
        };
        let mut raw = before.clone();
        raw.make_raw();
        let set = rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &raw);
        Self(set.ok().map(|()| before))
    }
}

impl Drop for RawTerminal {
    fn drop(&mut self) {
        if let Some(before) = &self.0 {
            let _ = rustix::termios::tcsetattr(
                std::io::stdin(),
                rustix::termios::OptionalActions::Now,
                before,
            );
        }
    }
}
