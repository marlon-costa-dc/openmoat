//! `openmoat vm-init`: the first process of the Linux guest that macOS's
//! Isolated tier starts (ADR-146 §6). [`crate::commands::run::vm::guest`]
//! prepares the guest in a tested order; here it serves the proxy's port on
//! loopback, starts the agent as the person's user with the Lightweight
//! tier's Landlock rules and seccomp filter through the same launch check
//! (ADR-089), reports the check and the exit code on the control port, and
//! powers the guest off. PID 1 never returns.

mod sys;

use std::fs::OpenOptions;
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result};

use super::{Rules, restricted};
use crate::commands::run::vm::bridge::{self, CONTROL_PORT, Control};
use crate::commands::run::vm::guest::{self as plan, exit_code};
use crate::commands::run::vm::spec::RunSpec;
use crate::exit::Code;
use crate::sandbox::Report;

/// The devices the agent may open for writing besides the shares, as the
/// Lightweight tier's terminals: the guest's console and the standard ones.
const DEVICES: [&str; 6] = [
    "/dev/null",
    "/dev/zero",
    "/dev/tty",
    "/dev/hvc0",
    "/dev/ptmx",
    "/dev/pts",
];

/// Run the guest; whatever happens, power it off.
pub fn init() -> Result<Code> {
    if let Err(error) = run() {
        eprintln!("openmoat vm-init: {error:#}; the guest stops");
    }
    sys::power_off()
}

fn run() -> Result<()> {
    let mut system = sys::Linux::default();
    let (spec, made) = plan::prepare(&mut system)?;
    let mut control =
        sys::vsock_connect(CONTROL_PORT).context("reaching the run's control port")?;
    serve_proxy(spec.proxy_port)?;
    if let Some((rows, cols)) = spec.terminal {
        let size = rustix::termios::Winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let _ = rustix::termios::tcsetwinsize(std::io::stdin(), size);
    }
    let agent = restricted(&rules(&spec), Report::default(), command(&spec)?)?;
    let status = agent.status(|check| {
        let check = check.unwrap_or_default();
        Control::Launch(Box::new(check))
            .write_to(&mut control)
            .context("reporting the launch on the control port")
    });
    plan::remove_placeholders(&made);
    let code = match status {
        Ok(status) => exit_code(status),
        Err(error) => {
            eprintln!("openmoat vm-init: {error:#}");
            1
        }
    };
    Control::Exit(code)
        .write_to(&mut control)
        .context("reporting the agent's exit on the control port")
}

/// Serve the proxy's port on the guest's loopback: each connection goes to
/// the host on the vsock port of its kind ([`bridge::forward_by_kind`]).
fn serve_proxy(port: u16) -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .context("listening on the proxy's port in the guest")?;
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let _ = bridge::forward_by_kind(conn, &sys::vsock_connect);
            });
        }
    });
    Ok(())
}

/// Read below `/` (the root image and the shares, the denied paths
/// covered), write in the read-write shares, `/tmp` and the terminal
/// devices, connect to the proxy's port alone.
fn rules(spec: &RunSpec) -> Rules {
    let write = spec
        .shares
        .iter()
        .filter(|s| !s.read_only)
        .map(|s| s.path.clone())
        // The home folder is the guest's own, in memory, gone with the guest;
        // shares below it keep their own access and covers.
        .chain(["/tmp".to_owned(), spec.home.clone()])
        .chain(DEVICES.iter().map(|d| (*d).to_owned()))
        .collect();
    Rules {
        read: vec!["/".to_owned()],
        write,
        list: Vec::new(),
        connect_port: Some(spec.proxy_port),
        bind_port: None,
    }
}

/// The agent's command: as the person's user and group, in the project,
/// with exactly the spec's environment, on the guest's console.
fn command(spec: &RunSpec) -> Result<Command> {
    let (program, args) = spec.argv.split_first().context("no agent in the spec")?;
    let console = || {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/hvc0")
            .context("opening the guest's console /dev/hvc0 for the agent")
    };
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .envs(spec.env.iter().map(|(n, v)| (n, v)))
        .current_dir(&spec.cwd)
        .uid(spec.uid)
        .gid(spec.gid)
        .stdin(Stdio::from(console()?))
        .stdout(Stdio::from(console()?))
        .stderr(Stdio::from(console()?));
    sys::with_terminal(&mut command);
    Ok(command)
}
