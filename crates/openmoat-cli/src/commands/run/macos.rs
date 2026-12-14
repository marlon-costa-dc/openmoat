//! `moat run` on macOS: the agent under `sandbox-exec` with the Seatbelt
//! profile generated for the session (`crate::sandbox::seatbelt`). Before
//! macOS 13 it refuses (exit 64): `sandbox-exec` there cannot read the profile.
//!
//! The Isolated tier here is a Linux guest of Virtualization.framework
//! (ADR-146, a preview), which `--isolate` and `--vm` both start:
//! `vm/macos/boot.rs`. It never starts by default, needs the image the
//! person pins in `sandbox.vm`, and refuses (exit 64) where it cannot start,
//! never falling back to the Seatbelt tier.

use std::path::Path;
use std::process::{Command, ExitStatus};

use anyhow::{Context as _, Result, bail};
use openmoat_core::boundary::{LaunchCheck, Mechanism, NetworkMode, Restriction, VmBoundary};
use openmoat_core::{EvalContext, Policy};

use super::vm::macos::boot::{self, Prepared};
use crate::cli::IsolatedArgs;
use crate::exit::Code;
use crate::os_version;
use crate::sandbox::{Grants, Report, seatbelt_profile};

/// Part of the base system; never one found on `PATH`. Apple has deprecated
/// it, but Codex, Claude Code and Chromium still start their sandboxes with it.
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// The Isolated tier here is the VM boundary (ADR-146).
pub const ISOLATED_IS_VM: bool = true;

/// The agent, ready to start in its sandbox: under `sandbox-exec`, or in
/// the guest when `vm` is set.
pub struct Confined {
    command: Command,
    report: Report,
    vm: Option<Prepared>,
}

pub fn confine(
    policy: &Policy,
    ctx: &EvalContext,
    grants: Grants,
    program: &Path,
    // Seatbelt denies inside a granted tree, so `kernel-self` keeps the state
    // directory wherever it is.
    _state: &Path,
) -> Result<Confined> {
    // Refused here with a plain reason rather than by `sandbox-exec` with
    // `unbound variable: TIOCSTI`; the profile keeps its deny either way.
    if let Some(reason) = os_version::run_floor(os_version::macos().as_deref()) {
        bail!("{}", refusal(&reason));
    }
    let generated = seatbelt_profile(policy, ctx, grants)?;
    let mut command = Command::new(SANDBOX_EXEC);
    command.arg("-p").arg(&generated.profile).arg(program);
    Ok(Confined {
        command,
        report: generated.report,
        vm: None,
    })
}

/// The Isolated tier on macOS: the agent in a Linux guest (ADR-146). The
/// image's digests, the command line, the shares and the covers are checked
/// and built here, before anything starts; a problem refuses (exit 64) and
/// never falls back to the Seatbelt tier. The guest has no `~/.moat` at all,
/// so `state` needs no check.
pub fn isolate(
    policy: &Policy,
    ctx: &EvalContext,
    grants: Grants,
    program: &Path,
    _state: &Path,
) -> Result<Confined> {
    let prepared = boot::prepare(policy, ctx, grants)?;
    Ok(Confined {
        command: Command::new(program),
        report: Report::default(),
        vm: Some(prepared),
    })
}

pub fn inside(_: &IsolatedArgs) -> Result<Code> {
    bail!("only `openmoat run --isolate` on Linux starts this")
}

/// What macOS itself sets for a process, kept under `openmoat run`'s
/// environment allowlist (ADR-077).
pub const BASE_ENV: &[&str] = &[
    "__CF_USER_TEXT_ENCODING",
    "__CFBundleIdentifier",
    "COMMAND_MODE",
    "XPC_FLAGS",
    "XPC_SERVICE_NAME",
];

/// Why `moat run` cannot sandbox on this Mac; `None` when it can.
pub fn unavailable() -> Option<String> {
    os_version::run_floor(os_version::macos().as_deref()).map(|reason| refusal(&reason))
}

/// How macOS holds the network: the profile allows the proxy's address alone.
pub const NETWORK: NetworkMode = NetworkMode::Profile;

/// Why `openmoat run --listen` is refused on macOS (ADR-108 §7, ADR-122):
/// Seatbelt's `local ip "localhost:PORT"` filter lets a bind to every address
/// (`0.0.0.0`) on the port through too, as the end-to-end test found on macOS
/// 15, so the port could be reachable from the network, not only from this
/// machine. No other filter form names that address, and guard sockets held
/// by `openmoat run` would end with it while a process the agent left behind
/// keeps the sandbox (ADR-122).
#[expect(
    clippy::unnecessary_wraps,
    reason = "one signature on every platform: Linux's lets `--listen` through"
)]
pub fn listen_refused_here(port: u16) -> Option<String> {
    Some(format!(
        "`openmoat run --listen {port}` is refused on macOS: its sandbox cannot keep a \
         listening port to this machine (a bind to every address on port {port} would go \
         through too), so the port could be reachable from the network. Start the agent \
         without `openmoat run`, under its hook, with the same command after `--`; \
         docs/SANDBOX.md#openclaw-under-openmoat-run and ADR-122 say why"
    ))
}

/// None: the tool-shell wrapper (ADR-075) works here.
pub const TOOL_SHELL_GAP: Option<&str> = None;

/// None: no name lookup leaves but through the proxy (ADR-135). The Seatbelt
/// profile allows outbound connections to the proxy's address alone and no
/// Mach service that resolves names (`mDNSResponder`'s), and `run/bypass`
/// tests a lookup failing.
pub const LOOKUPS_GAP: Option<&str> = None;

/// `openmoat mcp wrap` starts servers under `openmoat run` by default here.
pub const MCP_SANDBOX_BY_DEFAULT: bool = true;

/// The restriction a macOS run plans (ADR-089): the Seatbelt profile.
/// `sandbox-exec` reports nothing back and there is no `/proc`, so it is
/// never marked applied or tested; the profile is what `openmoat sandbox
/// show` prints. A run in the guest (`isolated`) has none of the host's:
/// the record's `vm` section and the VM table hold it (ADR-146).
pub fn restrictions(
    isolated: bool,
    _port_only: bool,
    _kernel: Option<&crate::sandbox::landlock::abi::Kernel>,
    _agent_account: crate::agent_account::RunAs,
) -> Vec<Restriction> {
    if isolated {
        return Vec::new();
    }
    vec![Restriction::planned(Mechanism::Seatbelt, true, true)]
}

/// The person's own user: the agent account is Windows' (ADR-129).
pub fn agent_account(_state: &Path) -> crate::agent_account::RunAs {
    crate::agent_account::RunAs::Person
}

/// None: the proxy takes any free loopback port; only the Windows agent
/// account's network filters fix a range (ADR-129).
pub fn proxy_ports(_state: &Path) -> Option<[u16; 2]> {
    None
}

/// Where `xcode-select` keeps the active developer directory: a link to it.
const XCODE_SELECT_LINK: &str = "/var/db/xcode_select_link";

/// The active developer directory, as `xcrun` finds it, for the session's
/// read roots (ADR-147): `/usr/bin/make`, `git`, `clang` and the other tools
/// in `/usr/bin` are shims that load `libxcrun.dylib` from it, and fail when
/// it cannot be read. `DEVELOPER_DIR` when set, else the link `xcode-select
/// -s` writes, resolved; an Xcode bundle (`/Applications/Xcode_16.4.app/
/// Contents/Developer`) is given whole, as the default policy gives
/// `/Applications/Xcode.app`, since its toolchains and SDKs are inside it.
/// The Command Line Tools in `/Library/Developer` are a read root already.
pub fn developer_dir() -> Option<std::path::PathBuf> {
    let named = std::env::var_os("DEVELOPER_DIR")
        .map(std::path::PathBuf::from)
        .or_else(|| std::fs::read_link(XCODE_SELECT_LINK).ok())?;
    let dir = std::fs::canonicalize(named).ok()?;
    Some(bundle_of(&dir).unwrap_or(dir))
}

/// The `.app` bundle `dir` is in, if any.
fn bundle_of(dir: &Path) -> Option<std::path::PathBuf> {
    dir.ancestors()
        .find(|a| a.extension().is_some_and(|e| e == "app"))
        .map(Path::to_path_buf)
}

/// None: Landlock is Linux's (ADR-082).
pub fn landlock() -> Option<crate::sandbox::landlock::abi::Kernel> {
    None
}

/// None: Seatbelt names the proxy's address, not only its port.
pub fn port_only_network() -> Option<String> {
    None
}

/// None: Seatbelt holds the network without a namespace.
pub fn no_network_namespace() -> Option<String> {
    None
}

/// No Isolated tier to start by default: the guest needs an image the
/// person pins (ADR-146), so only `--isolate` or `--vm` starts it, and
/// Seatbelt denies paths inside the project already.
pub fn isolation() -> super::isolation::Offered {
    super::isolation::Offered::Not
}

/// None: Seatbelt denies paths inside the project, so plain `moat run` has
/// no Linux-only gap to name (`tier.rs`).
pub fn bubblewrap() -> Option<bool> {
    None
}

/// None: no agent sandbox here uses user namespaces.
pub fn bubblewrap_userns() -> Option<std::result::Result<(), String>> {
    None
}

/// None: Seatbelt denies inside the project what the policy denies, so
/// nothing there stays open for `moat doctor` to name.
pub fn project_open(_: &Policy, _: &EvalContext) -> Option<String> {
    None
}

/// The terminals (`/dev/ttys*`) this process's standard input, output and
/// error are on. macOS has no `/proc` to name an open file, so each stream's
/// device number is looked up among the terminals in `/dev`.
pub fn terminals() -> Vec<String> {
    use std::os::fd::{AsFd as _, BorrowedFd};
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};

    let stat = |fd: BorrowedFd<'_>| {
        let file = std::fs::File::from(fd.try_clone_to_owned().ok()?);
        file.metadata().ok()
    };
    let (stdin, stdout, stderr) = (std::io::stdin(), std::io::stdout(), std::io::stderr());
    let streams = [stdin.as_fd(), stdout.as_fd(), stderr.as_fd()];
    let devices: Vec<u64> = streams
        .into_iter()
        .filter_map(stat)
        .filter(|m| m.file_type().is_char_device())
        .map(|m| m.rdev())
        .collect();
    if devices.is_empty() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir("/dev") else {
        return Vec::new();
    };
    let mut found: Vec<String> = entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("ttys"))
        .filter_map(|e| {
            let meta = std::fs::symlink_metadata(e.path()).ok()?;
            let terminal = meta.file_type().is_char_device() && devices.contains(&meta.rdev());
            terminal.then(|| crate::context::path_string(&e.path()))
        })
        .collect();
    found.sort();
    found
}

impl Confined {
    pub fn command(&mut self) -> &mut Command {
        &mut self.command
    }

    pub fn report(&self) -> &Report {
        &self.report
    }

    pub fn report_mut(&mut self) -> &mut Report {
        &mut self.report
    }

    /// None: the profile allows only `localhost:<port>`.
    #[expect(
        clippy::unused_self,
        reason = "the method every platform's `Confined` has; Linux's reads itself"
    )]
    pub fn warning(&self) -> Option<&str> {
        None
    }

    /// None: Seatbelt denies inside the project what the policy denies,
    /// matches created later included, so there is nothing to name.
    #[expect(
        clippy::unused_self,
        reason = "the method every platform's `Confined` has; Linux's reads itself"
    )]
    pub fn project_notice(&self) -> Option<&str> {
        None
    }

    /// False: Seatbelt denies by path, so `sandbox.project_top` changes
    /// nothing here (ADR-090).
    #[expect(
        clippy::unused_self,
        reason = "the method every platform's `Confined` has; Linux's reads itself"
    )]
    pub fn project_top_open(&self) -> bool {
        false
    }

    /// The person's own user: the agent account is Windows' (ADR-129).
    #[expect(
        clippy::unused_self,
        reason = "the method every platform's `Confined` has; Windows' reads itself"
    )]
    pub fn agent_account(&self) -> crate::agent_account::RunAs {
        crate::agent_account::RunAs::Person
    }

    /// Start the agent under `sandbox-exec`, tell `on_launch` it started
    /// (with no check to give: no `/proc` here), and wait for it.
    /// The record's `vm` section, for a run in the guest.
    pub fn vm_boundary(&self) -> Option<VmBoundary> {
        self.vm.as_ref().map(Prepared::record)
    }

    pub fn status(
        mut self,
        on_launch: impl FnOnce(Option<LaunchCheck>) -> Result<()>,
    ) -> Result<ExitStatus> {
        if let Some(vm) = self.vm.take() {
            return vm.run(&self.command, on_launch);
        }
        // Seatbelt does not check a file opened before the profile applies.
        super::inherited::close_on_exec()?;
        let mut child = self.command.spawn().context("starting sandbox-exec")?;
        if let Err(error) = on_launch(None) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok(child.wait()?)
    }
}

/// Link the wrapper of a tool shell (`tool_shell.rs`) to this binary.
pub fn link_tool_shell(moat: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(moat, link)
}

/// Nothing to do here: Seatbelt keeps the agent's environment from every
/// process in the profile (`kern.procargs`), the wrapper's sandbox included.
#[expect(
    clippy::unnecessary_wraps,
    reason = "one signature on every platform: Linux's adds a Landlock layer, which can fail"
)]
pub fn seal_tool_shell() -> Result<()> {
    Ok(())
}

/// Replace this process with `command`, returning only if that failed.
pub fn exec_tool_shell(command: &mut Command) -> std::io::Error {
    std::os::unix::process::CommandExt::exec(command)
}

/// What `moat run` says on a macOS too old for its profile (exit 64).
fn refusal(reason: &str) -> String {
    format!(
        "`openmoat run` {reason}. The agent was not started. The agent hooks still apply the \
         policy to each tool call: start the agent without `openmoat run`"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seatbelt_run_plans_seatbelt_and_a_guest_run_plans_its_own_table() {
        let person = crate::agent_account::RunAs::Person;
        assert_eq!(restrictions(false, false, None, person).len(), 1);
        assert_eq!(restrictions(true, false, None, person), Vec::new());
    }

    #[test]
    fn an_old_macos_is_refused_with_a_plain_reason() {
        let reason = os_version::run_floor(Some("12.7")).unwrap();
        let message = refusal(&reason);
        assert!(
            message.starts_with("`openmoat run` needs macOS 13 or later"),
            "{message}"
        );
        assert!(
            message.contains("hooks still apply the policy"),
            "{message}"
        );
        assert!(!message.contains("unbound variable"), "{message}");
    }

    /// An Xcode bundle is given whole; a directory outside one as it is.
    #[test]
    fn the_developer_directory_is_its_bundle() {
        let xcode = Path::new("/Applications/Xcode_16.4.app/Contents/Developer");
        assert_eq!(
            bundle_of(xcode),
            Some(std::path::PathBuf::from("/Applications/Xcode_16.4.app"))
        );
        assert_eq!(
            bundle_of(Path::new("/Library/Developer/CommandLineTools")),
            None
        );
    }

    /// Only terminal devices, never `/dev/tty` or another device; under
    /// `cargo test` the streams are usually pipes, so often none.
    #[test]
    fn the_terminals_are_the_streams_own_ttys() {
        for terminal in terminals() {
            assert!(terminal.starts_with("/dev/ttys"), "{terminal}");
        }
    }
}
